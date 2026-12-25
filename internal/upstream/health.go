package upstream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"smartproxy/internal/safego"

	"smartproxy/internal/config"
)

type ProxyState int

const (
	StateClosed ProxyState = iota
	StateOpen
	StateHalfOpen
)

type ProxyHealth struct {
	mu                   sync.RWMutex
	state                ProxyState
	consecutiveFailures  int
	consecutiveSuccesses int
	lastAttempt          time.Time
	openSince            time.Time
	latency              time.Duration
	// manual pins the circuit to a fixed availability (true=force up, false=force down)
	// until ClearManualState. While set, probe results keep refreshing latency/lastAttempt
	// but never move state — that is what makes per-circuit manual disable/enable sticky
	// across health-check cycles. nil means fully automatic control.
	manual *bool
	// verified is set once a probe, an on-demand panel test, or real traffic success has
	// confirmed this circuit works at least once. A never-verified circuit is kept Open
	// (unavailable) so a fresh subscription node is never treated as usable before it has
	// actually been tested. Recovery helpers (ResetFailures, resetAutoOpened,
	// ClearManualState) must not turn it back into "available" without a real test.
	verified bool
}

func (ph *ProxyHealth) Latency() time.Duration {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return ph.latency
}

// UpdateLatency explicitly records a latency sample and lastAttempt timestamp on this
// circuit, e.g. from an on-demand manual test.
func (ph *ProxyHealth) UpdateLatency(latency time.Duration) {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	ph.lastAttempt = time.Now()
	if latency > 0 {
		ph.latency = latency
	}
}

// SetManualState pins a circuit to a fixed availability and keeps it pinned (sticky):
// probes keep recording latency/lastAttempt but the circuit cannot move on its own until
// ClearManualState. available=true forces the circuit up, false forces it down.
func (ph *ProxyHealth) SetManualState(available bool) {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	m := available
	ph.manual = &m
	if available {
		ph.state = StateClosed
		ph.consecutiveFailures = 0
		ph.consecutiveSuccesses = 0
		ph.openSince = time.Time{}
	} else {
		ph.state = StateOpen
		ph.consecutiveFailures = 0
		ph.consecutiveSuccesses = 0
		ph.openSince = time.Now()
	}
}

// ClearManualState returns a circuit to automatic health-check control. A circuit that
// has been verified working starts closed (available); a never-verified one starts Open
// with a zero openSince so the next probe runs immediately instead of the circuit being
// silently treated as usable. A real outage re-opens a verified circuit on the next
// probe cycle.
func (ph *ProxyHealth) ClearManualState() {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	ph.manual = nil
	ph.consecutiveFailures = 0
	ph.consecutiveSuccesses = 0
	ph.openSince = time.Time{}
	if ph.verified {
		ph.state = StateClosed
	} else {
		ph.state = StateOpen
	}
}

// IsVerified reports whether this circuit has ever been confirmed working (probe,
// on-demand panel test, or real traffic success). Recovery helpers use it to tell an
// auto-opened (known-bad) circuit apart from one that was never tested at all.
func (ph *ProxyHealth) IsVerified() bool {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return ph.verified
}

// MarkVerifiedSuccess records an on-demand panel test success: the circuit is verified,
// its latency is refreshed, and (unless manually pinned) it is returned to closed so the
// user's explicit "test" actually takes effect even while automatic health checks are
// disabled. A pinned-down circuit stays down — the pin is the user's earlier decision.
func (ph *ProxyHealth) MarkVerifiedSuccess(latency time.Duration) {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	ph.verified = true
	ph.lastAttempt = time.Now()
	if latency > 0 {
		if ph.latency == 0 {
			ph.latency = latency
		} else {
			ph.latency = (ph.latency*3 + latency) / 4
		}
	}
	if ph.manual != nil {
		return
	}
	ph.state = StateClosed
	ph.consecutiveFailures = 0
	ph.consecutiveSuccesses = 0
	ph.openSince = time.Time{}
}

// SetInitialUnverified sets the health state to StateOpen (unverified/closed circuit)
// with openSince set to zero time so it is immediately eligible for probing without
// waiting for an open cool-down period. Existing manual pins and circuits that were
// already verified working are left alone — a proven node must not be demoted to
// "untested" on every config reload. An unverified circuit that has already recorded
// probe failures keeps its failure count and cool-down openSince so reloads do not
// bypass back-off or hide dead nodes from the dashboard.
func (ph *ProxyHealth) SetInitialUnverified() {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	if ph.manual != nil || ph.verified {
		return
	}
	if ph.state == StateOpen && (!ph.openSince.IsZero() || ph.consecutiveFailures > 0 || !ph.lastAttempt.IsZero()) {
		return
	}
	ph.state = StateOpen
	ph.consecutiveSuccesses = 0
	ph.openSince = time.Time{}
	if ph.lastAttempt.IsZero() {
		ph.consecutiveFailures = 0
	}
}

// IsManuallyDisabled reports whether the circuit is pinned down by SetManualState(false).
// Unlike IsAvailable (which is also false while a circuit is auto-open from probe failures),
// this distinguishes an explicit user "Disable" — rule routing must not use such a circuit.
func (ph *ProxyHealth) IsManuallyDisabled() bool {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return ph.manual != nil && !*ph.manual
}

// IsManuallyPinnedUp reports whether the circuit is pinned up by SetManualState(true).
func (ph *ProxyHealth) IsManuallyPinnedUp() bool {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return ph.manual != nil && *ph.manual
}

// ManualPin reports whether the circuit is manually pinned and, if so, the pinned
// availability (true=forced up, false=forced down). The second return is meaningful
// only when pinned is true. Used to preserve manual pins across a hot reload.
func (ph *ProxyHealth) ManualPin() (pinned, available bool) {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	if ph.manual == nil {
		return false, false
	}
	return true, *ph.manual
}

// resetAutoOpened returns a circuit that the health checker auto-opened (StateOpen /
// StateHalfOpen with no manual pin) to closed, so it is immediately available again and
// re-validated by the next probe cycle. It does NOT pin the circuit: on the next probe (or
// a real traffic) failure the normal recordFailure flow re-opens it exactly as before, so
// the recovery is deliberately short-lived. Manually pinned circuits — SetManualState(true)
// force-up or SetManualState(false) force-down — are left untouched: the panel's one-click
// "recover nodes" must never silently override an explicit user pin (e.g. the udp_in_tcp
// TCP default). Never-verified circuits are also left Open: they were not auto-opened by a
// failed probe, they simply have not been tested yet, so one-click recovery must not turn
// an untested node into an available one. lastAttempt/latency are kept so the badge reads
// "up" right away instead of "unknown" until the next probe. Returns whether anything was
// reset.
func (ph *ProxyHealth) resetAutoOpened() bool {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	if ph.manual != nil || ph.state == StateClosed || !ph.verified {
		return false
	}
	ph.state = StateClosed
	ph.consecutiveFailures = 0
	ph.consecutiveSuccesses = 0
	ph.openSince = time.Time{}
	return true
}

// ResetFailures resets consecutive failures and restores StateClosed if not manually disabled.
// Unlike resetAutoOpened (which only resets if StateOpen/StateHalfOpen), ResetFailures also
// resets consecutiveFailures back to 0 even if the circuit was currently StateClosed,
// preventing an accumulation of handover failures from tripping the breaker right after handover.
// Manually disabled circuits (manual != nil && !*manual) are preserved. Never-verified
// circuits are left Open: a physical network handover is not evidence that an untested
// node works, so it must go through the fresh-network probe instead of skipping the line.
func (ph *ProxyHealth) ResetFailures() {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	if ph.manual != nil && !*ph.manual {
		return
	}
	if !ph.verified {
		return
	}
	ph.state = StateClosed
	ph.consecutiveFailures = 0
	ph.consecutiveSuccesses = 0
	ph.openSince = time.Time{}
}

func (ph *ProxyHealth) IsAvailable() bool {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return ph.state == StateClosed
}

type ProxyHealthSnapshot struct {
	State                string        `json:"state"`
	Available            bool          `json:"available"`
	Verified             bool          `json:"verified"` // confirmed working at least once; false means untested
	Manual               bool          `json:"manual"`   // pinned by SetManualState, not moving with probes
	Latency              time.Duration `json:"latency"`
	ConsecutiveFailures  int           `json:"consecutive_failures"`
	ConsecutiveSuccesses int           `json:"consecutive_successes"`
	LastAttempt          string        `json:"last_attempt,omitempty"`
	OpenSince            string        `json:"open_since,omitempty"`
}

func (ph *ProxyHealth) Snapshot() ProxyHealthSnapshot {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	state := "closed"
	if ph.state == StateOpen {
		state = "open"
	} else if ph.state == StateHalfOpen {
		state = "half_open"
	}
	s := ProxyHealthSnapshot{
		State:                state,
		Available:            ph.state == StateClosed,
		Verified:             ph.verified,
		Manual:               ph.manual != nil,
		Latency:              ph.latency,
		ConsecutiveFailures:  ph.consecutiveFailures,
		ConsecutiveSuccesses: ph.consecutiveSuccesses,
	}
	if !ph.lastAttempt.IsZero() {
		s.LastAttempt = ph.lastAttempt.Format(time.RFC3339)
	}
	if !ph.openSince.IsZero() {
		s.OpenSince = ph.openSince.Format(time.RFC3339)
	}
	return s
}

// RestoreSnapshot restores health and circuit state from a snapshot (e.g. warm state import).
func (ph *ProxyHealth) RestoreSnapshot(s ProxyHealthSnapshot) {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	ph.latency = s.Latency
	ph.consecutiveFailures = s.ConsecutiveFailures
	ph.consecutiveSuccesses = s.ConsecutiveSuccesses
	// A snapshot written before the verified flag existed simply restores as untested,
	// which is the safe direction: the node gets probed again after start-up.
	ph.verified = s.Verified
	if s.Manual {
		m := s.Available
		ph.manual = &m
	} else {
		ph.manual = nil
	}
	switch s.State {
	case "closed":
		ph.state = StateClosed
	case "half_open", "half-open":
		ph.state = StateHalfOpen
	case "open":
		ph.state = StateOpen
		if s.OpenSince != "" {
			if t, err := time.Parse(time.RFC3339, s.OpenSince); err == nil {
				ph.openSince = t
			} else {
				ph.openSince = time.Now()
			}
		} else {
			ph.openSince = time.Now()
		}
	}
	if s.LastAttempt != "" {
		if t, err := time.Parse(time.RFC3339, s.LastAttempt); err == nil {
			ph.lastAttempt = t
		}
	}
}

const (
	// defaultProbeConcurrency is the conservative floor for small node sets.
	defaultProbeConcurrency = 5
	// autoProbeMaxConcurrency caps the auto-scaled probe concurrency. A full
	// sweep takes about ceil(N/limit) probe timeouts; 16 keeps 100+ nodes under
	// ~10s without firing an unreasonable number of TLS handshakes at once.
	autoProbeMaxConcurrency = 16
)

// effectiveProbeConcurrency scales the probe worker cap with node count
// (5 for <=20 nodes, up to 16 for >=64), so ProbeAll does not take
// ceil(N/5) probe timeouts on large subscriptions.
func effectiveProbeConcurrency(nodes int) int {
	limit := (nodes + 3) / 4
	if limit < defaultProbeConcurrency {
		limit = defaultProbeConcurrency
	}
	if limit > autoProbeMaxConcurrency {
		limit = autoProbeMaxConcurrency
	}
	return limit
}

// probeLimiter is a resizable concurrency limiter for probe workers. A channel
// semaphore cannot be resized safely while probes are in flight: a holder that
// releases after the channel is replaced would steal a slot from the new one.
// The checker keeps one limiter for its lifetime and only changes the limit on
// config hot reload or a subscription refresh.
type probeLimiter struct {
	mu       sync.Mutex
	limit    int
	inflight int
	changed  chan struct{}
}

func newProbeLimiter(limit int) *probeLimiter {
	l := &probeLimiter{changed: make(chan struct{})}
	l.setLimit(limit)
	return l
}

func (l *probeLimiter) setLimit(limit int) {
	if limit < 1 {
		limit = 1
	}
	if limit > autoProbeMaxConcurrency {
		limit = autoProbeMaxConcurrency
	}
	l.mu.Lock()
	if l.limit != limit {
		l.limit = limit
		l.wakeLocked()
	}
	l.mu.Unlock()
}

// wakeLocked closes the current waiter channel so every blocked acquire
// re-checks the limit; it must be called with l.mu held.
func (l *probeLimiter) wakeLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func (l *probeLimiter) acquire(ctx context.Context, stopCh <-chan struct{}) error {
	if l == nil {
		return nil
	}
	for {
		l.mu.Lock()
		if l.inflight < l.limit {
			l.inflight++
			l.mu.Unlock()
			return nil
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-stopCh:
			return errors.New("health checker stopped")
		}
	}
}

func (l *probeLimiter) release() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.inflight > 0 {
		l.inflight--
	}
	l.wakeLocked()
	l.mu.Unlock()
}

func (l *probeLimiter) getLimit() int {
	if l == nil {
		return defaultProbeConcurrency
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limit
}

// HealthCheckProgress reports real-time batch probing progress.
type HealthCheckProgress struct {
	Testing   bool `json:"testing"`
	Total     int  `json:"total"`
	Completed int  `json:"completed"`
	Healthy   int  `json:"healthy"`
	Failed    int  `json:"failed"`
}

type HealthChecker struct {
	mu      sync.RWMutex
	running bool
	// runGen identifies the current probe run. It is bumped every time startLocked
	// actually starts loops so watchers left over from a previous run (e.g. one that
	// outlived Stop's 800ms grace period) can tell they are stale and must not close
	// the new run's first-probe gates.
	runGen    uint64
	cfg       atomic.Pointer[config.HealthCheckConf]
	allowIPv4 atomic.Bool
	allowIPv6 atomic.Bool
	screenOn  atomic.Bool
	proxies   []*Proxy
	stopCh    chan struct{}
	wg        *sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
	probeLim  *probeLimiter
	// firstProbeDone 是"任意电路"的聚合闸门(任一探测成功或初始探测全部结束即关闭)。
	// firstTCPProbeDone/firstUDPProbeDone 按电路分别关门:ConnectDefault 必须等 TCP 闸门,
	// UDP ASSOCIATE 必须等 UDP 闸门。早期共用一个 firstProbeDone 时,checkProxy 先探 UDP
	// 后探 TCP,UDP 先成功就把 TCP 入口的等待放行了——此刻所有节点的 TCP 电路还是
	// unverified,ConnectDefault 逐个 skip 后直接 "failed to connect via upstream",开 VPN
	// 头一秒的国外连接全部硬失败。
	firstProbeDone    chan struct{}
	firstProbeOnce    sync.Once
	firstTCPProbeDone chan struct{}
	firstTCPProbeOnce sync.Once
	firstUDPProbeDone chan struct{}
	firstUDPProbeOnce sync.Once
	onNodeProbed      atomic.Pointer[func(p *Proxy)]
	loops             map[*Proxy]chan struct{}
	progressMu        sync.RWMutex
	progress          HealthCheckProgress
}

func NewHealthChecker(cfg config.HealthCheckConf, proxies []*Proxy) *HealthChecker {
	ctx, cancel := context.WithCancel(context.Background())
	hc := &HealthChecker{
		proxies:           proxies,
		stopCh:            make(chan struct{}),
		ctx:               ctx,
		cancel:            cancel,
		probeLim:          newProbeLimiter(effectiveProbeConcurrency(len(proxies))),
		firstProbeDone:    make(chan struct{}),
		firstTCPProbeDone: make(chan struct{}),
		firstUDPProbeDone: make(chan struct{}),
	}
	hc.allowIPv4.Store(true)
	hc.allowIPv6.Store(true)
	hc.screenOn.Store(true)
	hc.cfg.Store(&cfg)
	return hc
}

// SetScreenState updates whether the screen is interactive/on.
// When turning on from an off state, it triggers an immediate probe refresh across all nodes.
func (hc *HealthChecker) SetScreenState(screenOn bool) {
	if hc == nil {
		return
	}
	wasOff := !hc.screenOn.Swap(screenOn)
	if wasOff && screenOn {
		slog.Debug("screen turned on: refreshing upstream health probes")
		hc.ProbeAll()
	}
}

// IsScreenOn reports whether the screen is currently interactive/on.
func (hc *HealthChecker) IsScreenOn() bool {
	if hc == nil {
		return true
	}
	return hc.screenOn.Load()
}

// SetOnNodeProbed registers a callback invoked whenever geo/health probing discovers or updates a proxy node's state.
func (hc *HealthChecker) SetOnNodeProbed(fn func(p *Proxy)) {
	if hc == nil {
		return
	}
	if fn == nil {
		hc.onNodeProbed.Store(nil)
	} else {
		hc.onNodeProbed.Store(&fn)
	}
}

func (hc *HealthChecker) notifyNodeProbed(p *Proxy) {
	if hc == nil || p == nil {
		return
	}
	if fnPtr := hc.onNodeProbed.Load(); fnPtr != nil && *fnPtr != nil {
		(*fnPtr)(p)
	}
}

// SetProtocolFilter dynamically sets whether IPv4 and/or IPv6 probes should be executed.
// If allowIPv4 is false, the TCP/UDP initial probe gates are notified immediately
// so dependent callers (e.g. ConnectDefault) do not block waiting for skipped IPv4 probes.
func (hc *HealthChecker) SetProtocolFilter(allowIPv4, allowIPv6 bool) {
	if hc == nil {
		return
	}
	hc.allowIPv4.Store(allowIPv4)
	hc.allowIPv6.Store(allowIPv6)
	if !allowIPv4 {
		hc.notifyFirstTCPProbeDone()
		hc.notifyFirstUDPProbeDone()
		hc.notifyFirstProbeDone()
	}
}

// IsIPv4Enabled reports whether IPv4 health probes are enabled.
func (hc *HealthChecker) IsIPv4Enabled() bool {
	if hc == nil {
		return true
	}
	return hc.allowIPv4.Load()
}

// IsIPv6Enabled reports whether IPv6 health probes are enabled.
func (hc *HealthChecker) IsIPv6Enabled() bool {
	if hc == nil {
		return true
	}
	return hc.allowIPv6.Load()
}

// IsRunning reports whether the health checker is actively running.
func (hc *HealthChecker) IsRunning() bool {
	if hc == nil {
		return false
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	return hc.running
}

func (hc *HealthChecker) Start() {
	if hc == nil {
		return
	}
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.startLocked()
}

func (hc *HealthChecker) startLocked() {
	if hc.running {
		return
	}
	cfg := hc.cfg.Load()
	if cfg == nil || !cfg.Enabled {
		hc.notifyAllFirstProbesDoneLocked()
		return
	}
	if cfg.AutoDisableSingle && len(hc.proxies) <= 1 {
		slog.Info("health check disabled: only one upstream proxy")
		hc.notifyAllFirstProbesDoneLocked()
		return
	}
	if len(hc.proxies) == 0 {
		hc.notifyAllFirstProbesDoneLocked()
		return
	}

	hc.running = true
	hc.runGen++
	gen := hc.runGen
	if hc.ctx == nil || hc.ctx.Err() != nil {
		hc.ctx, hc.cancel = context.WithCancel(context.Background())
	}
	if hc.stopCh == nil {
		hc.stopCh = make(chan struct{})
	}
	hc.syncProbeLimitLocked()
	if hc.firstProbeDone == nil {
		hc.firstProbeOnce = sync.Once{}
		hc.firstProbeDone = make(chan struct{})
	}
	if hc.firstTCPProbeDone == nil {
		hc.firstTCPProbeOnce = sync.Once{}
		hc.firstTCPProbeDone = make(chan struct{})
	}
	if hc.firstUDPProbeDone == nil {
		hc.firstUDPProbeOnce = sync.Once{}
		hc.firstUDPProbeDone = make(chan struct{})
	}

	wg := &sync.WaitGroup{}
	hc.wg = wg

	ctx := hc.ctx
	proxies := hc.proxies

	hc.initProgressLocked(len(proxies))

	var initialWg sync.WaitGroup
	initialWg.Add(len(proxies))
	safego.Go("upstream.health.initialProbeWatcher", func() {
		initialWg.Wait()
		// 所有节点的初始探测(TCP+UDP)都跑完了,三条闸门不管成败全部放行,
		// 避免某种协议全军覆没时对应入口永远卡在 800ms 超时上。
		// 只有本代 run 的 watcher 才有资格关闸门:上一代 run 可能因为 dial 卡死
		// 拖过 Stop 的 800ms 宽限期,晚到的完成回调不能把新 run 的闸门提前打开。
		hc.mu.Lock()
		if hc.runGen == gen {
			hc.notifyAllFirstProbesDoneLocked()
			hc.completeProgressLocked()
		}
		hc.mu.Unlock()
	})

	hc.loops = make(map[*Proxy]chan struct{}, len(proxies))
	for i, p := range proxies {
		idx := i
		proxy := p
		loopStop := make(chan struct{})
		hc.loops[proxy] = loopStop
		wg.Add(1)
		safego.Go("upstream.health.checkLoop", func() {
			hc.checkLoop(ctx, loopStop, proxy, idx, &initialWg, wg)
		})
	}
}

// syncProbeLimitLocked re-derives the probe worker cap from the current node
// count. Callers must hold hc.mu.
func (hc *HealthChecker) syncProbeLimitLocked() {
	limit := effectiveProbeConcurrency(len(hc.proxies))
	if hc.probeLim == nil {
		hc.probeLim = newProbeLimiter(limit)
		return
	}
	hc.probeLim.setLimit(limit)
}

// Stop terminates the health check loop. It is idempotent
// and concurrency-safe: calling Stop concurrently or repeatedly will not panic or deadlock.
func (hc *HealthChecker) Stop() {
	if hc == nil {
		return
	}
	wg := hc.stopAsync()
	if wg != nil {
		done := make(chan struct{})
		safego.Go("upstream.health.stopWait", func() {
			wg.Wait()
			close(done)
		})
		select {
		case <-done:
		case <-time.After(800 * time.Millisecond):
			slog.Warn("health checker stop timed out waiting for check loops to exit")
		}
	}
}

func (hc *HealthChecker) stopAsync() *sync.WaitGroup {
	hc.mu.Lock()
	defer hc.mu.Unlock()

	if !hc.running {
		hc.notifyAllFirstProbesDoneLocked()
		hc.completeProgressLocked()
		return nil
	}
	hc.running = false

	if hc.cancel != nil {
		hc.cancel()
		hc.cancel = nil
	}
	if hc.stopCh != nil {
		select {
		case <-hc.stopCh:
		default:
			close(hc.stopCh)
		}
		hc.stopCh = nil
	}
	for _, loopStop := range hc.loops {
		select {
		case <-loopStop:
		default:
			close(loopStop)
		}
	}
	hc.loops = nil

	hc.notifyAllFirstProbesDoneLocked()
	hc.completeProgressLocked()

	wg := hc.wg
	hc.wg = nil
	return wg
}

func (hc *HealthChecker) Reload(cfg config.HealthCheckConf, proxies []*Proxy) {
	if hc == nil {
		return
	}
	hc.Stop()

	hc.mu.Lock()
	defer hc.mu.Unlock()

	hc.cfg.Store(&cfg)
	hc.proxies = proxies
	hc.ctx, hc.cancel = context.WithCancel(context.Background())
	hc.stopCh = make(chan struct{})
	hc.syncProbeLimitLocked()
	hc.firstProbeOnce = sync.Once{}
	hc.firstProbeDone = make(chan struct{})
	hc.firstTCPProbeOnce = sync.Once{}
	hc.firstTCPProbeDone = make(chan struct{})
	hc.firstUDPProbeOnce = sync.Once{}
	hc.firstUDPProbeDone = make(chan struct{})
	hc.startLocked()
}

// SyncProxies incrementally updates the proxies list and only initiates background testing
// for the given target proxies (e.g., from a refreshed subscription).
func (hc *HealthChecker) SyncProxies(cfg config.HealthCheckConf, newAllProxies []*Proxy, targets []*Proxy) {
	if hc == nil {
		return
	}
	hc.mu.Lock()
	defer hc.mu.Unlock()

	hc.cfg.Store(&cfg)
	hc.proxies = newAllProxies
	hc.syncProbeLimitLocked()

	if !hc.running {
		return
	}

	newSet := make(map[*Proxy]bool, len(newAllProxies))
	for _, p := range newAllProxies {
		if p != nil {
			newSet[p] = true
		}
	}

	// 1. Terminate loops for proxies that were removed
	if hc.loops == nil {
		hc.loops = make(map[*Proxy]chan struct{})
	}
	for p, loopStop := range hc.loops {
		if !newSet[p] {
			select {
			case <-loopStop:
			default:
				close(loopStop)
			}
			delete(hc.loops, p)
		}
	}

	// 2. Filter targets: only keep non-nil targets that are in newAllProxies
	var validTargets []*Proxy
	for _, p := range targets {
		if p != nil && newSet[p] {
			validTargets = append(validTargets, p)
		}
	}

	if len(validTargets) == 0 {
		return
	}

	ctx := hc.ctx
	wg := hc.wg
	if ctx == nil || wg == nil {
		return
	}

	hc.initProgressLocked(len(validTargets))

	var targetWg sync.WaitGroup
	targetWg.Add(len(validTargets))
	safego.Go("upstream.health.syncProbeWatcher", func() {
		targetWg.Wait()
		hc.completeProgress()
	})

	for i, p := range validTargets {
		idx := i
		proxy := p
		// If proxy already has a running loop, stop its old interval so we can restart it fresh
		if oldStop, exists := hc.loops[proxy]; exists {
			select {
			case <-oldStop:
			default:
				close(oldStop)
			}
		}
		loopStop := make(chan struct{})
		hc.loops[proxy] = loopStop
		wg.Add(1)
		safego.Go("upstream.health.checkLoop", func() {
			hc.checkLoop(ctx, loopStop, proxy, idx, &targetWg, wg)
		})
	}
}

func (hc *HealthChecker) acquireProbeSem(ctx context.Context, stopCh <-chan struct{}) error {
	if hc == nil {
		return nil
	}
	hc.mu.RLock()
	lim := hc.probeLim
	hc.mu.RUnlock()
	return lim.acquire(ctx, stopCh)
}

func (hc *HealthChecker) releaseProbeSem() {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	lim := hc.probeLim
	hc.mu.RUnlock()
	lim.release()
}

// probeLimit reports the current probe worker cap (used for initial staggering).
func (hc *HealthChecker) probeLimit() int {
	if hc == nil {
		return defaultProbeConcurrency
	}
	hc.mu.RLock()
	lim := hc.probeLim
	hc.mu.RUnlock()
	return lim.getLimit()
}

// closedChan 给 nil receiver 的调用方返回一个已关闭通道(无 checker 时不拦流量)。
func closedChan() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// FirstProbeDone (聚合闸门)在任一电路首次探测成功、或全部初始探测结束后关闭。
// 调用方需要按协议等门时用 FirstTCPProbeDone / FirstUDPProbeDone。
func (hc *HealthChecker) FirstProbeDone() <-chan struct{} {
	if hc == nil {
		return closedChan()
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	if hc.firstProbeDone == nil {
		return closedChan()
	}
	return hc.firstProbeDone
}

// FirstTCPProbeDone 在至少一个节点的 TCP 电路探测成功(获准进入 TCP 转发池)、
// 或全部初始探测结束后关闭。
func (hc *HealthChecker) FirstTCPProbeDone() <-chan struct{} {
	if hc == nil {
		return closedChan()
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	if hc.firstTCPProbeDone == nil {
		return closedChan()
	}
	return hc.firstTCPProbeDone
}

// FirstUDPProbeDone 在至少一个节点的 UDP 电路探测成功、或全部初始探测结束后关闭。
func (hc *HealthChecker) FirstUDPProbeDone() <-chan struct{} {
	if hc == nil {
		return closedChan()
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	if hc.firstUDPProbeDone == nil {
		return closedChan()
	}
	return hc.firstUDPProbeDone
}

func (hc *HealthChecker) notifyFirstProbeDone() {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	hc.notifyFirstProbeDoneLocked()
}

func (hc *HealthChecker) notifyFirstProbeDoneLocked() {
	if hc.firstProbeDone != nil {
		hc.firstProbeOnce.Do(func() {
			close(hc.firstProbeDone)
		})
	}
}

func (hc *HealthChecker) notifyFirstTCPProbeDone() {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	hc.notifyFirstTCPProbeDoneLocked()
}

func (hc *HealthChecker) notifyFirstTCPProbeDoneLocked() {
	if hc.firstTCPProbeDone != nil {
		hc.firstTCPProbeOnce.Do(func() {
			close(hc.firstTCPProbeDone)
		})
	}
}

func (hc *HealthChecker) notifyFirstUDPProbeDone() {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	hc.notifyFirstUDPProbeDoneLocked()
}

func (hc *HealthChecker) notifyFirstUDPProbeDoneLocked() {
	if hc.firstUDPProbeDone != nil {
		hc.firstUDPProbeOnce.Do(func() {
			close(hc.firstUDPProbeDone)
		})
	}
}

// notifyAllFirstProbesDone 在探测被禁用/停止或初始探测全部结束时调用:
// 聚合闸门和按协议分闸门一律放行,不能有任何入口还傻等一个再也不会来的信号。
func (hc *HealthChecker) notifyAllFirstProbesDone() {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	defer hc.mu.RUnlock()
	hc.notifyAllFirstProbesDoneLocked()
}

func (hc *HealthChecker) notifyAllFirstProbesDoneLocked() {
	hc.notifyFirstProbeDoneLocked()
	hc.notifyFirstTCPProbeDoneLocked()
	hc.notifyFirstUDPProbeDoneLocked()
}

// notifyCircuitProbeDone 按探测成功的电路关闭对应的分闸门。
func (hc *HealthChecker) notifyCircuitProbeDone(circuit string) {
	switch circuit {
	case "tcp", "v4_tcp", "v6_tcp":
		hc.notifyFirstTCPProbeDone()
	case "udp", "v4_udp", "v6_udp":
		hc.notifyFirstUDPProbeDone()
	}
}

func (hc *HealthChecker) initProgress(total int) {
	hc.progressMu.Lock()
	defer hc.progressMu.Unlock()
	hc.progress = HealthCheckProgress{
		Testing:   total > 0,
		Total:     total,
		Completed: 0,
		Healthy:   0,
		Failed:    0,
	}
}

func (hc *HealthChecker) initProgressLocked(total int) {
	hc.initProgress(total)
}

func (hc *HealthChecker) recordProgressNodeDone(p *Proxy) {
	if p == nil {
		return
	}
	isHealthy := p.V4TCPAvailable() || p.V4UDPAvailable() || p.V6TCPAvailable() || p.V6UDPAvailable()

	hc.progressMu.Lock()
	defer hc.progressMu.Unlock()
	if !hc.progress.Testing {
		return
	}
	hc.progress.Completed++
	if isHealthy {
		hc.progress.Healthy++
	} else {
		hc.progress.Failed++
	}
	if hc.progress.Completed >= hc.progress.Total {
		hc.progress.Testing = false
	}
}

func (hc *HealthChecker) completeProgress() {
	hc.progressMu.Lock()
	defer hc.progressMu.Unlock()
	hc.progress.Testing = false
}

func (hc *HealthChecker) completeProgressLocked() {
	hc.completeProgress()
}

// Progress returns a snapshot of the current health check probing progress.
func (hc *HealthChecker) Progress() HealthCheckProgress {
	if hc == nil {
		return HealthCheckProgress{}
	}
	hc.progressMu.RLock()
	defer hc.progressMu.RUnlock()
	return hc.progress
}

func (hc *HealthChecker) tcpTimeout() time.Duration {
	if hc == nil {
		return 1500 * time.Millisecond
	}
	cfg := hc.cfg.Load()
	if cfg == nil {
		return 1500 * time.Millisecond
	}
	if cfg.TCPTimeoutMs > 0 {
		return time.Duration(cfg.TCPTimeoutMs) * time.Millisecond
	}
	if cfg.Timeout > 0 && cfg.Timeout != 5 {
		return time.Duration(cfg.Timeout) * time.Second
	}
	return 1500 * time.Millisecond
}

func (hc *HealthChecker) udpTimeout() time.Duration {
	if hc == nil {
		return 1000 * time.Millisecond
	}
	cfg := hc.cfg.Load()
	if cfg == nil {
		return 1000 * time.Millisecond
	}
	if cfg.UDPTimeoutMs > 0 {
		return time.Duration(cfg.UDPTimeoutMs) * time.Millisecond
	}
	if cfg.Timeout > 0 && cfg.Timeout != 5 {
		return time.Duration(cfg.Timeout) * time.Second
	}
	return 1000 * time.Millisecond
}

// HasAnyTCPAvailable reports whether at least one proxy is verified available for TCP (IPv4 or IPv6).
func (hc *HealthChecker) HasAnyTCPAvailable() bool {
	if hc == nil {
		return true
	}
	hc.mu.RLock()
	proxies := hc.proxies
	hc.mu.RUnlock()
	for _, p := range proxies {
		if p.V4TCPAvailable() || p.V6TCPAvailable() {
			return true
		}
	}
	return false
}

// HasAnyUDPAvailable reports whether at least one proxy is verified available for UDP (IPv4 or IPv6).
func (hc *HealthChecker) HasAnyUDPAvailable() bool {
	if hc == nil {
		return true
	}
	hc.mu.RLock()
	proxies := hc.proxies
	hc.mu.RUnlock()
	for _, p := range proxies {
		if p.V4UDPAvailable() || p.V6UDPAvailable() {
			return true
		}
	}
	return false
}

// ProbeAll immediately triggers an asynchronous probe on all proxies, bypassing open cooldowns
// (force=true) so a user-initiated or network-change re-probe really re-tests every node.
// Probing concurrency is bounded by the adaptive probe limiter. It is a no-op when health
// checks are disabled (or auto-disabled for a single node): probes whose results Record*
// would discard are just wasted traffic.
func (hc *HealthChecker) ProbeAll() {
	if hc == nil {
		return
	}

	hc.mu.RLock()
	proxies := hc.proxies
	parentCtx := hc.ctx
	stopCh := hc.stopCh
	hc.mu.RUnlock()
	cfg := hc.cfg.Load()

	// Respect the same disable rules as startLocked: probing when health checks are off
	// (or auto-disabled for a single node) would burn traffic while Record* discards
	// every result. A freshly constructed checker that has not started its loops yet is
	// still allowed to probe (tests and initial warm-up rely on that).
	if cfg == nil || !cfg.Enabled || (cfg.AutoDisableSingle && len(proxies) <= 1) {
		return
	}

	if parentCtx == nil || stopCh == nil || len(proxies) == 0 {
		return
	}

	hc.initProgress(len(proxies))

	var allWg sync.WaitGroup
	allWg.Add(len(proxies))

	for _, p := range proxies {
		proxy := p
		safego.Go("upstream.health.probeOnNetworkChange", func() {
			defer allWg.Done()
			hc.checkProxyWithContext(parentCtx, stopCh, proxy, true)
			hc.recordProgressNodeDone(proxy)
		})
	}

	safego.Go("upstream.health.probeAllWatcher", func() {
		allWg.Wait()
		hc.completeProgress()
	})
}

func (hc *HealthChecker) checkLoop(ctx context.Context, stopCh <-chan struct{}, p *Proxy, idx int, initialWg *sync.WaitGroup, wg *sync.WaitGroup) {
	if wg != nil {
		defer wg.Done()
	}

	// Stagger initial delays: Proxy 0 starts at 0ms delay, the next ones with
	// 15ms per node, so a large auto-scaled concurrency does not fire all probes
	// in the same instant. Nodes beyond the current probe limit wait naturally.
	var initialDelay time.Duration
	if idx > 0 && idx < hc.probeLimit() {
		initialDelay = time.Duration(idx*15) * time.Millisecond
	}

	if initialDelay > 0 {
		initialTimer := time.NewTimer(initialDelay)
		defer initialTimer.Stop()
		select {
		case <-initialTimer.C:
		case <-stopCh:
			if initialWg != nil {
				initialWg.Done()
			}
			return
		case <-ctx.Done():
			if initialWg != nil {
				initialWg.Done()
			}
			return
		}
	}

	hc.checkProxyWithContext(ctx, stopCh, p, false)
	hc.recordProgressNodeDone(p)
	if initialWg != nil {
		initialWg.Done()
	}

	intervalTimer := time.NewTimer(time.Minute)
	defer intervalTimer.Stop()

	for {
		cfg := hc.cfg.Load()
		interval := time.Duration(cfg.Interval) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		// 熄屏待机时自适应退避 (10 分钟): 避免在口袋休眠时频繁激活蜂窝/Wi-Fi 基带射频
		if !hc.IsScreenOn() {
			if interval < 10*time.Minute {
				interval = 10 * time.Minute
			}
		}
		intervalTimer.Reset(interval)

		select {
		case <-intervalTimer.C:
		case <-stopCh:
			return
		case <-ctx.Done():
			return
		}

		// 熄屏期间跳过主动网络探测, 亮屏时通过 SetScreenState 触发 ProbeAll 全量补测
		if !hc.IsScreenOn() {
			continue
		}

		hc.checkProxyWithContext(ctx, stopCh, p, false)
	}
}

// checkProxy probes a proxy. TCP and UDP use independent circuits.
func (hc *HealthChecker) checkProxy(p *Proxy) {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	ctx := hc.ctx
	stopCh := hc.stopCh
	hc.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}
	hc.checkProxyWithContext(ctx, stopCh, p, false)
}

func (hc *HealthChecker) checkProxyWithContext(ctx context.Context, stopCh <-chan struct{}, p *Proxy, force bool) {
	if p == nil {
		return
	}
	select {
	case <-stopCh:
		return
	case <-ctx.Done():
		return
	default:
	}

	if err := hc.acquireProbeSem(ctx, stopCh); err != nil {
		return
	}
	defer hc.releaseProbeSem()

	allowV4 := hc.allowIPv4.Load()
	allowV6 := hc.allowIPv6.Load()

	var wg sync.WaitGroup

	if allowV4 {
		if p.SchemeSupportsUDP() && !p.udpHealth.IsManuallyDisabled() {
			wg.Add(1)
			safego.Go("upstream.health.probeUDP", func() {
				defer wg.Done()
				hc.checkProxyUDPWithContext(ctx, stopCh, p, force)
			})
		}
		if !p.health.IsManuallyDisabled() {
			wg.Add(1)
			safego.Go("upstream.health.probeTCP", func() {
				defer wg.Done()
				hc.checkProxyTCPWithContext(ctx, stopCh, p, force)
			})
		}
	}
	if allowV6 {
		if pin := p.IPv6Pin(); pin == nil || *pin {
			wg.Add(1)
			safego.Go("upstream.health.probeIPv6", func() {
				defer wg.Done()
				hc.checkProxyIPv6WithContext(ctx, stopCh, p, force)
			})
		}
	}

	wg.Wait()
}

// IPv6ProbeDefaultTarget is the default Anycast IPv6 probe target (Cloudflare public DNS IPv6).
const IPv6ProbeDefaultTarget = "2606:4700:4700::1111"

// probeIPv6 actively probes whether proxy p can connect to an IPv6 destination.
// It connects to IPv6ProbeDefaultTarget:80 and sends an HTTP request.
// If the node lacks country code or exit IP, it requests /cdn-cgi/trace on Cloudflare Anycast IPv6
// so that real exit IP and geo location are discovered over IPv6.
// markV6TCPFailed marks a node's IPv6 capability as unsupported only if IPv6 UDP is not working.
func markV6TCPFailed(p *Proxy) {
	if !p.IsIPv6Pinned() {
		if !p.v6UDPHealth.IsAvailable() || p.v6UDPHealth.Latency() == 0 {
			p.SetIPv6Capability(IPv6CapUnsupported)
		}
	}
}

// markV6UDPFailed marks a node's IPv6 capability as unsupported only if IPv6 TCP is not working.
func markV6UDPFailed(p *Proxy) {
	if !p.IsIPv6Pinned() {
		if !p.v6Health.IsAvailable() || p.v6Health.Latency() == 0 {
			p.SetIPv6Capability(IPv6CapUnsupported)
		}
	}
}

// probeIPv6 actively probes whether proxy p can connect to an IPv6 destination.
// It connects to IPv6ProbeDefaultTarget:80 and sends an HTTP request.
// If the node lacks country code or exit IP, it requests /cdn-cgi/trace on Cloudflare Anycast IPv6
// so that real exit IP and geo location are discovered over IPv6.
// An error or timeout sets IPv6CapUnsupported (if UDP is also down); a valid response sets IPv6CapSupported.
func probeIPv6(ctx context.Context, p *Proxy) (time.Duration, error) {
	if p == nil {
		return 0, errors.New("nil proxy")
	}
	if pin := p.IPv6Pin(); pin != nil && !*pin {
		return 0, errors.New("ipv6 disabled by configuration")
	}
	start := time.Now()
	conn, err := p.Connect(ctx, IPv6ProbeDefaultTarget, 80)
	if err != nil {
		markV6TCPFailed(p)
		return 0, err
	}
	defer conn.Close()

	dl := time.Now().Add(3 * time.Second)
	if ctxDl, ok := ctx.Deadline(); ok && ctxDl.Before(dl) {
		dl = ctxDl
	}
	_ = conn.SetDeadline(dl)

	needGeo := p.CountryCode() == "" || p.ExitIPv6() == ""
	path := "/generate_204"
	if needGeo {
		path = "/cdn-cgi/trace"
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: cp.cloudflare.com\r\nUser-Agent: SmartProxy/1.0\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		markV6TCPFailed(p)
		return 0, err
	}

	br := bufio.NewReader(conn)
	reqObj, _ := http.NewRequestWithContext(ctx, "GET", "http://cp.cloudflare.com"+path, nil)
	resp, rErr := http.ReadResponse(br, reqObj)
	if rErr != nil {
		markV6TCPFailed(p)
		return 0, rErr
	}
	defer resp.Body.Close()

	if path == "/generate_204" {
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			markV6TCPFailed(p)
			return 0, fmt.Errorf("unexpected status code: %d, expected 204", resp.StatusCode)
		}
	} else if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		markV6TCPFailed(p)
		return 0, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	if needGeo {
		buf, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		if isIPv4 := parseAndSaveGeoIPv6(p, buf); isIPv4 {
			markV6TCPFailed(p)
			return 0, fmt.Errorf("ipv6 probe connected via ipv4 egress, not ipv6")
		}
	}

	lat := time.Since(start)
	if !p.IsIPv6Pinned() {
		p.SetIPv6Capability(IPv6CapSupported)
	}
	return lat, nil
}

// probeIPv6UDP actively probes whether proxy p can relay IPv6 UDP traffic (DNS to 2606:4700:4700::1111:53).
func probeIPv6UDP(ctx context.Context, p *Proxy) (time.Duration, error) {
	if p == nil {
		return 0, errors.New("nil proxy")
	}
	if !p.SchemeSupportsUDP() {
		return 0, errors.New("scheme does not support UDP")
	}
	start := time.Now()
	conn, err := p.UDPAssociate(ctx, IPv6ProbeDefaultTarget, 53)
	if err != nil {
		markV6UDPFailed(p)
		return 0, err
	}
	defer conn.Close()
	lat, err := verifyUDPRelay(ctx, conn, net.JoinHostPort(IPv6ProbeDefaultTarget, "53"), "dns.google", 3*time.Second)
	if err != nil {
		markV6UDPFailed(p)
		return 0, err
	}
	if lat <= 0 {
		lat = time.Since(start)
	}
	if p.CountryCode() == "" || p.ExitIPv6() == "" {
		_ = discoverGeoViaUDP(ctx, p, true)
	}
	if !p.IsIPv6Pinned() {
		p.SetIPv6Capability(IPv6CapSupported)
	}
	return lat, nil
}

func (hc *HealthChecker) checkProxyIPv6(p *Proxy) {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	ctx := hc.ctx
	stopCh := hc.stopCh
	hc.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}
	hc.checkProxyIPv6WithContext(ctx, stopCh, p, false)
}

func (hc *HealthChecker) checkProxyIPv6WithContext(parentCtx context.Context, stopCh <-chan struct{}, p *Proxy, force bool) {
	if p == nil {
		return
	}
	if pin := p.IPv6Pin(); pin != nil && !*pin {
		return
	}
	cfg := hc.cfg.Load()

	var innerWg sync.WaitGroup
	probedTCP, probedUDP := false, false

	if !p.v6Health.IsManuallyDisabled() {
		p.v6Health.mu.RLock()
		tcpState := p.v6Health.state
		tcpOpenSince := p.v6Health.openSince
		p.v6Health.mu.RUnlock()

		shouldProbeTCP := true
		if !force && tcpState == StateOpen && cfg != nil {
			if time.Since(tcpOpenSince) < time.Duration(cfg.OpenCoolDown)*time.Second {
				shouldProbeTCP = false
			}
		}
		if shouldProbeTCP {
			probedTCP = true
			innerWg.Add(1)
			safego.Go("upstream.health.probeV6TCP", func() {
				defer innerWg.Done()
				ctx, cancel := context.WithTimeout(parentCtx, hc.tcpTimeout())
				defer cancel()
				lat, err := probeIPv6(ctx, p)
				if err == nil {
					hc.RecordV6Success(p, lat)
				} else {
					hc.RecordV6Failure(p, err)
				}
			})
		}
	}

	if p.SchemeSupportsUDP() && !p.v6UDPHealth.IsManuallyDisabled() {
		p.v6UDPHealth.mu.RLock()
		udpState := p.v6UDPHealth.state
		udpOpenSince := p.v6UDPHealth.openSince
		p.v6UDPHealth.mu.RUnlock()

		shouldProbeUDP := true
		if !force && udpState == StateOpen && cfg != nil {
			if time.Since(udpOpenSince) < time.Duration(cfg.OpenCoolDown)*time.Second {
				shouldProbeUDP = false
			}
		}
		if shouldProbeUDP {
			probedUDP = true
			innerWg.Add(1)
			safego.Go("upstream.health.probeV6UDP", func() {
				defer innerWg.Done()
				ctx, cancel := context.WithTimeout(parentCtx, hc.udpTimeout())
				defer cancel()
				uLat, uErr := probeIPv6UDP(ctx, p)
				if uErr == nil {
					hc.RecordV6UDPSuccess(p, uLat)
				} else {
					hc.RecordV6UDPFailure(p, uErr)
				}
			})
		}
	}

	innerWg.Wait()

	// Derive the IPv6 capability only after both circuits finished probing. The probes
	// used to write it from inside their goroutines, so a failing circuit could override
	// the other circuit's just-reported success before RecordV6*Success had updated its
	// latency (markV6*Failed treats a zero/unavailable sibling circuit as "both down").
	// Resolving here makes the last write authoritative and race-free.
	if (probedTCP || probedUDP) && !p.IsIPv6Pinned() {
		tcpOK := p.v6Health.IsAvailable()
		udpOK := p.SchemeSupportsUDP() && p.v6UDPHealth.IsAvailable()
		if tcpOK || udpOK {
			p.SetIPv6Capability(IPv6CapSupported)
		} else {
			p.SetIPv6Capability(IPv6CapUnsupported)
		}
	}
}

// ProbeIPv6 actively tests whether a proxy can route IPv6 traffic.
func (hc *HealthChecker) ProbeIPv6(ctx context.Context, p *Proxy) (time.Duration, error) {
	return probeIPv6(ctx, p)
}

// ProbeIPv6UDP actively tests whether a proxy can route IPv6 UDP traffic.
func (hc *HealthChecker) ProbeIPv6UDP(ctx context.Context, p *Proxy) (time.Duration, error) {
	return probeIPv6UDP(ctx, p)
}

// probeTCP executes an HTTP GET probe through proxy p to targetURL and returns the round-trip latency.
func probeTCP(ctx context.Context, p *Proxy, targetURL string) (time.Duration, error) {
	if targetURL == "" {
		targetURL = "http://cp.cloudflare.com/generate_204"
	}
	start := time.Now()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port := 80
			if pt := parsePort(portStr); pt > 0 {
				port = pt
			}
			return p.Connect(ctx, host, port)
		},
		ResponseHeaderTimeout: 10 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Connection", "close")
	req.Header.Set("User-Agent", "SmartProxy-Probe/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	if len(body) > 0 {
		parseAndSaveGeo(p, body)
	}

	return time.Since(start), nil
}

func parseAndSaveGeo(p *Proxy, body []byte) {
	if p == nil || len(body) == 0 {
		return
	}
	var exitIP, loc string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			exitIP = strings.TrimPrefix(line, "ip=")
		} else if strings.HasPrefix(line, "loc=") {
			loc = strings.ToUpper(strings.TrimPrefix(line, "loc="))
		}
	}
	if loc != "" && loc != "XX" {
		p.SetCountryCode(loc)
	}
	if exitIP != "" {
		if strings.Contains(exitIP, ":") {
			p.SetExitIPv6(exitIP)
		} else {
			p.SetExitIPv4(exitIP)
		}
	}
}

func parseAndSaveGeoIPv6(p *Proxy, body []byte) (isIPv4Egress bool) {
	if p == nil || len(body) == 0 {
		return false
	}
	var exitIP, loc string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ip=") {
			exitIP = strings.TrimPrefix(line, "ip=")
		} else if strings.HasPrefix(line, "loc=") {
			loc = strings.ToUpper(strings.TrimPrefix(line, "loc="))
		}
	}
	if loc != "" && loc != "XX" {
		p.SetCountryCode(loc)
	}
	if exitIP != "" {
		if strings.Contains(exitIP, ":") {
			p.SetExitIPv6(exitIP)
			return false
		}
		// Probe was sent to an IPv6 target, but Cloudflare saw an IPv4 egress IP.
		// That means the proxy node routed traffic via an IPv4 gateway,
		// and does not possess genuine IPv6 external egress.
		p.SetExitIPv4(exitIP)
		return true
	}
	return false
}

// discoverGeoViaUDP queries OpenDNS for the proxy's public exit IP and resolves its country code via Cymru DNS TXT.
func discoverGeoViaUDP(ctx context.Context, p *Proxy, v6 bool) error {
	if p == nil || !p.SchemeSupportsUDP() {
		return errors.New("udp not supported")
	}
	dnsServer := "208.67.222.222:53"
	targetHost := "208.67.222.222"
	qType := dns.TypeA
	if v6 {
		dnsServer = "[2620:0:ccc::2]:53"
		targetHost = "2620:0:ccc::2"
		qType = dns.TypeAAAA
	}
	conn, err := p.UDPAssociate(ctx, targetHost, 53)
	if err != nil {
		return err
	}
	defer conn.Close()

	timeout := 4 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	query := new(dns.Msg)
	query.SetQuestion("myip.opendns.com.", qType)
	packed, err := query.Pack()
	if err != nil {
		return err
	}
	txid := query.Id

	host, portStr, err := net.SplitHostPort(dnsServer)
	if err != nil {
		return err
	}
	port := parsePort(portStr)

	if _, err := conn.Write(buildUDPFrame(host, port, packed)); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	payload, err := parseUDPFrame(buf[:n])
	if err != nil {
		return err
	}
	var resp dns.Msg
	if err := resp.Unpack(payload); err != nil {
		return err
	}
	if resp.Id != txid || !resp.Response {
		return errors.New("invalid dns response")
	}

	var exitIP string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && !v6 {
			exitIP = a.A.String()
			break
		}
		if aaaa, ok := rr.(*dns.AAAA); ok && v6 {
			exitIP = aaaa.AAAA.String()
			break
		}
	}
	if exitIP == "" {
		return errors.New("no exit ip in dns response")
	}

	countryCode := queryCymruCountry(conn, host, port, exitIP)
	if countryCode != "" && countryCode != "XX" {
		p.SetCountryCode(countryCode)
	}
	if exitIP != "" {
		if v6 {
			p.SetExitIPv6(exitIP)
		} else {
			p.SetExitIPv4(exitIP)
		}
	}
	return nil
}

func queryCymruCountry(conn net.Conn, dnsHost string, dnsPort int, ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	var domain string
	if ip4 := ip.To4(); ip4 != nil {
		domain = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", ip4[3], ip4[2], ip4[1], ip4[0])
	} else {
		ip16 := ip.To16()
		var nibbles []string
		for i := len(ip16) - 1; i >= 0; i-- {
			nibbles = append(nibbles, fmt.Sprintf("%x", ip16[i]&0x0f), fmt.Sprintf("%x", ip16[i]>>4))
		}
		domain = strings.Join(nibbles, ".") + ".origin6.asn.cymru.com."
	}

	query := new(dns.Msg)
	query.SetQuestion(domain, dns.TypeTXT)
	packed, err := query.Pack()
	if err != nil {
		return ""
	}
	txid := query.Id

	if _, err := conn.Write(buildUDPFrame(dnsHost, dnsPort, packed)); err != nil {
		return ""
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	payload, err := parseUDPFrame(buf[:n])
	if err != nil {
		return ""
	}
	var resp dns.Msg
	if err := resp.Unpack(payload); err != nil || resp.Id != txid {
		return ""
	}

	for _, rr := range resp.Answer {
		if txt, ok := rr.(*dns.TXT); ok && len(txt.Txt) > 0 {
			parts := strings.Split(txt.Txt[0], "|")
			if len(parts) >= 3 {
				cc := strings.TrimSpace(parts[2])
				if len(cc) == 2 {
					return strings.ToUpper(cc)
				}
			}
		}
	}
	return ""
}

// ProbeTCP actively probes a proxy over TCP by executing an HTTP GET to the configured
// probe URL (or default http://cp.cloudflare.com/generate_204), returning the round-trip latency.
// If the node's country code or exit IP has not been discovered yet, it attempts cdn-cgi/trace
// first so that both health status and real geo location are resolved.
func (hc *HealthChecker) ProbeTCP(ctx context.Context, p *Proxy) (time.Duration, error) {
	probeURL := "http://cp.cloudflare.com/generate_204"
	if hc != nil {
		if cfg := hc.cfg.Load(); cfg != nil && cfg.URL != "" {
			probeURL = cfg.URL
		}
	}
	if p != nil && (p.CountryCode() == "" || p.ExitIPv4() == "") && probeURL == "http://cp.cloudflare.com/generate_204" {
		probeURL = "http://cp.cloudflare.com/cdn-cgi/trace"
	}
	return probeTCP(ctx, p, probeURL)
}

// ProbeUDP actively probes a node's UDP relay with an end-to-end DNS query, returning
// the round-trip latency and classifying its capability on success.
func (hc *HealthChecker) ProbeUDP(ctx context.Context, p *Proxy) (time.Duration, error) {
	if !p.SchemeSupportsUDP() {
		return 0, fmt.Errorf("proxy scheme %s does not support UDP", p.Scheme)
	}
	latency, conn, err := hc.probeUDP(p, ctx)
	if err != nil {
		p.noteUDPCapabilityFailure()
		return 0, err
	}
	defer conn.Close()
	p.classifyUDPCapability(conn)
	if p.CountryCode() == "" || p.ExitIPv4() == "" {
		_ = discoverGeoViaUDP(ctx, p, false)
	}
	return latency, nil
}

func (hc *HealthChecker) checkProxyTCP(p *Proxy) {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	ctx := hc.ctx
	stopCh := hc.stopCh
	hc.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}
	hc.checkProxyTCPWithContext(ctx, stopCh, p, false)
}

// checkProxyTCPWithContext probes the TCP circuit. force skips the open cool-down so an
// explicit re-probe (ProbeAll/TriggerNodeReprobe) really re-tests tripped nodes.
func (hc *HealthChecker) checkProxyTCPWithContext(parentCtx context.Context, stopCh <-chan struct{}, p *Proxy, force bool) {
	// A manually-disabled TCP circuit is not probed, mirroring the UDP gate: the user (or
	// the udp_in_tcp node default) pinned it down, so probing is wasted and, for udp_in_tcp
	// nodes, would exercise the plaintext framed carrier that the pin is protecting against.
	// Releasing the circuit (action=auto) or forcing it up (action=enable) resumes TCP probing.
	if p == nil || p.health.IsManuallyDisabled() {
		return
	}

	cfg := hc.cfg.Load()

	p.health.mu.RLock()
	state := p.health.state
	openSince := p.health.openSince
	p.health.mu.RUnlock()

	if !force && state == StateOpen && cfg != nil {
		if time.Since(openSince) < time.Duration(cfg.OpenCoolDown)*time.Second {
			return
		}
	}

	timeout := hc.tcpTimeout()
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	latency, err := hc.ProbeTCP(ctx, p)
	if err == nil {
		hc.RecordSuccess(p, latency)
	} else {
		hc.RecordFailure(p, err)
	}
	hc.notifyNodeProbed(p)
}

// checkProxyUDP actively probes a node's UDP relay with a DNS query, feeding the
// independent udpHealth circuit. It honors the same open-cool-down gate as the TCP probe.
func (hc *HealthChecker) checkProxyUDP(p *Proxy) {
	if hc == nil {
		return
	}
	hc.mu.RLock()
	ctx := hc.ctx
	stopCh := hc.stopCh
	hc.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}
	hc.checkProxyUDPWithContext(ctx, stopCh, p, false)
}

// checkProxyUDPWithContext probes the UDP circuit. force skips the open cool-down for
// explicit re-probes, matching checkProxyTCPWithContext.
func (hc *HealthChecker) checkProxyUDPWithContext(parentCtx context.Context, stopCh <-chan struct{}, p *Proxy, force bool) {
	// A manually-disabled UDP circuit is not probed: the user (or the plugin-node default)
	// pinned it down, so probing is wasted and, for plugin nodes, would defeat the "UDP
	// down until the user releases it" intent. Releasing the circuit (action=auto) or
	// forcing it up (action=enable) resumes UDP probing.
	if p == nil || p.udpHealth.IsManuallyDisabled() {
		return
	}

	cfg := hc.cfg.Load()

	p.udpHealth.mu.RLock()
	state := p.udpHealth.state
	openSince := p.udpHealth.openSince
	p.udpHealth.mu.RUnlock()

	if !force && state == StateOpen && cfg != nil {
		if time.Since(openSince) < time.Duration(cfg.OpenCoolDown)*time.Second {
			return
		}
	}

	timeout := hc.udpTimeout()
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	latency, err := hc.ProbeUDP(ctx, p)
	if err != nil {
		hc.RecordUDPFailure(p, err)
		return
	}
	hc.RecordUDPSuccess(p, latency)
}

// probeUDP sends a real DNS A query through the proxy's UDP relay and requires a valid
// DNS response. It reuses the normal relay path (p.UDPAssociate), so the probe exercises
// exactly the route real UDP traffic takes: standard SOCKS5 UDP ASSOCIATE with the raw
// fallback for socks5, the raw relay for udp_only, and the ss UDP relay for ss://. A DNS
// response (matching TXID + QR bit) proves the node's UDP relay is alive end to end.
//
// On success the established conn is returned (not closed) so the caller can classify the
// relay type (standard vs raw) before closing it; on any failure the conn is closed here.
func (hc *HealthChecker) probeUDP(p *Proxy, ctx context.Context) (time.Duration, net.Conn, error) {
	dnsServer := ""
	domain := ""
	if hc != nil {
		if cfg := hc.cfg.Load(); cfg != nil {
			dnsServer = cfg.UDPProbeDNS
			domain = cfg.UDPProbeDomain
		}
	}
	if dnsServer == "" {
		dnsServer = "1.1.1.1:53"
	}
	if domain == "" {
		domain = "dns.google"
	}
	host, portStr, err := net.SplitHostPort(dnsServer)
	if err != nil {
		return 0, nil, fmt.Errorf("invalid udp_probe_dns %q: %w", dnsServer, err)
	}
	port := 53
	if p := parsePort(portStr); p > 0 {
		port = p
	}

	conn, err := p.UDPAssociate(ctx, host, port)
	if err != nil {
		return 0, nil, err
	}
	// timeout=0:探针调用方自己带 deadline(见 checkProxyUDP),保持历史 10s 兜底。
	latency, err := verifyUDPRelay(ctx, conn, dnsServer, domain, 0)
	if err != nil {
		conn.Close()
		return 0, nil, err
	}
	return latency, conn, nil
}

// verifyUDPRelay 在一条已建立的 UDP 中继上发真实 DNS A 查询并校验应答(TXID 一致、QR=1),
// 证明中继端到端活着。标准 ASSOCIATE 的握手成功只说明服务端接受命令;raw 中继的本地
// DialUDP 更是永远成功(fire-and-forget)——只有真实问答才算数。健康探针和真实流量路径
// (rawFallback 碰运气回落的验证)共用这一份。
//
// timeout 只在 ctx 没有 deadline 时生效(0 表示 10s 兜底):真实流量路径用更紧的预算,
// 黑洞 raw 中继必须快速失败让选路换下一个,不能占着连接干等。
//
// 成功时清除 conn 上的 deadline,调用方可直接把连接交给业务;失败时不关连接,由调用方关闭。
func verifyUDPRelay(ctx context.Context, conn net.Conn, dnsServer, domain string, timeout time.Duration) (time.Duration, error) {
	if dnsServer == "" {
		dnsServer = "1.1.1.1:53"
	}
	if domain == "" {
		domain = "dns.google"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	host, portStr, err := net.SplitHostPort(dnsServer)
	if err != nil {
		return 0, fmt.Errorf("invalid udp probe dns %q: %w", dnsServer, err)
	}
	port := 53
	if pp := parsePort(portStr); pp > 0 {
		port = pp
	}

	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	packed, err := query.Pack()
	if err != nil {
		return 0, err
	}
	txid := query.Id

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(timeout))
	}
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stop()

	start := time.Now()
	if _, err := conn.Write(buildUDPFrame(host, port, packed)); err != nil {
		return 0, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	latency := time.Since(start)

	payload, err := parseUDPFrame(buf[:n])
	if err != nil {
		return 0, err
	}
	var resp dns.Msg
	if err := resp.Unpack(payload); err != nil {
		return 0, fmt.Errorf("invalid DNS response: %w", err)
	}
	if resp.Id != txid || !resp.Response {
		return 0, fmt.Errorf("invalid DNS response (id=%d, response=%v)", resp.Id, resp.Response)
	}
	conn.SetDeadline(time.Time{})
	return latency, nil
}

// buildUDPFrame wraps a payload in a SOCKS5 UDP relay header (RSV=0, FRAG=0, ATYP
// addr + port) addressed to host:port — the same framing internal/udp uses on the wire.
func buildUDPFrame(host string, port int, payload []byte) []byte {
	addr := encodeSocks5Addr(host, port)
	frame := make([]byte, 3+len(addr)+len(payload))
	copy(frame[3:], addr)
	copy(frame[3+len(addr):], payload)
	return frame
}

// parseUDPFrame strips a SOCKS5 UDP relay header and returns the payload. The header is
// RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT, so the payload starts at 3 + 1 + addr+port.
func parseUDPFrame(frame []byte) ([]byte, error) {
	if len(frame) < 4 {
		return nil, errors.New("short UDP frame")
	}
	if frame[0] != 0 || frame[1] != 0 || frame[2] != 0 {
		return nil, fmt.Errorf("bad UDP frame header: rsv/frag=%d %d %d", frame[0], frame[1], frame[2])
	}
	atyp := frame[3]
	var hdrLen int // ATYP + addr + port
	switch atyp {
	case 0x01:
		hdrLen = 1 + 4 + 2
	case 0x04:
		hdrLen = 1 + 16 + 2
	case 0x03:
		if len(frame) < 5 {
			return nil, errors.New("short UDP frame")
		}
		hdrLen = 1 + 1 + int(frame[4]) + 2
	default:
		return nil, fmt.Errorf("unsupported UDP frame address type: %d", atyp)
	}
	if len(frame) < 3+hdrLen {
		return nil, errors.New("short UDP frame")
	}
	return frame[3+hdrLen:], nil
}

// RecordSuccess records a TCP probe success on the TCP circuit (p.health).
func (hc *HealthChecker) RecordSuccess(p *Proxy, latency time.Duration) {
	hc.recordSuccess(p, &p.health, "tcp", latency)
}

// RecordUDPSuccess records a UDP probe success on the independent UDP circuit (p.udpHealth).
func (hc *HealthChecker) RecordUDPSuccess(p *Proxy, latency time.Duration) {
	hc.recordSuccess(p, &p.udpHealth, "udp", latency)
}

// RecordFailure records a TCP failure on the TCP circuit (p.health).
func (hc *HealthChecker) RecordFailure(p *Proxy, err error) {
	hc.recordFailure(p, &p.health, "tcp", err)
}

// RecordUDPFailure records a UDP failure on the independent UDP circuit (p.udpHealth).
func (hc *HealthChecker) RecordUDPFailure(p *Proxy, err error) {
	hc.recordFailure(p, &p.udpHealth, "udp", err)
}

// RecordV6Success records an IPv6 TCP success on the IPv6 TCP circuit (p.v6Health).
func (hc *HealthChecker) RecordV6Success(p *Proxy, latency time.Duration) {
	hc.recordSuccess(p, &p.v6Health, "v6_tcp", latency)
}

// RecordV6Failure records an IPv6 TCP failure on the IPv6 TCP circuit (p.v6Health).
func (hc *HealthChecker) RecordV6Failure(p *Proxy, err error) {
	hc.recordFailure(p, &p.v6Health, "v6_tcp", err)
}

// RecordV6UDPSuccess records an IPv6 UDP success on the IPv6 UDP circuit (p.v6UDPHealth).
func (hc *HealthChecker) RecordV6UDPSuccess(p *Proxy, latency time.Duration) {
	hc.recordSuccess(p, &p.v6UDPHealth, "v6_udp", latency)
}

// RecordV6UDPFailure records an IPv6 UDP failure on the IPv6 UDP circuit (p.v6UDPHealth).
func (hc *HealthChecker) RecordV6UDPFailure(p *Proxy, err error) {
	hc.recordFailure(p, &p.v6UDPHealth, "v6_udp", err)
}

func (hc *HealthChecker) recordSuccess(p *Proxy, ph *ProxyHealth, circuit string, latency time.Duration) {
	cfg := hc.cfg.Load()
	if !cfg.Enabled {
		return
	}
	ph.mu.Lock()
	defer ph.mu.Unlock()

	ph.lastAttempt = time.Now()
	ph.verified = true
	if latency > 0 {
		if ph.latency == 0 {
			ph.latency = latency
		} else {
			ph.latency = (ph.latency*3 + latency) / 4
		}
	}
	if ph.manual != nil {
		// Manually pinned: keep refreshing latency/lastAttempt but never move state.
		return
	}

	switch ph.state {
	case StateClosed:
		ph.consecutiveFailures = 0
		hc.notifyFirstProbeDone()
		hc.notifyCircuitProbeDone(circuit)
	case StateOpen:
		// checkProxy skips probing while Open and inside the cool-down, so reaching here
		// means the cool-down has passed and this probe succeeded — the node is recovering.
		ph.consecutiveSuccesses = 1
		if ph.consecutiveSuccesses >= cfg.SuccessesThreshold {
			ph.state = StateClosed
			ph.consecutiveFailures = 0
			ph.consecutiveSuccesses = 0
			slog.Info("proxy recovered", "url", MaskProxyURL(p.URL), "circuit", circuit, "latency", latency)
		} else {
			ph.state = StateHalfOpen
			slog.Info("proxy circuit half-open on probe success", "url", MaskProxyURL(p.URL), "circuit", circuit, "latency", latency)
		}
		hc.notifyFirstProbeDone()
		hc.notifyCircuitProbeDone(circuit)
	case StateHalfOpen:
		ph.consecutiveSuccesses++
		if ph.consecutiveSuccesses >= cfg.SuccessesThreshold {
			ph.state = StateClosed
			ph.consecutiveFailures = 0
			ph.consecutiveSuccesses = 0
			slog.Info("proxy recovered", "url", MaskProxyURL(p.URL), "circuit", circuit, "latency", latency)
		}
		hc.notifyFirstProbeDone()
		hc.notifyCircuitProbeDone(circuit)
	}
}

func (hc *HealthChecker) recordFailure(p *Proxy, ph *ProxyHealth, circuit string, err error) {
	cfg := hc.cfg.Load()
	if !cfg.Enabled {
		return
	}
	ph.mu.Lock()
	defer ph.mu.Unlock()

	ph.lastAttempt = time.Now()
	if ph.manual != nil {
		// Manually pinned: keep refreshing lastAttempt but never move state.
		return
	}

	switch ph.state {
	case StateClosed:
		ph.consecutiveFailures++
		if ph.consecutiveFailures >= cfg.FailuresThreshold {
			ph.state = StateOpen
			ph.openSince = time.Now()
			slog.Warn("proxy circuit opened", "url", MaskProxyURL(p.URL), "circuit", circuit, "failures", ph.consecutiveFailures, "error", err)
		}
	case StateOpen:
		// A probe was attempted after cool-down passed, but it failed again.
		// Keep the circuit Open, renew openSince to restart the cool-down window.
		ph.openSince = time.Now()
		ph.consecutiveFailures++
		slog.Warn("proxy circuit probe failed while open, renewing cool-down", "url", MaskProxyURL(p.URL), "circuit", circuit, "failures", ph.consecutiveFailures, "error", err)
	case StateHalfOpen:
		ph.state = StateOpen
		ph.openSince = time.Now()
		ph.consecutiveSuccesses = 0
		ph.consecutiveFailures++
		slog.Warn("proxy circuit re-opened", "url", MaskProxyURL(p.URL), "circuit", circuit, "failures", ph.consecutiveFailures, "error", err)
	}
}
