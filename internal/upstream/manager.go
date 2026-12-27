package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"smartproxy/internal/config"
	"smartproxy/internal/rules"
	"smartproxy/internal/safego"
	"smartproxy/internal/singbox"
	"smartproxy/internal/trace"
)

// transport 区分 IPv4/IPv6 下 TCP 建连与 UDP 关联四条独立的选路路径。
type transport int

const (
	transportV4TCP transport = iota
	transportV4UDP
	transportV6TCP
	transportV6UDP
	// transportCount 是路径总数,用来给 Manager.order 定长。
	transportCount
)

const (
	transportTCP = transportV4TCP
	transportUDP = transportV4UDP
)

// latencyOf 返回该路径该看哪个电路的延迟样本。
func (t transport) latencyOf(p *Proxy) time.Duration {
	switch t {
	case transportV4UDP:
		return p.udpHealth.Latency()
	case transportV6TCP:
		return p.v6Health.Latency()
	case transportV6UDP:
		return p.v6UDPHealth.Latency()
	default:
		return p.health.Latency()
	}
}

// availableFor 按路径自己的电路判定节点能不能进候选集。
func (t transport) availableFor(p *Proxy) bool {
	switch t {
	case transportV4UDP:
		return p.V4UDPAvailable()
	case transportV6TCP:
		return p.V6TCPAvailable()
	case transportV6UDP:
		return p.V6UDPAvailable()
	default:
		return p.V4TCPAvailable()
	}
}

// rotationState 是单条路径自己的选路状态,两条路径各持一份(Manager.order)。共用会让
// UDP 关联把 TCP 的顺序顶偏(轮转指针)或者把 TCP 的候选带拽走(band 快照),两者都
// 不可复现地取决于当时的流量配比——DNS 走得勤的时候尤其明显。
type rotationState struct {
	// rr 是轮转指针:round_robin 在全体节点上转,latency 只在候选带内转。每建一条
	// 新连接推进一格,负载就是这么摊开的。
	rr atomic.Uint64
	// band 是 latency 策略上一拍的候选带快照(指针身份,不可变),只用来给带缘加
	// 滞回:带内成员要烂过"退出线"才被踢,带外节点够到"进入线"才能进。没有这层,
	// EWMA 在带线附近抖一下成员就进进出出,轮转集合每拍都变,出口 IP 集合反而不稳。
	// 配置重载会重建整个 Proxy 对象,旧快照的身份一个都对不上,自动按当前数据重建。
	band atomic.Pointer[bandSnapshot]
}

// bandSnapshot 是候选带成员的不可变快照,按当时的有效延迟次序存放;选路只认指针身份。
type bandSnapshot struct {
	members []*Proxy
}

// rrStart 推进轮转指针并返回本次起点 [0,n)。取模必须留在 uint64 里:计数器回绕那一拍
// Add(1) 返回 0,Add(1)-1 在 uint64 下下溢成 MaxUint64,先转 int 就是 -1,拿去索引
// 切片直接 panic。前 2^64 次选择与"调用序号 mod n"完全一致,回绕那一拍落在
// (2^64-1) mod n——要数满 2^64 次才看得出偏差,关键是不越界。
func rrStart(st *rotationState, n int) int {
	return int((st.rr.Add(1) - 1) % uint64(n))
}

// rrPeek 仅读取当前轮转起点而不推移指针,供状态查询等只读路径使用,避免轮询状态导致节点跳变。
func rrPeek(st *rotationState, n int) int {
	return int(st.rr.Load() % uint64(n))
}

type Manager struct {
	mu             sync.RWMutex
	aliasMap       map[string]*Proxy
	defaultProxies []*Proxy
	strategy       string
	allowIPv4      atomic.Bool
	allowIPv6      atomic.Bool
	// order 按 transport 索引(transportTCP / transportUDP),见 rotationState。
	order           [transportCount]rotationState
	healthChecker   *HealthChecker
	dnsUDPPool      *UDPAssociatePool
	healthCfg       config.HealthCheckConf
	staticProxies   []ProxyEntry
	providerProxies map[string][]ProxyEntry
	chnroute        ChnRouteChecker
	onNodeRemoved   func(aliases []string)
	stopped         bool
	ctx             context.Context
	cancel          context.CancelFunc
	// failover 对冲节奏,零值使用 default 常量;留字段给测试压缩时间。
	dialHedgeDelay     time.Duration
	dialAttemptTimeout time.Duration
	// udpVerifyTimeout 是"未验明正身的 raw 中继"做端到端 DNS 问答的预算,
	// 零值使用 defaultUDPVerifyTimeout;同样留给测试压缩。
	udpVerifyTimeout time.Duration
}

func NewManager(cfg UpstreamConfig) (*Manager, error) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{
		dnsUDPPool:      NewUDPAssociatePool(4),
		providerProxies: make(map[string][]ProxyEntry),
		ctx:             ctx,
		cancel:          cancel,
	}
	m.allowIPv4.Store(true)
	m.allowIPv6.Store(true)
	if cfg.AllowIPv4 != nil {
		m.allowIPv4.Store(*cfg.AllowIPv4)
	}
	if cfg.AllowIPv6 != nil {
		m.allowIPv6.Store(*cfg.AllowIPv6)
	}
	m.staticProxies = cfg.Proxies
	m.healthCfg = cfg.HealthCheck
	m.strategy = cfg.Strategy
	m.chnroute = cfg.Chnroute
	activeSB, _ := m.rebuildLocked()
	if err := singbox.GlobalEngine().SyncOutbounds(activeSB); err != nil {
		slog.Warn("failed to sync sing-box outbounds on init", "error", err)
	}
	m.healthChecker = NewHealthChecker(cfg.HealthCheck, m.defaultProxies)
	m.healthChecker.SetOnNodeProbed(func(p *Proxy) {
		m.checkAndRemoveCNNode(p)
	})
	m.healthChecker.SetProtocolFilter(m.allowIPv4.Load(), m.allowIPv6.Load())
	m.healthChecker.Start()
	m.probeInitialGeo()
	slog.Info("upstream manager initialized", "aliases", len(m.aliasMap), "strategy", m.strategy)
	return m, nil
}

func (m *Manager) SetProtocolFilter(allowIPv4, allowIPv6 bool) {
	if m == nil {
		return
	}
	m.allowIPv4.Store(allowIPv4)
	m.allowIPv6.Store(allowIPv6)
	m.mu.RLock()
	hc := m.healthChecker
	m.mu.RUnlock()
	if hc != nil {
		hc.SetProtocolFilter(allowIPv4, allowIPv6)
	}
}

func (m *Manager) IsIPv4Enabled() bool {
	if m == nil {
		return true
	}
	return m.allowIPv4.Load()
}

func (m *Manager) IsIPv6Enabled() bool {
	if m == nil {
		return true
	}
	return m.allowIPv6.Load()
}

func (m *Manager) Reload(cfg UpstreamConfig) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	// Rebuild creates brand-new Proxy objects whose health is fully automatic, which would
	// silently revert any explicit user disable/enable. Preserve the manual pins (keyed by
	// alias) so a config hot-reload keeps the user's choice.
	pins := m.captureManualPins()
	m.staticProxies = cfg.Proxies
	m.healthCfg = cfg.HealthCheck
	if cfg.Strategy != "" {
		m.strategy = cfg.Strategy
	}
	activeSB, newlyCreated := m.rebuildLocked()
	newProxies := m.defaultProxies
	// Swap the DNS UDP pool and chnroute under the lock: AcquireDNSUDP/ReleaseDNSUDP,
	// HandleNetworkChange and the probe callback all read them from other goroutines.
	// The old pool is closed outside the lock (Close takes the pool's own lock).
	oldPool := m.dnsUDPPool
	m.dnsUDPPool = NewUDPAssociatePool(4)
	if cfg.Chnroute != nil {
		m.chnroute = cfg.Chnroute
	}
	m.mu.Unlock()

	if err := singbox.GlobalEngine().SyncOutbounds(activeSB); err != nil {
		slog.Warn("failed to sync sing-box outbounds on reload", "error", err)
	}

	if oldPool != nil {
		oldPool.Close()
	}

	// newProxies are freshly built by rebuildFromConfig: their health is zero-value
	// (StateClosed) apart from construction-time default pins, which set state and
	// manual consistently (hev udp_in_tcp TCP-down via applyUDPInTCPDefaults, SS-plugin
	// UDP-down via NewProxy). Do NOT blanket-reset them: reset() would clear a default
	// pin's forced StateOpen back to Closed while leaving manual=&false, reporting the
	// circuit as both "manual" and "available" (the add-node-shows-TCP-up bug).
	// restoreManualPins overlays the PRE-reload user pins for aliases that already existed
	// (Set/ClearManualState keep state and manual in sync); brand-new aliases keep their
	// construction defaults.
	m.restoreManualPins(pins)

	if cfg.AllowIPv4 != nil {
		m.allowIPv4.Store(*cfg.AllowIPv4)
	}
	if cfg.AllowIPv6 != nil {
		m.allowIPv6.Store(*cfg.AllowIPv6)
	}
	if m.healthChecker != nil {
		m.healthChecker.SetProtocolFilter(m.allowIPv4.Load(), m.allowIPv6.Load())
		m.healthChecker.SetOnNodeProbed(func(p *Proxy) {
			m.checkAndRemoveCNNode(p)
		})
		if m.healthChecker.IsRunning() && cfg.HealthCheck.Enabled {
			m.healthChecker.SyncProxies(cfg.HealthCheck, newProxies, newlyCreated)
		} else {
			// Also covers turning health checks OFF at runtime: SyncProxies would only
			// store the disabled config and leave the old loops running, while Reload
			// stops them and startLocked() refuses to start a disabled checker.
			m.healthChecker.Reload(cfg.HealthCheck, newProxies)
		}
	}
	if len(newlyCreated) > 0 {
		m.probeInitialGeoFor(newlyCreated)
	}
	slog.Info("upstream manager reloaded", "aliases", len(m.aliasMap), "strategy", m.strategy)
}

// Stop shuts down the manager's background work: the health checker's per-node check loops
// and the DNS UDP associate pool. It is called from Engine.Stop. Without it, every
// stop/restart (e.g. toggling the Android VPN) leaks one goroutine per proxy node (each
// checkLoop spins on stopCh forever) plus up to four pooled UDP ASSOCIATE connections.
func (m *Manager) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	cancel := m.cancel
	m.cancel = nil
	pool := m.dnsUDPPool
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if m.healthChecker != nil {
		m.healthChecker.Stop()
	}
	if pool != nil {
		pool.Close()
	}
	_ = singbox.GlobalEngine().Close()
}

// circuitPin captures one health circuit's manual pin: whether it is pinned and, if so,
// the forced availability. Both index 0 (TCP) and index 1 (UDP) live in the same array.
// defaultDriven records whether the circuit's construction-time default force-down applied
// on the PRE-reload node (TCP: hev udp_in_tcp; UDP: ss + SIP003 plugin), so a reload that
// newly flips that flag on can let the fresh construction default win instead of overlaying
// a stale pin from when the node had no such default.
type circuitPin struct {
	pinned        bool
	up            bool
	defaultDriven bool
}

type savedNodeState struct {
	url            string
	pins           [4]circuitPin
	countryCode    string
	exitIP         string
	exitIPv4       string
	exitIPv6       string
	ipv6Capability IPv6Capability
	ipv6Pinned     *bool
	configIPv6     bool // pre-reload node had its IPv6 pin set by staticProxies config entry
	configDisabled bool // pre-reload node was disabled by staticProxies config entry
}

// captureManualPins records each proxy's manual circuit pins and resolved geo info keyed by alias.
// Caller must hold m.mu (any level).
func (m *Manager) captureManualPins() map[string]savedNodeState {
	staticMap := make(map[string]ProxyEntry, len(m.staticProxies))
	for _, entry := range m.staticProxies {
		if entry.Alias != "" {
			staticMap[entry.Alias] = entry
		}
	}
	states := make(map[string]savedNodeState, len(m.aliasMap))
	for alias, p := range m.aliasMap {
		if p == nil {
			continue // "direct" has no health circuit
		}
		tpinned, tup := p.health.ManualPin()
		upinned, uup := p.udpHealth.ManualPin()
		v6tpinned, v6tup := p.v6Health.ManualPin()
		v6upinned, v6uup := p.v6UDPHealth.ManualPin()
		oldEntry, hasStatic := staticMap[alias]
		states[alias] = savedNodeState{
			url: p.URL,
			pins: [4]circuitPin{
				{pinned: tpinned, up: tup, defaultDriven: p.tcpDefaultDriven()},
				{pinned: upinned, up: uup, defaultDriven: p.udpDefaultDriven()},
				{pinned: v6tpinned, up: v6tup, defaultDriven: p.tcpDefaultDriven()},
				{pinned: v6upinned, up: v6uup, defaultDriven: p.udpDefaultDriven()},
			},
			countryCode:    p.CountryCode(),
			exitIP:         p.ExitIP(),
			exitIPv4:       p.ExitIPv4(),
			exitIPv6:       p.ExitIPv6(),
			ipv6Capability: p.IPv6Capability(),
			ipv6Pinned:     p.IPv6Pin(),
			configIPv6:     hasStatic && oldEntry.IPv6 != nil,
			configDisabled: hasStatic && oldEntry.IsDisabled(),
		}
	}
	return states
}

// restoreManualPins re-applies saved manual pins and known geo info to proxies that still exist after a reload.
func (m *Manager) restoreManualPins(states map[string]savedNodeState) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	newStaticMap := make(map[string]ProxyEntry, len(m.staticProxies))
	for _, entry := range m.staticProxies {
		if entry.Alias != "" {
			newStaticMap[entry.Alias] = entry
		}
	}
	for alias, state := range states {
		p, ok := m.aliasMap[alias]
		if !ok || p == nil {
			continue
		}
		// If the node's URL changed, discard stale geo info so the freshly inferred
		// country code and a subsequent probe trace take effect.
		if p.URL == state.url {
			if state.countryCode != "" {
				p.SetCountryCode(state.countryCode)
			}
			if state.exitIPv4 != "" {
				p.SetExitIPv4(state.exitIPv4)
			}
			if state.exitIPv6 != "" {
				p.SetExitIPv6(state.exitIPv6)
			}
			if state.exitIP != "" {
				p.SetGeoInfo(state.countryCode, state.exitIP)
			}
			newEntry, hasNewStatic := newStaticMap[alias]
			if state.configIPv6 && hasNewStatic && newEntry.IPv6 == nil {
				// The previous IPv6 pin came from static config, which has now removed it.
				// Do not restore the stale pin; let the cleared or URL pin stand.
			} else if state.ipv6Pinned != nil {
				p.PinIPv6(*state.ipv6Pinned)
			} else if state.ipv6Capability != "" && state.ipv6Capability != IPv6CapUnknown {
				p.SetIPv6Capability(state.ipv6Capability)
			}
		}
		restore := func(ph *ProxyHealth, cp circuitPin, nowDefaultDriven bool) {
			// Flag just toggled on (was not default-driven, now is): keep the construction
			// default applied by rebuildFromConfig and drop the stale pre-toggle pin.
			if nowDefaultDriven && !cp.defaultDriven {
				return
			}
			if cp.pinned {
				ph.SetManualState(cp.up)
			} else if isPinned, _ := ph.ManualPin(); isPinned {
				// Only clear an active manual pin (e.g. a newly constructed plugin or
				// udp_in_tcp default-down pin when the alias was previously released to
				// automatic). Never clear an already-unpinned circuit — that would wipe
				// SetInitialUnverified() and live circuit-breaker state on provider syncs.
				ph.ClearManualState()
			}
		}
		restore(&p.health, state.pins[0], p.tcpDefaultDriven())
		restore(&p.udpHealth, state.pins[1], p.udpDefaultDriven())
		restore(&p.v6Health, state.pins[2], p.tcpDefaultDriven())
		restore(&p.v6UDPHealth, state.pins[3], p.udpDefaultDriven())
	}
	clearIfPinned := func(ph *ProxyHealth) {
		if isPinned, _ := ph.ManualPin(); isPinned {
			ph.ClearManualState()
		}
	}
	for _, entry := range m.staticProxies {
		if p := m.aliasMap[entry.Alias]; p != nil {
			if entry.IsDisabled() {
				p.health.SetManualState(false)
				p.udpHealth.SetManualState(false)
				p.v6Health.SetManualState(false)
				p.v6UDPHealth.SetManualState(false)
			} else if entry.Enabled != nil && *entry.Enabled {
				clearIfPinned(&p.health)
				clearIfPinned(&p.udpHealth)
				clearIfPinned(&p.v6Health)
				clearIfPinned(&p.v6UDPHealth)
			} else if state, ok := states[entry.Alias]; ok && state.configDisabled {
				// Old config had disabled: true, and new config removed it
				p.health.ClearManualState()
				p.udpHealth.ClearManualState()
				p.v6Health.ClearManualState()
				p.v6UDPHealth.ClearManualState()
				if p.tcpDefaultDriven() {
					p.health.SetManualState(false)
					p.v6Health.SetManualState(false)
				}
				if p.udpDefaultDriven() {
					p.udpHealth.SetManualState(false)
					p.v6UDPHealth.SetManualState(false)
				}
			}
			if entry.IPv6 != nil {
				p.PinIPv6(*entry.IPv6)
			} else if state, ok := states[entry.Alias]; ok && state.configIPv6 {
				var urlPin *bool
				if u, err := url.Parse(entry.URL); err == nil {
					urlPin = parseBoolPtrFromRawQuery(u.RawQuery, "ipv6")
				}
				if urlPin != nil {
					p.PinIPv6(*urlPin)
				} else {
					p.ClearIPv6Pin()
				}
			}
		}
	}
}

// rebuildLocked rebuilds aliasMap and defaultProxies from staticProxies + all providerProxies.
// Caller must hold m.mu.Lock(). Returns the map of active sing-box outbounds to sync, and newly created proxies.
func (m *Manager) rebuildLocked() (map[string]json.RawMessage, []*Proxy) {
	aliasMap := make(map[string]*Proxy)
	aliasMap["direct"] = nil
	reservedAliases := map[string]bool{"direct": true}
	var defaultProxies []*Proxy
	var newlyCreated []*Proxy

	existingByURL := make(map[string]*Proxy, len(m.aliasMap))
	for _, p := range m.aliasMap {
		if p != nil && p.URL != "" {
			existingByURL[p.URL] = p
		}
	}

	var allEntries []ProxyEntry
	allEntries = append(allEntries, m.staticProxies...)
	for _, pEntries := range m.providerProxies {
		allEntries = append(allEntries, pEntries...)
	}

	activeSB := make(map[string]json.RawMessage)
	var cnAliases []string

	for i, entry := range allEntries {
		alias := entry.Alias
		if alias == "" {
			alias = fmt.Sprintf("proxy%d", i)
		}
		if entry.URL == "" {
			if !reservedAliases[alias] {
				slog.Warn("proxy without URL skipped", "alias", alias)
			}
			continue
		}
		if reservedAliases[alias] {
			slog.Warn("cannot override reserved alias, skipping", "alias", alias)
			continue
		}
		if _, exists := aliasMap[alias]; exists {
			base := alias
			for count := 2; ; count++ {
				candidate := fmt.Sprintf("%s (%d)", base, count)
				if _, taken := aliasMap[candidate]; !taken {
					alias = candidate
					break
				}
			}
		}

		existing := existingByURL[entry.URL]
		var proxy *Proxy
		if existing != nil && existing.UDPInTCP == entry.UDPInTCP {
			proxy = existing
			proxy.Provider = entry.Provider
		} else {
			var err error
			proxy, err = newProxyParsed(entry.URL)
			if err != nil {
				slog.Warn("failed to create proxy", "url", MaskProxyURL(entry.URL), "error", err)
				continue
			}
			proxy.Provider = entry.Provider
			proxy.UDPInTCP = entry.UDPInTCP || proxy.UDPInTCP
			proxy.applyUDPInTCPDefaults()
			// Initial unverified marking is deferred until the whole rebuild is done:
			// the decision must be based on how many proxies actually survived (valid
			// URL, unique alias, not CN), not on len(allEntries) which also counts
			// empty-URL stubs, duplicates and nodes that get filtered below.
			newlyCreated = append(newlyCreated, proxy)
		}

		if entry.IsDisabled() {
			proxy.health.SetManualState(false)
			proxy.udpHealth.SetManualState(false)
			proxy.v6Health.SetManualState(false)
			proxy.v6UDPHealth.SetManualState(false)
		}

		if entry.IPv6 != nil {
			proxy.PinIPv6(*entry.IPv6)
		} else {
			var urlPin *bool
			if u, err := url.Parse(entry.URL); err == nil {
				urlPin = parseBoolPtrFromRawQuery(u.RawQuery, "ipv6")
			}
			if urlPin != nil {
				proxy.PinIPv6(*urlPin)
			} else {
				proxy.ClearIPv6Pin()
			}
		}
		proxy.Alias = alias
		if isCN, reason := IsCNNode(proxy, m.chnroute); isCN {
			slog.Warn("skipping and deleting node: egress is CN or host IP is in chnroute",
				"alias", alias,
				"reason", reason,
				"host", proxy.Host,
				"country", proxy.CountryCode(),
				"exit_ip", proxy.ExitIP())
			cnAliases = append(cnAliases, alias)
			continue
		}

		aliasMap[alias] = proxy
		defaultProxies = append(defaultProxies, proxy)
		if proxy.singboxTag != "" && len(proxy.singboxRaw) > 0 {
			activeSB[proxy.singboxTag] = proxy.singboxRaw
		}
	}

	if len(cnAliases) > 0 {
		cnSet := make(map[string]bool, len(cnAliases))
		for _, a := range cnAliases {
			cnSet[a] = true
		}
		for pName, entries := range m.providerProxies {
			var kept []ProxyEntry
			for _, e := range entries {
				if !cnSet[e.Alias] {
					kept = append(kept, e)
				}
			}
			if len(kept) == 0 {
				delete(m.providerProxies, pName)
			} else {
				m.providerProxies[pName] = kept
			}
		}
		var keptStatic []ProxyEntry
		for _, e := range m.staticProxies {
			if !cnSet[e.Alias] {
				keptStatic = append(keptStatic, e)
			}
		}
		m.staticProxies = keptStatic

		if onRemoved := m.onNodeRemoved; onRemoved != nil {
			safego.Go("notifyNodeRemoved", func() {
				onRemoved(cnAliases)
			})
		}
	}
	// Mark every surviving circuit that has never been verified as unverified whenever
	// health checks will actually run. This deliberately covers reused Proxy objects too,
	// not just newlyCreated: an existing node whose health was never tested (e.g. created
	// while health checks were off, or while a single node auto-disabled them) must not
	// keep its zero-value StateClosed just because its URL was reused across a reload.
	// SetInitialUnverified is a no-op for manual pins and for already-verified circuits,
	// so a hot reload never demotes a proven node.
	// startLocked() disables itself when there is a single proxy (AutoDisableSingle), so
	// marking in that case would leave the only node permanently unavailable and push
	// every connection through the emergency fallback.
	if m.healthCheckEnabledForProxiesLocked(len(defaultProxies)) {
		for _, proxy := range defaultProxies {
			proxy.health.SetInitialUnverified()
			if proxy.SchemeSupportsUDP() {
				proxy.udpHealth.SetInitialUnverified()
			}
			proxy.v6Health.SetInitialUnverified()
			if proxy.SchemeSupportsUDP() {
				proxy.v6UDPHealth.SetInitialUnverified()
			}
		}
	}

	m.aliasMap = aliasMap
	m.defaultProxies = defaultProxies
	return activeSB, newlyCreated
}

func (m *Manager) healthCheckEnabledForProxiesLocked(totalProxies int) bool {
	if !m.healthCfg.Enabled {
		return false
	}
	if m.healthCfg.AutoDisableSingle && totalProxies <= 1 {
		return false
	}
	return true
}

// SetProviderProxies dynamically registers or updates a set of proxies provided by an
// external provider (e.g. Lantern free nodes). Passing empty entries removes that provider's proxies.
func (m *Manager) SetProviderProxies(provider string, entries []ProxyEntry) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	if m.providerProxies == nil {
		m.providerProxies = make(map[string][]ProxyEntry)
	}
	if len(entries) == 0 {
		delete(m.providerProxies, provider)
	} else {
		copied := make([]ProxyEntry, len(entries))
		for i, e := range entries {
			if e.Provider == "" {
				e.Provider = provider
			}
			copied[i] = e
		}
		m.providerProxies[provider] = copied
	}
	pins := m.captureManualPins()
	activeSB, newlyCreated := m.rebuildLocked()
	newProxies := m.defaultProxies
	healthCfg := m.healthCfg
	m.mu.Unlock()

	if err := singbox.GlobalEngine().SyncOutbounds(activeSB); err != nil {
		slog.Warn("failed to sync sing-box outbounds on provider update", "error", err)
	}
	m.restoreManualPins(pins)

	// Collect only the newly created nodes belonging to this provider to probe
	var providerNewNodes []*Proxy
	for _, p := range newlyCreated {
		if p != nil && p.Provider == provider {
			providerNewNodes = append(providerNewNodes, p)
		}
	}

	if m.healthChecker != nil {
		if m.healthChecker.IsRunning() && healthCfg.Enabled {
			m.healthChecker.SyncProxies(healthCfg, newProxies, providerNewNodes)
		} else if healthCfg.Enabled && (!healthCfg.AutoDisableSingle || len(newProxies) > 1) {
			m.healthChecker.Reload(healthCfg, newProxies)
		}
	}
	if len(providerNewNodes) > 0 {
		m.probeInitialGeoFor(providerNewNodes)
	}
	slog.Info("provider proxies updated", "provider", provider, "count", len(entries), "totalProxies", len(newProxies))
}

// SetChnroute updates the chnroute checker and immediately purges any nodes matching CN criteria.
func (m *Manager) SetChnroute(c ChnRouteChecker) {
	m.mu.Lock()
	m.chnroute = c
	m.mu.Unlock()
	m.filterAndRemoveCNNodes()
}

// SetOnNodeRemoved registers a callback invoked whenever proxy nodes are permanently removed.
func (m *Manager) SetOnNodeRemoved(fn func(aliases []string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onNodeRemoved = fn
}

func (m *Manager) filterAndRemoveCNNodes() {
	m.mu.RLock()
	if m.stopped || m.chnroute == nil || m.chnroute.IsEmpty() {
		m.mu.RUnlock()
		return
	}
	var cnAliases []string
	for alias, p := range m.aliasMap {
		if p == nil {
			continue
		}
		if isCN, _ := IsCNNode(p, m.chnroute); isCN {
			cnAliases = append(cnAliases, alias)
		}
	}
	m.mu.RUnlock()
	if len(cnAliases) > 0 {
		m.RemoveNodes(cnAliases)
	}
}

func (m *Manager) checkAndRemoveCNNode(p *Proxy) bool {
	if p == nil {
		return false
	}
	m.mu.RLock()
	checker := m.chnroute
	m.mu.RUnlock()

	isCN, reason := IsCNNode(p, checker)
	if !isCN {
		return false
	}

	alias := p.Alias
	if alias == "" {
		m.mu.RLock()
		for a, proxy := range m.aliasMap {
			if proxy == p {
				alias = a
				break
			}
		}
		m.mu.RUnlock()
	}
	if alias == "" {
		alias = p.Name
	}
	if alias == "" {
		alias = p.URL
	}

	slog.Warn("deleting node: egress is CN or host IP is in chnroute",
		"alias", alias,
		"reason", reason,
		"host", p.Host,
		"country", p.CountryCode(),
		"exit_ip", p.ExitIP())

	safego.Go("removeCNNode", func() {
		m.RemoveNodes([]string{alias})
	})
	return true
}

// RemoveProviderNodes removes specific aliases from provider proxies and rebuilds the active pool.
func (m *Manager) RemoveProviderNodes(aliases []string) int {
	return m.RemoveNodes(aliases)
}

// RemoveNodesWithoutNotify removes specific aliases from provider proxies and static proxies
// without invoking the onNodeRemoved callback. Used when callers (like subscription.Manager)
// have already removed the nodes from their own stores.
func (m *Manager) RemoveNodesWithoutNotify(aliases []string) int {
	return m.removeNodesInternal(aliases, false)
}

// RemoveNodes removes specific aliases from provider proxies and static proxies,
// syncs sing-box outbounds, notifies listeners asynchronously, and rebuilds the active pool.
func (m *Manager) RemoveNodes(aliases []string) int {
	return m.removeNodesInternal(aliases, true)
}

func (m *Manager) removeNodesInternal(aliases []string, notify bool) int {
	if len(aliases) == 0 {
		return 0
	}
	aliasSet := make(map[string]bool, len(aliases))
	for _, a := range aliases {
		if a != "" {
			aliasSet[a] = true
		}
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return 0
	}
	totalRemoved := 0
	for pName, entries := range m.providerProxies {
		var kept []ProxyEntry
		removedHere := 0
		for _, e := range entries {
			if aliasSet[e.Alias] {
				removedHere++
			} else {
				kept = append(kept, e)
			}
		}
		if removedHere > 0 {
			if len(kept) == 0 {
				delete(m.providerProxies, pName)
			} else {
				m.providerProxies[pName] = kept
			}
			totalRemoved += removedHere
		}
	}

	var keptStatic []ProxyEntry
	removedStatic := 0
	for _, e := range m.staticProxies {
		if aliasSet[e.Alias] {
			removedStatic++
		} else {
			keptStatic = append(keptStatic, e)
		}
	}
	if removedStatic > 0 {
		m.staticProxies = keptStatic
		totalRemoved += removedStatic
	}

	if totalRemoved > 0 {
		pins := m.captureManualPins()
		activeSB, _ := m.rebuildLocked()
		newProxies := m.defaultProxies
		healthCfg := m.healthCfg
		onRemoved := m.onNodeRemoved
		m.mu.Unlock()

		if err := singbox.GlobalEngine().SyncOutbounds(activeSB); err != nil {
			slog.Warn("failed to sync sing-box outbounds on node removal", "error", err)
		}
		m.restoreManualPins(pins)
		if m.healthChecker != nil {
			m.healthChecker.SyncProxies(healthCfg, newProxies, nil)
		}
		if notify && onRemoved != nil {
			safego.Go("notifyNodeRemoved", func() {
				onRemoved(aliases)
			})
		}
		slog.Info("nodes removed", "removed", totalRemoved, "remaining", len(newProxies))
		return totalRemoved
	}
	m.mu.Unlock()
	return 0
}

type UpstreamConfig struct {
	Strategy    string
	HealthCheck config.HealthCheckConf
	Proxies     []ProxyEntry
	AllowIPv4   *bool
	AllowIPv6   *bool
	Chnroute    ChnRouteChecker
}

type ProxyEntry struct {
	Alias string
	URL   string
	// UDPInTCP carries the node's udp_in_tcp switch from the config entry (see
	// Proxy.UDPInTCP). It is OR-ed with whatever the URL's ?udp_in_tcp=1 query set.
	UDPInTCP bool
	Provider string
	IPv6     *bool
	Enabled  *bool
}

// IsDisabled reports whether this proxy entry is configured as disabled.
func (p ProxyEntry) IsDisabled() bool {
	return p.Enabled != nil && !*p.Enabled
}

func (m *Manager) SelectProxy(ctx context.Context, targetIP string, targetPort int, domain string, engine *rules.Engine) (string, *Proxy) {
	// 选路发生在某条流的会话建立里:日志必须带 flow id(TUN/SOCKS5 入口注入的 ctx 一路
	// 传到这里),否则 "proxy rule matched" 这条最关键的选路日志会掉号,破坏 grep flow=N
	// 从入口追到转出的整条链。测试传 context.Background() 时 trace.Log 退回 slog.Default。
	ll := trace.Log(ctx)

	// ACL 匹配与选路锁解耦:MatchProxyRule 要扫域名后缀/glob 规则,命中时下面还要落一条
	// 同步日志 —— 把它放在 m.mu.RLock 里面,等于让每条流的建立都要等 ACL 匹配 + 日志
	// I/O 走完才能读 m.proxies,读锁被撑成串行点。匹配结果不依赖任何被锁保护的状态,
	// 所以先算出来,取锁之后只做 alias → *Proxy 的查表。
	alias, matched := "", false
	if engine != nil {
		alias, matched = engine.MatchProxyRule(targetIP, targetPort, domain)
	}
	if matched {
		ll.Info("proxy rule matched", "alias", alias)
		if strings.EqualFold(alias, "direct") {
			return "direct", nil
		}
		if strings.EqualFold(alias, "default") {
			return "proxy_default", nil
		}
		if IsDefaultWithFilter(alias) {
			return "proxy_" + strings.TrimSpace(alias), nil
		}
		m.mu.RLock()
		proxy, _ := m.findProxyLocked(alias)
		m.mu.RUnlock()
		if proxy != nil {
			return "", proxy
		}
		ll.Warn("alias not found, falling back to default proxy", "alias", alias)
		return "proxy_default", nil
	}
	return "fallback", nil
}

// 多节点 failover 的对冲节奏:第一个节点立即拨号,之后每过 hedgeDelay 前一个还没出结果,
// 就并发拨下一个;单次拨号(含握手+目标 CONNECT)的硬上限 attemptTimeout,只在多节点时
// 默认 1.5s/5s: 实测节点延迟中位数(P50)为 1502ms, 优质亚太/美西节点通常在 0.3s~1.4s 内完成握手。
// 设置 1500ms 既能让首选优质节点从容完成握手(避免 500ms 造成全量并发对冲风暴),
// 又能在首选节点遭遇跨境丢包或严重卡顿(>1.5s)时及时并发拉起备用节点。
// 注: 若节点明确报错(RST/拒连), 代码已实现零等待即刻启动下一个, 无需等定时器。
const (
	defaultDialHedgeDelay     = 1500 * time.Millisecond
	defaultDNSHedgeDelay      = 250 * time.Millisecond
	defaultDialAttemptTimeout = 5 * time.Second
	// defaultUDPVerifyTimeout 是真实流量路径给"未验证 raw 中继"做端到端 DNS 问答的上限:
	// 碰运气回落的 raw 中继包丢进黑洞也无人应答,必须快速失败让选路换下一个候选。
	defaultUDPVerifyTimeout = 3 * time.Second
)

// isIPv6Address reports whether host is an IPv6 literal address (with or without brackets).
func isIPv6Address(host string) bool {
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() == nil
}

func (m *Manager) ConnectDefault(ctx context.Context, host string, port int) (net.Conn, error) {
	return m.ConnectDefaultFiltered(ctx, host, port, nil)
}

func (m *Manager) ConnectDefaultFiltered(ctx context.Context, host string, port int, filter *GeoFilter) (net.Conn, error) {
	ll := trace.Log(ctx)
	if m.healthChecker != nil && !m.healthChecker.HasAnyTCPAvailable() {
		select {
		// 必须等 TCP 电路自己的就绪信号:UDP 探测先成功时聚合闸门早已关闭,
		// 放过去只能逐个 skip(udp_only/unhealthy)然后硬失败。
		case <-m.healthChecker.FirstTCPProbeDone():
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(800 * time.Millisecond):
		}
	}

	isV6Target := isIPv6Address(host)
	var ordered []*Proxy
	if isV6Target {
		ordered = m.orderedProxiesV6()
	} else {
		ordered = m.orderedProxies()
	}
	candidates := make([]*Proxy, 0, len(m.defaultProxies))
	for _, proxy := range ordered {
		if isV6Target {
			if !proxy.V6TCPAvailable() {
				ll.Debug("skipping proxy for IPv6 TCP", "url", MaskProxyURL(proxy.URL))
				continue
			}
		} else {
			if !proxy.V4TCPAvailable() {
				ll.Debug("skipping proxy for TCP", "url", MaskProxyURL(proxy.URL))
				continue
			}
		}
		candidates = append(candidates, proxy)
	}
	if len(candidates) == 0 {
		// Resilience fallback: If all candidate proxies tripped circuit breakers due to transient
		// probe failures or network blips, attempt all non-manually-disabled proxies rather than
		// hard-dropping 100% of traffic. Real traffic can self-heal the circuit breaker if nodes are up.
		for _, proxy := range ordered {
			if isV6Target {
				if !proxy.IsV6TCPManuallyDisabled() && proxy.SupportsIPv6() && !proxy.IsIPv6Unsupported() {
					candidates = append(candidates, proxy)
				}
			} else {
				if !proxy.IsTCPManuallyDisabled() {
					candidates = append(candidates, proxy)
				}
			}
		}
		if len(candidates) > 0 {
			ll.Warn("all default proxies tripped circuit breakers, attempting emergency fallback on configured proxies", "count", len(candidates))
		}
	}
	if filter != nil && filter.Mode != "" && len(candidates) > 0 {
		filtered, wasFallback := FilterProxiesByGeo(candidates, filter)
		if wasFallback {
			ll.Warn("all TCP candidate proxies excluded by geo filter, falling back to unfiltered proxies", "filter", filter.Raw, "count", len(candidates))
		} else {
			ll.Debug("filtered TCP candidate proxies by geo", "filter", filter.Raw, "before", len(candidates), "after", len(filtered))
			candidates = filtered
		}
	}
	if len(candidates) == 0 {
		if isV6Target {
			return nil, fmt.Errorf("all default upstream proxies failed to connect to %s:%d: no IPv6 capable proxy available", host, port)
		}
		return nil, fmt.Errorf("all default upstream proxies failed to connect to %s:%d", host, port)
	}
	if len(candidates) == 1 {
		// 单节点无备胎:不加更紧的超时,行为与历史一致。
		return m.connectOne(ctx, ll, candidates[0], host, port)
	}
	var onWin func(*Proxy)
	var onFail func(*Proxy, error)
	if m.healthChecker != nil {
		onWin = func(p *Proxy) {
			if isV6Target {
				p.SetIPv6Capability(IPv6CapSupported)
			}
		}
		onFail = func(p *Proxy, err error) {
			if isV6Target {
				if !p.v6UDPHealth.IsAvailable() || p.v6UDPHealth.Latency() == 0 {
					p.SetIPv6Capability(IPv6CapUnsupported)
					ll.Warn("proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(p.URL), "error", err)
				}
				m.healthChecker.RecordV6Failure(p, err)
				return
			}
			m.healthChecker.RecordFailure(p, err)
		}
	}
	return m.hedgedDialWithDelay(ctx, ll, candidates, "default proxy",
		fmt.Sprintf("all default upstream proxies failed to connect to %s:%d", host, port),
		0,
		func(ctx context.Context, p *Proxy) (net.Conn, error) {
			return p.Connect(ctx, host, port)
		},
		onWin, onFail,
	)
}

// connectOne 拨单个节点并回写熔断器,保持 failover 改造前的单节点语义。
func (m *Manager) connectOne(ctx context.Context, ll *slog.Logger, proxy *Proxy, host string, port int) (net.Conn, error) {
	ll.Info("trying default proxy", "url", MaskProxyURL(proxy.URL))
	conn, err := proxy.Connect(ctx, host, port)
	if err != nil {
		ll.Warn("default proxy failed", "url", MaskProxyURL(proxy.URL), "error", err)
		if isIPv6Address(host) {
			if !proxy.v6UDPHealth.IsAvailable() || proxy.v6UDPHealth.Latency() == 0 {
				proxy.SetIPv6Capability(IPv6CapUnsupported)
				ll.Warn("proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(proxy.URL), "error", err)
			}
			if m.healthChecker != nil {
				m.healthChecker.RecordV6Failure(proxy, err)
			}
		} else if m.healthChecker != nil {
			m.healthChecker.RecordFailure(proxy, err)
		}
		return nil, err
	}
	ll.Info("connected via", "url", MaskProxyURL(proxy.URL))
	if isIPv6Address(host) {
		proxy.SetIPv6Capability(IPv6CapSupported)
	}
	return conn, nil
}

type dialResult struct {
	conn  net.Conn
	proxy *Proxy
	err   error
}

// hedgedDial 是 TCP/UDP 共用的错位对冲拨号骨架(TCP/UDP 各自只提供 dial 与熔断器回调):
// 立即拨第一个,之后每隔 hedgeDelay 且前面都没出结果时,追加一个并发拨号;某个在途拨号
// 先失败而后面还有没启动的备胎时,立即提前启动(不等下一个 hedge 窗口)。第一个成功的连接
// 胜出,其余在途拨号随 dialCtx 取消而关闭。赢家产生后的 context.Canceled 不回写熔断器;
// 只有等待结果期间的真实失败(超时/拒连/重置/raw 端到端验证失败)才回调 onFail,让连续
// 死线的节点按 FailuresThreshold 正常跳闸。onWin 不需要时传 nil(UDP 真实流量成功不喂
// 熔断器)。label 用于日志,allFailedMsg 是全灭错误前缀。
func (m *Manager) hedgedDial(
	ctx context.Context,
	ll *slog.Logger,
	candidates []*Proxy,
	label string,
	allFailedMsg string,
	dial func(ctx context.Context, proxy *Proxy) (net.Conn, error),
	onWin func(proxy *Proxy),
	onFail func(proxy *Proxy, err error),
) (net.Conn, error) {
	return m.hedgedDialWithDelay(ctx, ll, candidates, label, allFailedMsg, 0, dial, onWin, onFail)
}

func (m *Manager) hedgedDialWithDelay(
	ctx context.Context,
	ll *slog.Logger,
	candidates []*Proxy,
	label string,
	allFailedMsg string,
	overrideHedgeDelay time.Duration,
	dial func(ctx context.Context, proxy *Proxy) (net.Conn, error),
	onWin func(proxy *Proxy),
	onFail func(proxy *Proxy, err error),
) (net.Conn, error) {
	hedgeDelay := m.dialHedgeDelay
	if hedgeDelay <= 0 {
		if overrideHedgeDelay > 0 {
			hedgeDelay = overrideHedgeDelay
		} else {
			hedgeDelay = defaultDialHedgeDelay
			if deadline, ok := ctx.Deadline(); ok {
				if remaining := time.Until(deadline); remaining > 0 && remaining <= 4*time.Second {
					adaptive := remaining / 4
					if adaptive < defaultDNSHedgeDelay {
						adaptive = defaultDNSHedgeDelay
					}
					if adaptive < hedgeDelay {
						hedgeDelay = adaptive
					}
				}
			}
		}
	}
	attemptTimeout := m.dialAttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = defaultDialAttemptTimeout
	}

	var winningConn net.Conn
	dialCtx, cancel := context.WithCancel(ctx)
	// 容量=候选数:赢家产生后才结束的在途拨号也能无阻塞投递结果后退出,不泄漏 goroutine。
	results := make(chan dialResult, len(candidates))
	defer func() {
		cancel()
		// 异步排空 results，确保所有未成为赢家的迟到连接被显式 Close，杜绝 Socket FD 泄漏
		go func() {
			for i := 0; i < len(candidates); i++ {
				select {
				case res := <-results:
					if res.conn != nil && res.conn != winningConn {
						res.conn.Close()
					}
				case <-time.After(attemptTimeout + 100*time.Millisecond):
					return
				}
			}
		}()
	}()

	launch := func(proxy *Proxy) {
		ll.Info("trying "+label, "url", MaskProxyURL(proxy.URL))
		attemptCtx, attemptCancel := context.WithTimeout(dialCtx, attemptTimeout)
		go func() {
			defer attemptCancel()
			conn, err := dial(attemptCtx, proxy)
			if err != nil {
				select {
				case results <- dialResult{proxy: proxy, err: err}:
				case <-dialCtx.Done():
				}
				return
			}
			select {
			case results <- dialResult{conn: conn, proxy: proxy}:
				// 赢家由主协程选定,落败连接由 defer 的 drain 统一关闭。这里不能再检查
				// dialCtx.Err():主协程收到结果后返回并 cancel(),这条拨号即使就是赢家也
				// 会看到 Err()!=nil,把它刚交出去的连接误关掉,造成偶发断连。
			case <-dialCtx.Done():
				// 另一个节点已经赢了,这条迟到的成功连接必须关掉,不能悬挂。
				conn.Close()
			}
		}()
	}

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	launched, failed := 1, 0
	var errs []error
	launch(candidates[0])

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-results:
			if res.err == nil {
				ll.Info("connected via", "url", MaskProxyURL(res.proxy.URL))
				winningConn = res.conn
				if onWin != nil {
					onWin(res.proxy)
				}
				return res.conn, nil
			}
			// 赢家产生后 dialCtx 被取消,在途拨号报 Canceled:这时 results 不会再被读到
			// (select 会立刻走 ctx 分支),所以走到这里的都是等待期间的真实失败。
			failed++
			ll.Warn(label+" failed", "url", MaskProxyURL(res.proxy.URL), "error", res.err)
			if onFail != nil {
				onFail(res.proxy, res.err)
			}
			errs = append(errs, res.err)
			if failed == len(candidates) {
				return nil, fmt.Errorf("%s: %w", allFailedMsg, errors.Join(errs...))
			}
			if failed == launched && launched < len(candidates) {
				// 在途的全挂了而备胎还没启动:别等 hedge 窗口,立刻拨下一个。
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				launch(candidates[launched])
				launched++
				if launched < len(candidates) {
					timer.Reset(hedgeDelay)
				}
			}
		case <-timer.C:
			if launched < len(candidates) {
				launch(candidates[launched])
				launched++
				if launched < len(candidates) {
					timer.Reset(hedgeDelay)
				}
			}
		}
	}
}

// orderedProxies 返回按当前策略排好序的节点列表,IPv4 TCP 侧使用。
func (m *Manager) orderedProxies() []*Proxy {
	return m.orderedProxiesFor(transportV4TCP)
}

// orderedProxiesUDP 返回按当前策略排好序的节点列表,IPv4 UDP 侧使用。
func (m *Manager) orderedProxiesUDP() []*Proxy {
	return m.orderedProxiesFor(transportV4UDP)
}

// orderedProxiesV6 返回按当前策略排好序的节点列表,IPv6 TCP 侧使用。
func (m *Manager) orderedProxiesV6() []*Proxy {
	return m.orderedProxiesFor(transportV6TCP)
}

// orderedProxiesV6UDP 返回按当前策略排好序的节点列表,IPv6 UDP 侧使用。
func (m *Manager) orderedProxiesV6UDP() []*Proxy {
	return m.orderedProxiesFor(transportV6UDP)
}

// orderedProxiesFor 返回按当前策略排好序的节点列表。t 决定用哪条路径的选路状态
// (Manager.order)以及延迟读哪个电路(transport.latencyOf)。
func (m *Manager) orderedProxiesFor(t transport) []*Proxy {
	return m.orderedProxiesForInternal(t, false)
}

// peekOrderedProxiesFor 仅按当前次序读取首选节点列表,不推移轮转指针,供状态查询等只读接口使用。
func (m *Manager) peekOrderedProxiesFor(t transport) []*Proxy {
	return m.orderedProxiesForInternal(t, true)
}

func (m *Manager) orderedProxiesForInternal(t transport, peek bool) []*Proxy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.orderedProxiesForInternalLocked(t, peek)
}

// orderedProxiesForInternalLocked 与 orderedProxiesForInternal 相同,但调用方必须已经持有
// m.mu 读锁。sync.RWMutex 的读锁不可重入:持有读锁时再 RLock,一旦有写者(配置重载、
// 订阅刷新、切换策略)在两次 RLock 之间排队,就会和写者互相等待死锁。
func (m *Manager) orderedProxiesForInternalLocked(t transport, peek bool) []*Proxy {
	n := len(m.defaultProxies)
	if n <= 1 {
		return m.defaultProxies
	}
	st := &m.order[t]
	switch m.strategy {
	case "round_robin":
		var start int
		if peek {
			start = rrPeek(st, n)
		} else {
			start = rrStart(st, n)
		}
		result := make([]*Proxy, n)
		for i := 0; i < n; i++ {
			result[i] = m.defaultProxies[(start+i)%n]
		}
		return result
	case "random":
		result := make([]*Proxy, n)
		copy(result, m.defaultProxies)
		if !peek {
			rand.Shuffle(n, func(i, j int) { result[i], result[j] = result[j], result[i] })
		}
		return result
	case "latency":
		return m.orderByLatency(st, t, peek)
	default:
		return m.defaultProxies
	}
}

// rankedProxy 是一个候选节点及其有效延迟(见 effectiveLatency)。
type rankedProxy struct {
	proxy *Proxy
	eff   time.Duration
}

const (
	// latencyBandRatioNum/Den 是候选带的相对宽度:有效延迟不超过最优值 3/2(1.5 倍)的
	// 节点都算"差不多快",进带。1.5 倍以内的 RTT 差距用户基本无感,死钉最快的那个只会
	// 把流量全压到一台机器上。
	latencyBandRatioNum = 3
	latencyBandRatioDen = 2
	// latencyBandMinMargin 是带线的加法地板。低延迟区里 1.5 倍的相对宽度比测量噪声还窄
	// (best=20ms 时只有 10ms),成员会在带线两侧抖进抖出,所以带线至少宽出 20ms。
	latencyBandMinMargin = 20 * time.Millisecond
	// latencyBandHystNum/Den 是带缘滞回量(相对最优值 1/4,地板同为 latencyBandMinMargin):
	// 带内成员的退出线 = 进入线 + 滞回量。EWMA 在带线附近抖一下踢不掉人,真烂到线外才
	// 出带——候选集合稳定,轮转的出口 IP 集合才稳定。
	latencyBandHystNum = 1
	latencyBandHystDen = 4
)

// orderByLatency 排出 latency 策略的选路次序:先按实测延迟算候选带,带内轮转摊负载,
// 带外按延迟当备胎,未测节点(latency==0)排在已测节点之后,不可用的沉底。调用方持 m.mu 读锁;
// 本函数只碰 st(原子字段)与传入的节点,不回调任何拿 m.mu 的函数。
//
// 三个设计点:
//
//  1. 未测节点不插队。只要存在已测出实测延迟(>0)的节点,未测(latency==0)的节点不再用
//     中位数占位混进高速候选带,而是放在所有已测节点之后作为降级备胎,防止未验证/半死节点
//     抢占正常节点的首发位置;全都没有实测延迟时,全部同分入带并轮转分摊。
//
//  2. 候选带 + 带内轮转。延迟在最优值 1.5 倍(并有 20ms 加法地板)以内的已测节点组成候选
//     带,每建一条新连接用轮转指针在带内推进一格起点:正常情况下只有首位会真拨号,流量
//     于是均摊到所有"差不多快"的节点,而不是压死最快的那一个。带外节点按延迟次序接在
//     带后,作为对冲拨号的备胎;带内全灭时它们才轮得上。
//
//  3. 带缘滞回。EWMA 平滑过的延迟仍会在带线附近穿越,没有滞回的话成员每拍进出,轮转
//     集合乱跳,出口 IP 集合比死钉单点还难预测。所以进入用进入线、退出用更宽的退出线
//     (再让 best/4,地板 20ms):带外的要够近才能进,带内的要真烂才被踢。
func (m *Manager) orderByLatency(st *rotationState, t transport, peek bool) []*Proxy {
	measured := make([]rankedProxy, 0, len(m.defaultProxies))
	var unmeasured []*Proxy
	var unavailable []*Proxy
	for _, p := range m.defaultProxies {
		if !t.availableFor(p) {
			unavailable = append(unavailable, p)
			continue
		}
		if d := t.latencyOf(p); d > 0 {
			measured = append(measured, rankedProxy{proxy: p, eff: d})
		} else {
			unmeasured = append(unmeasured, p)
		}
	}
	if len(measured) == 0 && len(unmeasured) == 0 {
		// 全线不可用:忘掉旧候选带,原样返回让上层按配置顺序去撞(和 failover 一致)。
		st.band.Store(nil)
		return m.defaultProxies
	}

	if len(measured) == 0 {
		// 全体可用节点都没有实测延迟:同分入带,按轮转分摊冷启动流量。
		prev := st.band.Load()
		if prev == nil || !sameBand(prev.members, unmeasured) {
			st.band.Store(&bandSnapshot{members: unmeasured})
		}
		result := make([]*Proxy, 0, len(m.defaultProxies))
		var start int
		if peek {
			start = rrPeek(st, len(unmeasured))
		} else {
			start = rrStart(st, len(unmeasured))
		}
		for i := range unmeasured {
			result = append(result, unmeasured[(start+i)%len(unmeasured)])
		}
		return append(result, unavailable...)
	}

	// SliceStable + 延迟相同即同分,同分的保持配置顺序。
	sort.SliceStable(measured, func(i, j int) bool { return measured[i].eff < measured[j].eff })

	best := measured[0].eff
	enter := bandEnterCutoff(best)
	leave := bandLeaveCutoff(best)
	prev := st.band.Load()

	// 带缘滞回:带外/新面孔够到进入线才进,上一拍在带内的烂过退出线才出。
	// best 自己 eff 最小,必然入带,候选带永远非空。
	band := make([]*Proxy, 0, len(measured))
	for _, r := range measured {
		if r.eff <= enter || (inSnapshot(prev, r.proxy) && r.eff <= leave) {
			band = append(band, r.proxy)
		}
	}
	if prev == nil || !sameBand(prev.members, band) {
		st.band.Store(&bandSnapshot{members: band})
	}

	result := make([]*Proxy, 0, len(m.defaultProxies))
	// 带内按延迟次序轮转起点:每条新连接换一个首位,把流量摊给带内全体成员。只读查看(peek)时不推移轮转指针。
	var start int
	if peek {
		start = rrPeek(st, len(band))
	} else {
		start = rrStart(st, len(band))
	}
	for i := range band {
		result = append(result, band[(start+i)%len(band)])
	}
	// 带外已测成员按延迟次序接在后面当对冲备胎。band 是 measured 的同序子列,双指针跳过即可。
	bi := 0
	for _, r := range measured {
		if bi < len(band) && band[bi] == r.proxy {
			bi++
			continue
		}
		result = append(result, r.proxy)
	}
	// 未测出延迟的节点放在所有已测节点之后作为降级备胎,不可用的沉底。
	result = append(result, unmeasured...)
	return append(result, unavailable...)
}

// bandEnterCutoff 是带外节点的入带线:best 的 1.5 倍,低延迟区用加法地板托底。
func bandEnterCutoff(best time.Duration) time.Duration {
	margin := best * (latencyBandRatioNum - latencyBandRatioDen) / latencyBandRatioDen
	if margin < latencyBandMinMargin {
		margin = latencyBandMinMargin
	}
	return best + margin
}

// bandLeaveCutoff 是带内成员的出带线,在进入线之外再让一个 best/4(地板同为
// latencyBandMinMargin),给带缘留出滞回。
func bandLeaveCutoff(best time.Duration) time.Duration {
	hyst := best * latencyBandHystNum / latencyBandHystDen
	if hyst < latencyBandMinMargin {
		hyst = latencyBandMinMargin
	}
	return bandEnterCutoff(best) + hyst
}

// inSnapshot 按指针身份判断 p 是否在上一拍的候选带里。
func inSnapshot(snap *bandSnapshot, p *Proxy) bool {
	if snap == nil {
		return false
	}
	for _, q := range snap.members {
		if q == p {
			return true
		}
	}
	return false
}

// sameBand 按指针身份和次序比较两拍的候选带。次序也要求一致:成员没换但内部次序换了,
// 说明最优值易主,快照同样该刷新。
func sameBand(a, b []*Proxy) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *Manager) Connect(ctx context.Context, host string, port int, domain string, engine *rules.Engine) (net.Conn, string) {
	ll := trace.Log(ctx)
	result, selected := m.SelectProxy(ctx, host, port, domain, engine)
	if result == "direct" {
		return nil, "direct"
	}
	if result == "fallback" || strings.HasPrefix(result, "proxy_default") {
		filter := ParseGeoFilter(strings.TrimPrefix(result, "proxy_default"))
		conn, err := m.ConnectDefaultFiltered(ctx, host, port, filter)
		if err != nil {
			return nil, "failed"
		}
		return conn, "proxy"
	}
	if selected == nil {
		return nil, "failed"
	}
	if isIPv6Address(host) {
		if !selected.V6TCPAvailable() {
			var reason string
			if selected.IsV6TCPManuallyDisabled() {
				reason = "manually_disabled"
			} else if !selected.SupportsIPv6() || selected.IsIPv6Unsupported() {
				reason = "ipv6_unsupported"
			} else {
				reason = "unhealthy"
			}
			ll.Warn("rule selected proxy unsuitable for IPv6 TCP, falling back to default proxy", "url", MaskProxyURL(selected.URL), "target", host, "reason", reason)
			conn, err := m.ConnectDefault(ctx, host, port)
			if err != nil {
				return nil, "failed"
			}
			return conn, "proxy"
		}
	} else {
		if !selected.V4TCPAvailable() {
			var reason string
			if selected.IsTCPManuallyDisabled() {
				reason = "manually_disabled"
			} else if selected.IsUDPOnly() {
				reason = "udp_only"
			} else {
				reason = "unhealthy"
			}
			ll.Warn("rule selected proxy unsuitable for TCP, falling back to default proxy", "url", MaskProxyURL(selected.URL), "reason", reason)
			conn, err := m.ConnectDefault(ctx, host, port)
			if err != nil {
				return nil, "failed"
			}
			return conn, "proxy"
		}
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	conn, err := selected.Connect(dialCtx, host, port)
	dialCancel()
	if err != nil {
		ll.Error("proxy connect failed", "url", MaskProxyURL(selected.URL), "error", err)
		if isIPv6Address(host) {
			if !selected.v6UDPHealth.IsAvailable() || selected.v6UDPHealth.Latency() == 0 {
				selected.SetIPv6Capability(IPv6CapUnsupported)
				ll.Warn("proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(selected.URL), "error", err)
			}
			if m.healthChecker != nil {
				m.healthChecker.RecordV6Failure(selected, err)
			}
		} else if m.healthChecker != nil {
			m.healthChecker.RecordFailure(selected, err)
		}
		ll.Warn("rule selected proxy failed to connect, falling back to default proxy", "url", MaskProxyURL(selected.URL), "host", host, "port", port, "domain", domain, "error", err)
		conn, err = m.ConnectDefault(ctx, host, port)
		if err != nil {
			return nil, "failed"
		}
		return conn, "proxy"
	}
	if isIPv6Address(host) {
		selected.SetIPv6Capability(IPv6CapSupported)
	}
	return conn, "proxy"
}

func (m *Manager) AcquireDNSUDP(ctx context.Context, dnsHost string, dnsPort int) (net.Conn, error) {
	m.mu.RLock()
	pool := m.dnsUDPPool
	m.mu.RUnlock()
	if pool == nil {
		return nil, fmt.Errorf("dns udp pool is not initialized")
	}
	return pool.Acquire(ctx, dnsHost, dnsPort, func(ctx context.Context, host string, port int) (net.Conn, error) {
		ll := trace.Log(ctx)
		return m.defaultUDPAssociateFilteredWithHedge(ctx, ll, host, port, nil, defaultDNSHedgeDelay)
	})
}

func (m *Manager) ReleaseDNSUDP(conn net.Conn) {
	m.mu.RLock()
	pool := m.dnsUDPPool
	m.mu.RUnlock()
	if pool != nil {
		pool.Release(conn)
	} else if conn != nil {
		conn.Close()
	}
}

func (m *Manager) DiscardDNSUDP(conn net.Conn) {
	m.mu.RLock()
	pool := m.dnsUDPPool
	m.mu.RUnlock()
	if pool != nil {
		pool.Discard(conn)
	} else if conn != nil {
		conn.Close()
	}
}

func (m *Manager) UDPAssociate(ctx context.Context, host string, port int, domain string, engine *rules.Engine) (net.Conn, error) {
	return m.UDPAssociateFiltered(ctx, host, port, domain, engine, nil)
}

func (m *Manager) UDPAssociateFiltered(ctx context.Context, host string, port int, domain string, engine *rules.Engine, fallbackFilter *GeoFilter) (net.Conn, error) {
	ll := trace.Log(ctx)
	result, selected := m.SelectProxy(ctx, host, port, domain, engine)
	if result == "direct" {
		return nil, fmt.Errorf("UDP direct is not supported")
	}
	var filter *GeoFilter = fallbackFilter
	if strings.HasPrefix(result, "proxy_default") {
		parsed := ParseGeoFilter(strings.TrimPrefix(result, "proxy_default"))
		if parsed != nil {
			filter = parsed
		}
	}
	if selected != nil {
		isV6 := isIPv6Address(host)
		var unsuitable bool
		var reason string
		if isV6 {
			if !selected.V6UDPAvailable() {
				unsuitable = true
				if selected.IsV6UDPManuallyDisabled() {
					reason = "manually_disabled"
				} else if !selected.SupportsIPv6() || selected.IsIPv6Unsupported() {
					reason = "ipv6_unsupported"
				} else {
					reason = "unhealthy"
				}
			}
		} else {
			if !selected.V4UDPAvailable() {
				unsuitable = true
				if selected.IsUDPManuallyDisabled() {
					reason = "manually_disabled"
				} else {
					reason = "unhealthy"
				}
			}
		}
		if unsuitable {
			ll.Warn("rule selected proxy unsuitable for UDP, falling back to default UDP proxies", "url", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port), "reason", reason)
			return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
		}
		ll.Debug("UDPAssociate: using selected proxy by rule",
			"proxy", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port))
		dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := m.establishUDPRelay(dialCtx, selected, host, port)
		dialCancel()
		if err != nil {
			if isV6 {
				if !selected.v6Health.IsAvailable() || selected.v6Health.Latency() == 0 {
					selected.SetIPv6Capability(IPv6CapUnsupported)
					ll.Warn("rule selected proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(selected.URL), "error", err)
				}
				if m.healthChecker != nil {
					m.healthChecker.RecordV6UDPFailure(selected, err)
				}
			} else if m.healthChecker != nil {
				m.healthChecker.RecordUDPFailure(selected, err)
			}
			ll.Warn("rule selected proxy failed for UDP, falling back to default UDP proxies", "url", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port), "error", err)
			return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
		}
		if isV6 {
			selected.SetIPv6Capability(IPv6CapSupported)
		}
		return conn, nil
	}
	return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
}

// UDPAssociateSelected uses a pre-selected proxy for UDP ASSOCIATE
// (skipping the duplicate SelectProxy match)
func (m *Manager) UDPAssociateSelected(ctx context.Context, host string, port int, selected *Proxy) (net.Conn, error) {
	return m.UDPAssociateSelectedFiltered(ctx, host, port, selected, nil)
}

func (m *Manager) UDPAssociateSelectedFiltered(ctx context.Context, host string, port int, selected *Proxy, filter *GeoFilter) (net.Conn, error) {
	ll := trace.Log(ctx)
	if selected != nil {
		isV6 := isIPv6Address(host)
		var unsuitable bool
		var reason string
		if isV6 {
			if !selected.V6UDPAvailable() {
				unsuitable = true
				if selected.IsV6UDPManuallyDisabled() {
					reason = "manually_disabled"
				} else if !selected.SupportsIPv6() || selected.IsIPv6Unsupported() {
					reason = "ipv6_unsupported"
				} else {
					reason = "unhealthy"
				}
			}
		} else {
			if !selected.V4UDPAvailable() {
				unsuitable = true
				if selected.IsUDPManuallyDisabled() {
					reason = "manually_disabled"
				} else {
					reason = "unhealthy"
				}
			}
		}
		if unsuitable {
			ll.Warn("pre-selected proxy unsuitable for UDP, falling back to default UDP proxies", "url", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port), "reason", reason)
			return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
		}
		ll.Debug("UDPAssociateSelected: using pre-selected proxy",
			"proxy", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port))
		dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := m.establishUDPRelay(dialCtx, selected, host, port)
		dialCancel()
		if err != nil {
			if isV6 {
				if !selected.v6Health.IsAvailable() || selected.v6Health.Latency() == 0 {
					selected.SetIPv6Capability(IPv6CapUnsupported)
					ll.Warn("pre-selected proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(selected.URL), "error", err)
				}
				if m.healthChecker != nil {
					m.healthChecker.RecordV6UDPFailure(selected, err)
				}
			} else if m.healthChecker != nil {
				m.healthChecker.RecordUDPFailure(selected, err)
			}
			ll.Warn("pre-selected proxy failed for UDP, falling back to default UDP proxies", "url", MaskProxyURL(selected.URL), "target", fmt.Sprintf("%s:%d", host, port), "error", err)
			return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
		}
		if isV6 {
			selected.SetIPv6Capability(IPv6CapSupported)
		}
		return conn, nil
	}
	// selected == nil: fall back to default ordered selection.
	return m.defaultUDPAssociateFiltered(ctx, ll, host, port, filter)
}

// establishUDPRelay 通过指定节点建立 UDP 中继。ASSOCIATE 标准握手成功按旧例直接记录能力
// 标记;但 rawFallback 碰运气回落出来的 raw 中继(IsUnverifiedRaw)必须补一次真实 DNS
// 问答——本地 DialUDP 永远成功,包丢进黑洞也没人知道,不验证就是假成功:旧代码会立刻
// 返回"成功"、把节点钉成 sticky raw,后面的健康节点连试都不试。验证失败关连接报错,
// 让选路(单节点)或对冲(多节点)继续找下一个。
// 失败一律不在本函数回写熔断器:对冲赢家产生后陪跑候选的 ctx 会被取消,在这里记账会把
// 陪跑取消误记成节点故障。记账归调用方——规则路径在各自入口记,默认路径单节点直接记、
// 多节点走 hedgedDial 的 onFail(只有等待结果期间的真实失败才会触发)。
func (m *Manager) establishUDPRelay(ctx context.Context, proxy *Proxy, host string, port int) (net.Conn, error) {
	conn, err := proxy.UDPAssociate(ctx, host, port)
	if err != nil {
		return nil, err
	}
	if uc, ok := conn.(*UDPProxyConn); ok && uc.IsUnverifiedRaw() {
		dnsServer, domain := m.udpProbeTarget()
		timeout := m.udpVerifyTimeout
		if timeout <= 0 {
			timeout = defaultUDPVerifyTimeout
		}
		if _, verr := verifyUDPRelay(ctx, conn, dnsServer, domain, timeout); verr != nil {
			conn.Close()
			return nil, fmt.Errorf("unverified raw UDP relay failed end-to-end probe: %w", verr)
		}
	}
	// First-detection capability record from real traffic: a raw-only node is learned
	// only after the end-to-end probe above proved it; re-classifies a raw node whose
	// ASSOCIATE recheck just succeeded (raw → standard). A probe finding is never overridden.
	if proxy.needsCapabilityClassify() {
		proxy.classifyUDPCapability(conn)
	}
	return conn, nil
}

// udpProbeTarget returns the DNS server/domain used to prove an unverified raw relay,
// defaulting to the same targets the health probe uses when config leaves them empty.
func (m *Manager) udpProbeTarget() (server, domain string) {
	return m.healthCfg.UDPProbeDNS, m.healthCfg.UDPProbeDomain
}

// defaultUDPAssociate 是无规则命中时的默认 UDP 选路:等 UDP 就绪闸门 → 构建候选(支持
// UDP 且独立 UDP 电路可用)→ 单节点直连、多节点错位对冲。旧实现是纯串行 for 循环,首个
// 节点的 ASSOCIATE 握手被黑洞时每个新关联干等 10s 才试下一个,和 TCP 犯过同一个病。
func (m *Manager) defaultUDPAssociate(ctx context.Context, ll *slog.Logger, host string, port int) (net.Conn, error) {
	return m.defaultUDPAssociateFiltered(ctx, ll, host, port, nil)
}

func (m *Manager) defaultUDPAssociateFiltered(ctx context.Context, ll *slog.Logger, host string, port int, filter *GeoFilter) (net.Conn, error) {
	return m.defaultUDPAssociateFilteredWithHedge(ctx, ll, host, port, filter, 0)
}

func (m *Manager) defaultUDPAssociateFilteredWithHedge(ctx context.Context, ll *slog.Logger, host string, port int, filter *GeoFilter, hedgeDelay time.Duration) (net.Conn, error) {
	if m.healthChecker != nil && !m.healthChecker.HasAnyUDPAvailable() {
		select {
		// 等 UDP 电路自己的就绪信号;TCP 先成功不该把 UDP 入口提前放行。
		case <-m.healthChecker.FirstUDPProbeDone():
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(800 * time.Millisecond):
		}
	}

	isV6Target := isIPv6Address(host)
	var ordered []*Proxy
	if isV6Target {
		ordered = m.orderedProxiesV6UDP()
	} else {
		ordered = m.orderedProxiesUDP()
	}
	candidates := make([]*Proxy, 0)
	for _, proxy := range ordered {
		if isV6Target {
			if !proxy.V6UDPAvailable() {
				ll.Debug("UDPAssociate: skipping proxy for IPv6 UDP", "proxy", MaskProxyURL(proxy.URL))
				continue
			}
		} else {
			if !proxy.V4UDPAvailable() {
				ll.Debug("UDPAssociate: skipping proxy for UDP", "proxy", MaskProxyURL(proxy.URL))
				continue
			}
		}
		candidates = append(candidates, proxy)
	}
	if len(candidates) == 0 {
		// Resilience fallback: If all candidate proxies tripped circuit breakers due to transient
		// probe failures or network blips, attempt all non-manually-disabled proxies rather than
		// hard-dropping 100% of traffic. Real traffic can self-heal the circuit breaker if nodes are up.
		for _, proxy := range ordered {
			if isV6Target {
				if !proxy.IsV6UDPManuallyDisabled() && proxy.SupportsIPv6() && !proxy.IsIPv6Unsupported() {
					candidates = append(candidates, proxy)
				}
			} else {
				if !proxy.IsUDPManuallyDisabled() {
					candidates = append(candidates, proxy)
				}
			}
		}
		if len(candidates) > 0 {
			ll.Warn("all default UDP proxies tripped circuit breakers, attempting emergency fallback on configured proxies", "count", len(candidates))
		}
	}
	if filter != nil && filter.Mode != "" && len(candidates) > 0 {
		filtered, wasFallback := FilterProxiesByGeo(candidates, filter)
		if wasFallback {
			ll.Warn("all UDP candidate proxies excluded by geo filter, falling back to unfiltered proxies", "filter", filter.Raw, "count", len(candidates))
		} else {
			ll.Debug("filtered UDP candidate proxies by geo", "filter", filter.Raw, "before", len(candidates), "after", len(filtered))
			candidates = filtered
		}
	}
	if len(candidates) == 0 {
		if isV6Target {
			return nil, fmt.Errorf("no default UDP proxy available supporting IPv6 for %s:%d", host, port)
		}
		return nil, fmt.Errorf("no default UDP proxy available")
	}
	dial := func(ctx context.Context, p *Proxy) (net.Conn, error) {
		return m.establishUDPRelay(ctx, p, host, port)
	}
	// 单节点无备胎:不套更紧的 attemptTimeout,保持 SOCKS5 层 10s 的历史容忍。
	if len(candidates) == 1 {
		p := candidates[0]
		ll.Debug("UDPAssociate: trying proxy", "proxy", MaskProxyURL(p.URL),
			"target", fmt.Sprintf("%s:%d", host, port))
		conn, err := dial(ctx, p)
		if err != nil {
			ll.Warn("UDP proxy failed", "url", MaskProxyURL(p.URL), "error", err)
			if isV6Target {
				if !p.v6Health.IsAvailable() || p.v6Health.Latency() == 0 {
					p.SetIPv6Capability(IPv6CapUnsupported)
					ll.Warn("UDP proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(p.URL), "error", err)
				}
				if m.healthChecker != nil {
					m.healthChecker.RecordV6UDPFailure(p, err)
				}
			} else if m.healthChecker != nil {
				m.healthChecker.RecordUDPFailure(p, err)
			}
			return nil, fmt.Errorf("no default UDP proxy available: %w", err)
		}
		if isV6Target {
			p.SetIPv6Capability(IPv6CapSupported)
		}
		ll.Debug("UDPAssociate: proxy succeeded", "proxy", MaskProxyURL(p.URL))
		return conn, nil
	}
	// 真实流量的关联"成功"不喂熔断器(ASSOCIATE 成功或 fast-path raw 都不证明中继活,
	// raw 的证据由 establishUDPRelay 内的 DNS 问答保证);真实失败由 onFail 记账——赢家
	// 产生后陪跑候选的取消走不进这里,不会污染熔断状态。
	var onWin func(*Proxy)
	if isV6Target {
		onWin = func(p *Proxy) {
			p.SetIPv6Capability(IPv6CapSupported)
		}
	}
	var onFail func(*Proxy, error)
	if m.healthChecker != nil {
		onFail = func(p *Proxy, err error) {
			if isV6Target {
				if !p.v6Health.IsAvailable() || p.v6Health.Latency() == 0 {
					p.SetIPv6Capability(IPv6CapUnsupported)
					ll.Warn("UDP proxy failed on IPv6 destination, marking IPv6 unsupported", "url", MaskProxyURL(p.URL), "error", err)
				}
				m.healthChecker.RecordV6UDPFailure(p, err)
				return
			}
			m.healthChecker.RecordUDPFailure(p, err)
		}
	}
	return m.hedgedDialWithDelay(ctx, ll, candidates, "UDP proxy", "no default UDP proxy available", hedgeDelay, dial, onWin, onFail)
}

// IPStackCapability encapsulates the TCP and UDP capability sub-groups for a single IP stack (IPv4 or IPv6).
type IPStackCapability struct {
	Supported bool                `json:"supported"`
	ExitIP    string              `json:"exit_ip,omitempty"`
	TCP       ProxyHealthSnapshot `json:"tcp"`
	UDP       ProxyHealthSnapshot `json:"udp"`
}

type ProxyInfo struct {
	Alias string `json:"alias"`
	URL   string `json:"url"`
	// Name is the node's friendly name from the ss:// #fragment (see Proxy.Name);
	// empty for URLs without one.
	Name   string `json:"name"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Scheme string `json:"scheme"`
	// UDPInTCP reports whether the node is configured as a hev UDP-in-TCP relay
	// (see Proxy.UDPInTCP). The panel reads this to pre-check the switch when editing.
	UDPInTCP bool `json:"udp_in_tcp"`
	// Mode is the effective mode derived purely from scheme capability plus probe results
	// (see Proxy.EffectiveMode) — the value routing actually uses, so it moves over time.
	Mode string `json:"mode"`
	// UDPCapability is how this node's UDP relay works, auto-detected from probing and real
	// traffic (unknown/standard/raw/none, see Proxy.UDPCapability). unknown means not yet
	// detected — e.g. health check disabled or a non-UDP scheme that is never probed.
	UDPCapability  string              `json:"udp_capability"`
	IPv6Capability string              `json:"ipv6_capability"`
	SupportsIPv6   bool                `json:"supports_ipv6"`
	Health         ProxyHealthSnapshot `json:"health"`     // backward-compatible v4 tcp
	UDPHealth      ProxyHealthSnapshot `json:"udp_health"` // backward-compatible v4 udp
	V4             IPStackCapability   `json:"v4"`         // IPv4 大组: TCP / UDP 小组
	V6             IPStackCapability   `json:"v6"`         // IPv6 大组: TCP / UDP 小组
	PingLatency    time.Duration       `json:"ping_latency,omitempty"`
	CountryCode    string              `json:"country_code,omitempty"`
	ExitIP         string              `json:"exit_ip,omitempty"`
	ExitIPv4       string              `json:"exit_ipv4,omitempty"`
	ExitIPv6       string              `json:"exit_ipv6,omitempty"`
	Provider       string              `json:"provider,omitempty"`
	Enabled        bool                `json:"enabled"`
}

func buildStackCapabilities(proxy *Proxy) (v4 IPStackCapability, v6 IPStackCapability) {
	hSnap := proxy.health.Snapshot()
	uSnap := proxy.udpHealth.Snapshot()
	if !proxy.SchemeSupportsUDP() {
		uSnap.Available = false
		uSnap.State = "n/a"
	}
	v4 = IPStackCapability{
		Supported: !strings.Contains(proxy.Host, ":") || proxy.ExitIPv4() != "" || (hSnap.Available && hSnap.Latency > 0),
		ExitIP:    proxy.ExitIPv4(),
		TCP:       hSnap,
		UDP:       uSnap,
	}

	v6Supported := proxy.SupportsIPv6()
	v6TCPSnap := proxy.v6Health.Snapshot()
	v6UDPSnap := proxy.v6UDPHealth.Snapshot()
	if !proxy.SchemeSupportsUDP() {
		v6UDPSnap.Available = false
		v6UDPSnap.State = "n/a"
	} else if !v6Supported && proxy.IsIPv6Unsupported() {
		if !v6UDPSnap.Manual {
			if v6UDPSnap.ConsecutiveFailures == 0 && v6UDPSnap.State != "open" {
				v6UDPSnap.State = "n/a"
			}
			v6UDPSnap.Available = false
		}
	}
	if !v6Supported && proxy.IsIPv6Unsupported() {
		if !v6TCPSnap.Manual {
			if v6TCPSnap.ConsecutiveFailures == 0 && v6TCPSnap.State != "open" {
				v6TCPSnap.State = "n/a"
			}
			v6TCPSnap.Available = false
		}
	}

	v6 = IPStackCapability{
		Supported: v6Supported,
		ExitIP:    proxy.ExitIPv6(),
		TCP:       v6TCPSnap,
		UDP:       v6UDPSnap,
	}
	return v4, v6
}

func (m *Manager) Proxies() []ProxyInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()

	reverseMap := make(map[*Proxy]string, len(m.aliasMap))
	for alias, proxy := range m.aliasMap {
		if proxy != nil {
			reverseMap[proxy] = alias
		}
	}

	infos := make([]ProxyInfo, 0, len(m.defaultProxies))
	for _, proxy := range m.defaultProxies {
		alias := reverseMap[proxy]
		v4Snap, v6Snap := buildStackCapabilities(proxy)
		udpCap := string(proxy.UDPCapability())
		if !proxy.SchemeSupportsUDP() {
			udpCap = "none"
		}
		isManualDown := (v4Snap.TCP.Manual && !v4Snap.TCP.Available) && (v4Snap.UDP.Manual && !v4Snap.UDP.Available)
		infos = append(infos, ProxyInfo{
			Alias:          alias,
			URL:            proxy.URL,
			Name:           proxy.Name,
			Host:           proxy.Host,
			Port:           proxy.Port,
			Scheme:         string(proxy.Scheme),
			UDPInTCP:       proxy.UDPInTCP,
			Enabled:        !isManualDown,
			Mode:           proxy.EffectiveMode(),
			UDPCapability:  udpCap,
			IPv6Capability: string(proxy.IPv6Capability()),
			SupportsIPv6:   proxy.SupportsIPv6(),
			Health:         v4Snap.TCP,
			UDPHealth:      v4Snap.UDP,
			V4:             v4Snap,
			V6:             v6Snap,
			PingLatency:    proxy.PingLatency(),
			CountryCode:    proxy.CountryCode(),
			ExitIP:         proxy.ExitIP(),
			ExitIPv4:       proxy.ExitIPv4(),
			ExitIPv6:       proxy.ExitIPv6(),
			Provider:       proxy.Provider,
		})
	}
	return infos
}

type NodeWarmState struct {
	Alias          string              `json:"alias"`
	URL            string              `json:"url"`
	Host           string              `json:"host"`
	Port           int                 `json:"port"`
	CountryCode    string              `json:"country_code,omitempty"`
	ExitIP         string              `json:"exit_ip,omitempty"`
	ExitIPv4       string              `json:"exit_ipv4,omitempty"`
	ExitIPv6       string              `json:"exit_ipv6,omitempty"`
	IPv6Capability string              `json:"ipv6_capability,omitempty"`
	UDPCapability  string              `json:"udp_capability,omitempty"`
	PingLatency    time.Duration       `json:"ping_latency,omitempty"`
	TCP            ProxyHealthSnapshot `json:"tcp"`
	UDP            ProxyHealthSnapshot `json:"udp"`
	V6TCP          ProxyHealthSnapshot `json:"v6_tcp"`
	V6UDP          ProxyHealthSnapshot `json:"v6_udp"`
}

// ExportNodeStates exports warm health, latency, manual pins, and capability states for all proxies.
func (m *Manager) ExportNodeStates() []NodeWarmState {
	m.mu.RLock()
	defer m.mu.RUnlock()

	reverseMap := make(map[*Proxy]string, len(m.aliasMap))
	for alias, proxy := range m.aliasMap {
		if proxy != nil {
			reverseMap[proxy] = alias
		}
	}

	result := make([]NodeWarmState, 0, len(m.defaultProxies))
	for _, proxy := range m.defaultProxies {
		alias := reverseMap[proxy]
		v4Snap, v6Snap := buildStackCapabilities(proxy)
		udpCap := string(proxy.UDPCapability())
		if !proxy.SchemeSupportsUDP() {
			udpCap = "none"
		}
		result = append(result, NodeWarmState{
			Alias:          alias,
			URL:            proxy.URL,
			Host:           proxy.Host,
			Port:           proxy.Port,
			CountryCode:    proxy.CountryCode(),
			ExitIP:         proxy.ExitIP(),
			ExitIPv4:       proxy.ExitIPv4(),
			ExitIPv6:       proxy.ExitIPv6(),
			IPv6Capability: string(proxy.IPv6Capability()),
			UDPCapability:  udpCap,
			PingLatency:    proxy.PingLatency(),
			TCP:            v4Snap.TCP,
			UDP:            v4Snap.UDP,
			V6TCP:          v6Snap.TCP,
			V6UDP:          v6Snap.UDP,
		})
	}
	return result
}

// ImportNodeStates restores warm node health, latencies, manual pins, and capabilities.
func (m *Manager) ImportNodeStates(states []NodeWarmState) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, s := range states {
		var p *Proxy
		if s.Alias != "" {
			p, _ = m.findProxyLocked(s.Alias)
		}
		if p == nil && s.URL != "" {
			for _, candidate := range m.defaultProxies {
				if candidate.URL == s.URL {
					p = candidate
					break
				}
			}
		}
		if p == nil && s.Host != "" && s.Port > 0 {
			for _, candidate := range m.defaultProxies {
				if candidate.Host == s.Host && candidate.Port == s.Port {
					p = candidate
					break
				}
			}
		}
		if p == nil {
			continue
		}

		// Restore health & circuit breaker states
		p.health.RestoreSnapshot(s.TCP)
		p.udpHealth.RestoreSnapshot(s.UDP)
		p.v6Health.RestoreSnapshot(s.V6TCP)
		p.v6UDPHealth.RestoreSnapshot(s.V6UDP)

		// Restore latencies & geo info
		if s.PingLatency > 0 {
			p.SetPingLatency(s.PingLatency)
		}
		if s.CountryCode != "" {
			p.SetCountryCode(s.CountryCode)
		}
		if s.ExitIPv4 != "" {
			p.SetExitIPv4(s.ExitIPv4)
		}
		if s.ExitIPv6 != "" {
			p.SetExitIPv6(s.ExitIPv6)
		}
		if s.ExitIP != "" {
			p.SetGeoInfo(s.CountryCode, s.ExitIP)
		}

		// Restore capabilities
		if s.IPv6Capability != "" && s.IPv6Capability != string(IPv6CapUnknown) {
			p.SetIPv6Capability(IPv6Capability(s.IPv6Capability))
		}
		if s.UDPCapability != "" && s.UDPCapability != string(UDPCapUnknown) {
			p.SetUDPCapability(UDPCapability(s.UDPCapability))
		}
	}

	// Invalidate rotation latency bands so new latencies take effect immediately
	for i := range m.order {
		m.order[i].band.Store(nil)
	}
}

// findProxyLocked searches for a proxy by alias. If an exact match is not found,
// it falls back to case-insensitive match, and then to matching proxy.Name
// (e.g. for provider nodes where the displayed name omits the [Provider] prefix).
// Caller must hold m.mu (RLock or Lock).
func (m *Manager) findProxyLocked(alias string) (*Proxy, string) {
	if p, ok := m.aliasMap[alias]; ok && p != nil {
		return p, alias
	}
	aliasClean := strings.TrimSpace(alias)
	for k, p := range m.aliasMap {
		if p == nil {
			continue
		}
		if strings.EqualFold(k, aliasClean) {
			return p, k
		}
		if p.Name != "" && strings.EqualFold(p.Name, aliasClean) {
			return p, k
		}
		// If k has a "[Provider] " prefix (e.g. "[Lantern] node-name"), allow matching without the prefix
		if strings.HasPrefix(k, "[") {
			if idx := strings.Index(k, "] "); idx != -1 {
				unprefixed := strings.TrimSpace(k[idx+2:])
				if strings.EqualFold(unprefixed, aliasClean) {
					return p, k
				}
			}
		}
	}
	return nil, ""
}

// FindProxy returns the Proxy object for the given alias, or nil if not found.
func (m *Manager) FindProxy(alias string) *Proxy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, _ := m.findProxyLocked(alias)
	return p
}

// ProxyInfo returns the snapshot info for a specific proxy alias.
func (m *Manager) ProxyInfo(alias string) (ProxyInfo, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	proxy, canonicalAlias := m.findProxyLocked(alias)
	if proxy == nil {
		return ProxyInfo{}, false
	}
	v4Snap, v6Snap := buildStackCapabilities(proxy)
	return ProxyInfo{
		Alias:          canonicalAlias,
		URL:            proxy.URL,
		Name:           proxy.Name,
		Host:           proxy.Host,
		Port:           proxy.Port,
		Scheme:         string(proxy.Scheme),
		UDPInTCP:       proxy.UDPInTCP,
		Mode:           proxy.EffectiveMode(),
		UDPCapability:  string(proxy.UDPCapability()),
		IPv6Capability: string(proxy.IPv6Capability()),
		SupportsIPv6:   proxy.SupportsIPv6(),
		Health:         v4Snap.TCP,
		UDPHealth:      v4Snap.UDP,
		V4:             v4Snap,
		V6:             v6Snap,
		PingLatency:    proxy.PingLatency(),
		CountryCode:    proxy.CountryCode(),
		ExitIP:         proxy.ExitIP(),
		ExitIPv4:       proxy.ExitIPv4(),
		ExitIPv6:       proxy.ExitIPv6(),
		Provider:       proxy.Provider,
	}, true
}

// SetCircuitHealth pins or releases one (or all) of a proxy's circuits. circuit is
// "v4_tcp", "v4_udp", "v6_tcp", "v6_udp", "tcp", "udp" or "both"; action is "enable" (force up),
// "disable" (force down) or "auto" (release back to automatic health-check control). Pinned circuits stay put
// across probe cycles until released.
func (m *Manager) SetCircuitHealth(alias, circuit, action string) error {
	m.mu.RLock()
	proxy, _ := m.findProxyLocked(alias)
	m.mu.RUnlock()
	if proxy == nil {
		return fmt.Errorf("proxy alias %q not found", alias)
	}
	apply := func(ph *ProxyHealth) {
		switch action {
		case "enable":
			ph.SetManualState(true)
		case "disable":
			ph.SetManualState(false)
		case "auto":
			ph.ClearManualState()
		}
	}
	switch circuit {
	case "v4_tcp", "tcp4":
		apply(&proxy.health)
	case "v4_udp", "udp4":
		apply(&proxy.udpHealth)
	case "v6_tcp", "tcp6":
		apply(&proxy.v6Health)
		if action == "enable" && proxy.IsIPv6Unsupported() {
			proxy.SetIPv6Capability(IPv6CapUnknown)
		}
	case "v6_udp", "udp6":
		apply(&proxy.v6UDPHealth)
		if action == "enable" && proxy.IsIPv6Unsupported() {
			proxy.SetIPv6Capability(IPv6CapUnknown)
		}
	case "v4", "ipv4":
		apply(&proxy.health)
		apply(&proxy.udpHealth)
	case "v6", "ipv6":
		apply(&proxy.v6Health)
		apply(&proxy.v6UDPHealth)
		if action == "enable" {
			proxy.PinIPv6(true)
			proxy.SetIPv6Capability(IPv6CapSupported)
		} else if action == "disable" {
			proxy.PinIPv6(false)
		} else if action == "auto" {
			proxy.ClearIPv6Pin()
		}
	case "tcp":
		apply(&proxy.health)
		apply(&proxy.v6Health)
		if action == "enable" && proxy.IsIPv6Unsupported() {
			proxy.SetIPv6Capability(IPv6CapUnknown)
		}
	case "udp":
		apply(&proxy.udpHealth)
		apply(&proxy.v6UDPHealth)
		if action == "enable" && proxy.IsIPv6Unsupported() {
			proxy.SetIPv6Capability(IPv6CapUnknown)
		}
	default: // "both", "all", ""
		apply(&proxy.health)
		apply(&proxy.udpHealth)
		apply(&proxy.v6Health)
		apply(&proxy.v6UDPHealth)
		if action == "enable" {
			proxy.PinIPv6(true)
			proxy.SetIPv6Capability(IPv6CapSupported)
		} else if action == "disable" {
			proxy.PinIPv6(false)
		} else if action == "auto" {
			proxy.ClearIPv6Pin()
		}
	}
	slog.Info("manual proxy health set", "alias", alias, "circuit", circuit, "action", action)
	return nil
}

// HealthChecker returns the upstream health checker instance, or nil if none is configured.
func (m *Manager) HealthChecker() *HealthChecker {
	return m.healthChecker
}

// ResetAutoOpenedCircuits is the "one-click recover nodes" action: every circuit the
// health checker auto-opened (probe-failure Open/HalfOpen with no manual pin) is returned
// to closed, so it is immediately usable again and re-validated by the next probe. Manual
// pins — force-up or force-down — are never touched, and recovery stays temporary: another
// probe/traffic failure re-opens the circuit through the normal flow. Returns how many
// circuits were reset.
func (m *Manager) ResetAutoOpenedCircuits() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var n int
	for _, proxy := range m.defaultProxies {
		if proxy.health.resetAutoOpened() {
			n++
		}
		if proxy.SchemeSupportsUDP() && proxy.udpHealth.resetAutoOpened() {
			n++
		}
		v6TCPReset := proxy.v6Health.resetAutoOpened()
		if v6TCPReset {
			n++
		}
		v6UDPReset := proxy.SchemeSupportsUDP() && proxy.v6UDPHealth.resetAutoOpened()
		if v6UDPReset {
			n++
		}
		if (v6TCPReset || v6UDPReset) && !proxy.IsIPv6Pinned() {
			if proxy.IsIPv6Unsupported() {
				proxy.SetIPv6Capability(IPv6CapUnknown)
			}
		}
	}
	return n
}

// HandleNetworkChange handles an underlying physical network handover (e.g. Wi-Fi <-> Cellular).
// It drains stale pooled UDP sockets, resets circuit breaker failure counts on all proxies
// (preserving explicit manual pins), and triggers an immediate health probe on the new network.
func (m *Manager) HandleNetworkChange() {
	m.mu.RLock()
	allAliases := make([]*Proxy, 0, len(m.aliasMap))
	for _, p := range m.aliasMap {
		allAliases = append(allAliases, p)
	}
	hc := m.healthChecker
	pool := m.dnsUDPPool
	m.mu.RUnlock()

	if pool != nil {
		pool.Close()
	}

	for _, p := range allAliases {
		if p != nil {
			p.health.ResetFailures()
			p.v6Health.ResetFailures()
			if p.SchemeSupportsUDP() {
				p.udpHealth.ResetFailures()
				p.v6UDPHealth.ResetFailures()
			}
			if !p.IsIPv6Pinned() && p.IsIPv6Unsupported() {
				p.SetIPv6Capability(IPv6CapUnknown)
			}
		}
	}

	if hc != nil {
		hc.ProbeAll()
	}
	slog.Info("upstream manager handled network change: pool drained, circuits reset, probing all nodes")
}

func (m *Manager) Strategy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.strategy
}

// UpstreamActiveNodeStatus records the current active routing state for Android UI/notifications.
type UpstreamActiveNodeStatus struct {
	Strategy      string `json:"strategy"`
	V4Node        string `json:"v4_node"`
	V4LatencyMs   int64  `json:"v4_latency_ms"`
	V6Node        string `json:"v6_node"`
	V6LatencyMs   int64  `json:"v6_latency_ms"`
	DualStackNode bool   `json:"dual_stack_node"`
	AllowIPv4     bool   `json:"allow_ipv4"`
	AllowIPv6     bool   `json:"allow_ipv6"`
}

// SetStrategy dynamically updates the upstream routing strategy.
func (m *Manager) SetStrategy(strategy string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	if strategy == "" {
		strategy = "failover"
	}
	m.strategy = strategy
	for i := range m.order {
		m.order[i].band.Store(nil)
	}
	slog.Info("upstream manager strategy dynamically updated", "strategy", m.strategy)
}

// CycleStrategy cycles through the 4 supported routing strategies (failover -> latency -> round_robin -> random -> failover).
func (m *Manager) CycleStrategy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := "failover"
	switch m.strategy {
	case "failover":
		next = "latency"
	case "latency":
		next = "round_robin"
	case "round_robin":
		next = "random"
	case "random":
		next = "failover"
	default:
		next = "latency"
	}
	m.strategy = next
	for i := range m.order {
		m.order[i].band.Store(nil)
	}
	slog.Info("upstream manager strategy cycled", "strategy", m.strategy)
	return m.strategy
}

// ProbeAll immediately triggers an active probe on all proxies, resets auto-opened circuits,
// and invalidates the latency candidate bands so the latest fast node is immediately picked.
func (m *Manager) ProbeAll() {
	m.ResetAutoOpenedCircuits()
	for i := range m.order {
		m.order[i].band.Store(nil)
	}

	m.mu.RLock()
	hc := m.healthChecker
	m.mu.RUnlock()
	if hc != nil {
		hc.ProbeAll()
	}
}

// SetScreenState notifies the upstream health checker whether the device screen is on.
func (m *Manager) SetScreenState(screenOn bool) {
	if m == nil {
		return
	}
	m.mu.RLock()
	hc := m.healthChecker
	m.mu.RUnlock()
	if hc != nil {
		hc.SetScreenState(screenOn)
	}
}

// ActiveNodeStatus returns the current primary nodes for IPv4 and IPv6 traffic.
func (m *Manager) ActiveNodeStatus() UpstreamActiveNodeStatus {
	if m == nil {
		return UpstreamActiveNodeStatus{
			Strategy:  "failover",
			AllowIPv4: true,
			AllowIPv6: true,
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	allowV4 := m.allowIPv4.Load()
	allowV6 := m.allowIPv6.Load()

	status := UpstreamActiveNodeStatus{
		Strategy:  m.strategy,
		AllowIPv4: allowV4,
		AllowIPv6: allowV6,
	}
	if status.Strategy == "" {
		status.Strategy = "failover"
	}

	var v4Proxy *Proxy
	if allowV4 {
		orderedV4 := m.orderedProxiesForInternalLocked(transportV4TCP, true)
		for _, p := range orderedV4 {
			if p.V4TCPAvailable() {
				v4Proxy = p
				break
			}
		}
		if v4Proxy != nil {
			status.V4Node = v4Proxy.DisplayName()
			status.V4LatencyMs = v4Proxy.health.Latency().Milliseconds()
		}
	}

	var v6Proxy *Proxy
	if allowV6 {
		orderedV6 := m.orderedProxiesForInternalLocked(transportV6TCP, true)
		for _, p := range orderedV6 {
			if p.V6TCPAvailable() {
				v6Proxy = p
				break
			}
		}
		if v6Proxy == nil {
			for _, p := range m.orderedProxiesForInternalLocked(transportV6UDP, true) {
				if p.V6UDPAvailable() {
					v6Proxy = p
					break
				}
			}
		}
		if v6Proxy != nil {
			status.V6Node = v6Proxy.DisplayName()
			v6Lat := v6Proxy.v6Health.Latency()
			if v6Lat <= 0 {
				v6Lat = v6Proxy.v6UDPHealth.Latency()
			}
			status.V6LatencyMs = v6Lat.Milliseconds()
		}
	}

	if allowV4 && allowV6 && v4Proxy != nil && v6Proxy != nil && v4Proxy == v6Proxy {
		status.DualStackNode = true
	}
	return status
}

// TestProxy runs an on-demand, real network test for the given proxy alias and protocol ("ping", "tcp" or "udp").
// Returns the round-trip latency and any error encountered during the probe.
func (m *Manager) TestProxy(ctx context.Context, alias, protocol string) (time.Duration, error) {
	m.mu.RLock()
	proxy, _ := m.findProxyLocked(alias)
	m.mu.RUnlock()
	if proxy == nil {
		return 0, fmt.Errorf("proxy alias %q not found", alias)
	}

	protocol = strings.ToLower(protocol)
	var latency time.Duration
	var err error

	switch protocol {
	case "tcping", "ping":
		start := time.Now()
		conn, dialErr := proxy.dial(ctx)
		if dialErr != nil {
			proxy.SetPingLatency(0)
			return 0, dialErr
		}
		latency = time.Since(start)
		_ = conn.Close()
		proxy.SetPingLatency(latency)
	case "v4_tcp", "tcp", "tcp4":
		// Probe cdn-cgi/trace directly to resolve real latency, exit IP, and country code
		latency, err = probeTCP(ctx, proxy, "http://cp.cloudflare.com/cdn-cgi/trace")
		if err != nil && m.healthChecker != nil {
			// Fallback to configured health check probe URL if cdn-cgi/trace fails
			latency, err = m.healthChecker.ProbeTCP(ctx, proxy)
		}
		if err == nil {
			// Apply the manual-test result directly: an explicit test must verify the
			// circuit even while automatic health checks are disabled, where RecordSuccess
			// would discard it.
			proxy.health.MarkVerifiedSuccess(latency)
		} else {
			if m.healthChecker != nil {
				m.healthChecker.RecordFailure(proxy, err)
			}
		}
	case "v4_udp", "udp", "udp4":
		if !proxy.SchemeSupportsUDP() {
			return 0, fmt.Errorf("proxy scheme %s does not support UDP", proxy.Scheme)
		}
		if m.healthChecker != nil {
			latency, err = m.healthChecker.ProbeUDP(ctx, proxy)
		} else {
			dummyHC := NewHealthChecker(config.HealthCheckConf{}, nil)
			latency, err = dummyHC.ProbeUDP(ctx, proxy)
		}
		if err == nil {
			proxy.udpHealth.MarkVerifiedSuccess(latency)
			if proxy.CountryCode() == "" || proxy.ExitIPv4() == "" {
				_ = discoverGeoViaUDP(ctx, proxy, false)
			}
		} else {
			if m.healthChecker != nil {
				m.healthChecker.RecordUDPFailure(proxy, err)
			}
		}
	case "v6_tcp", "ipv6", "v6", "tcp6":
		if m.healthChecker != nil {
			latency, err = m.healthChecker.ProbeIPv6(ctx, proxy)
		} else {
			dummyHC := NewHealthChecker(config.HealthCheckConf{}, nil)
			latency, err = dummyHC.ProbeIPv6(ctx, proxy)
		}
		if err == nil {
			proxy.v6Health.MarkVerifiedSuccess(latency)
			proxy.SetIPv6Capability(IPv6CapSupported)
		} else {
			if !proxy.v6UDPHealth.IsAvailable() || proxy.v6UDPHealth.Latency() == 0 {
				proxy.SetIPv6Capability(IPv6CapUnsupported)
			}
			if m.healthChecker != nil {
				m.healthChecker.RecordV6Failure(proxy, err)
			}
		}
	case "v6_udp", "udp6":
		if !proxy.SchemeSupportsUDP() {
			return 0, fmt.Errorf("proxy scheme %s does not support UDP", proxy.Scheme)
		}
		if m.healthChecker != nil {
			latency, err = m.healthChecker.ProbeIPv6UDP(ctx, proxy)
		} else {
			dummyHC := NewHealthChecker(config.HealthCheckConf{}, nil)
			latency, err = dummyHC.ProbeIPv6UDP(ctx, proxy)
		}
		if err == nil {
			proxy.v6UDPHealth.MarkVerifiedSuccess(latency)
			proxy.SetIPv6Capability(IPv6CapSupported)
			if proxy.CountryCode() == "" || proxy.ExitIPv6() == "" {
				_ = discoverGeoViaUDP(ctx, proxy, true)
			}
		} else {
			if !proxy.v6Health.IsAvailable() || proxy.v6Health.Latency() == 0 {
				proxy.SetIPv6Capability(IPv6CapUnsupported)
			}
			if m.healthChecker != nil {
				m.healthChecker.RecordV6UDPFailure(proxy, err)
			}
		}
	default:
		return 0, fmt.Errorf("invalid protocol %q, must be ping, tcp, udp, v6_tcp, or v6_udp", protocol)
	}

	return latency, err
}

// ReportDNSUDPError notifies the health checker of a real-traffic DNS failure over UDP
// on the proxy associated with conn.
func (m *Manager) ReportDNSUDPError(conn net.Conn, err error) {
	if m == nil || m.healthChecker == nil || conn == nil || err == nil {
		return
	}
	type proxyCarrier interface {
		Proxy() *Proxy
	}
	if carrier, ok := conn.(proxyCarrier); ok {
		if p := carrier.Proxy(); p != nil {
			m.healthChecker.RecordUDPFailure(p, err)
		}
	}
}

// ReportDNSUDPSuccess notifies the health checker of a successful real-traffic DNS round-trip
// over UDP on the proxy associated with conn.
func (m *Manager) ReportDNSUDPSuccess(conn net.Conn, latency time.Duration) {
	if m == nil || m.healthChecker == nil || conn == nil {
		return
	}
	type proxyCarrier interface {
		Proxy() *Proxy
	}
	if carrier, ok := conn.(proxyCarrier); ok {
		if p := carrier.Proxy(); p != nil {
			m.healthChecker.RecordUDPSuccess(p, latency)
		}
	}
}

// probeInitialGeo asynchronously discovers country codes and exit IPs for all proxies in the background.
func (m *Manager) probeInitialGeo() {
	m.mu.RLock()
	if m.stopped {
		m.mu.RUnlock()
		return
	}
	proxies := make([]*Proxy, len(m.defaultProxies))
	copy(proxies, m.defaultProxies)
	m.mu.RUnlock()
	m.probeInitialGeoFor(proxies)
}

func (m *Manager) probeInitialGeoFor(proxies []*Proxy) {
	m.mu.RLock()
	if m.stopped {
		m.mu.RUnlock()
		return
	}
	ctx := m.ctx
	m.mu.RUnlock()

	if len(proxies) == 0 || ctx == nil {
		return
	}

	allowV4 := m.allowIPv4.Load()
	allowV6 := m.allowIPv6.Load()

	safego.Go("upstream.initialGeo", func() {
		sem := make(chan struct{}, 5)
		var wg sync.WaitGroup
		for _, p := range proxies {
			if p == nil {
				continue
			}
			needsGeo := allowV4 && (p.ExitIPv4() == "" || p.CountryCode() == "")
			canProbeIPv6 := p.IPv6Pin() == nil || *p.IPv6Pin()
			needsIPv6 := allowV6 && canProbeIPv6 && (p.IPv6Capability() == IPv6CapUnknown || p.ExitIPv6() == "")
			if !needsGeo && !needsIPv6 {
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			wg.Add(1)
			proxy := p
			safego.Go("upstream.initialGeo.node", func() {
				defer func() {
					<-sem
					wg.Done()
				}()
				probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				var innerWg sync.WaitGroup
				if needsGeo {
					innerWg.Add(1)
					safego.Go("upstream.initialGeo.trace", func() {
						defer innerWg.Done()
						lat, err := probeTCP(probeCtx, proxy, "http://cp.cloudflare.com/cdn-cgi/trace")
						if err == nil {
							proxy.health.UpdateLatency(lat)
							m.checkAndRemoveCNNode(proxy)
						} else if proxy.SchemeSupportsUDP() {
							_ = discoverGeoViaUDP(probeCtx, proxy, false)
							m.checkAndRemoveCNNode(proxy)
						}
					})
				}
				if needsIPv6 {
					innerWg.Add(1)
					safego.Go("upstream.initialGeo.ipv6", func() {
						defer innerWg.Done()
						_, err := probeIPv6(probeCtx, proxy)
						if err != nil && proxy.SchemeSupportsUDP() && proxy.ExitIPv6() == "" {
							_ = discoverGeoViaUDP(probeCtx, proxy, true)
						}
						m.checkAndRemoveCNNode(proxy)
					})
				}
				innerWg.Wait()
				m.checkAndRemoveCNNode(proxy)
			})
		}
		wg.Wait()
	})
}
