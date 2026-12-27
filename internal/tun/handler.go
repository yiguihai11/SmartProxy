package tun

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	singtun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"smartproxy/internal/config"
	"smartproxy/internal/dns"
	"smartproxy/internal/dpi"
	"smartproxy/internal/fwmark"
	"smartproxy/internal/netutil"
	"smartproxy/internal/portal"
	"smartproxy/internal/quic"
	"smartproxy/internal/relay"
	"smartproxy/internal/route"
	"smartproxy/internal/rules"
	"smartproxy/internal/safego"
	"smartproxy/internal/singbox"
	"smartproxy/internal/trace"
	"smartproxy/internal/udp"

	"smartproxy/internal/upstream"
)

type TUNHandler struct {
	config      atomic.Pointer[config.Config]
	router      *route.Router
	ruleEng     *rules.Engine
	upstreamMgr *upstream.Manager
	dnsHandler  *dns.Handler
	portalMgr   atomic.Pointer[portal.Manager]
	isTethering atomic.Bool

	// uidResolver 反向回调(Android 侧实现):按连接反查所属 app UID,命中
	// config.TUN.BlockedUIDs 即拦截。startRouter 时注入一次,之后只读。
	uidResolverFn atomic.Pointer[UIDResolverFunc]

	// connStats 连接监控(「联网状态」页数据源):懒开关,页面打开才采集。
	// 指针字段:NewConnStats 分配共享实例,handler 与 liveTCP 同持;原子字段
	// (atomic.Bool/Int32)按值拷贝会被 go vet 拒(copylocks)。
	connStats *ConnStats

	// liveTCP 活跃 TCP 连接句柄注册表(「联网状态」页封禁时按 ACL 扫描掐断)。
	// 与 connStats 共享同一 ConnStats,掐断时可即时移除统计记录。
	liveTCP *liveTCP

	blockedClientIPs sync.Map

	udpSessions     sync.Map
	udpSessionCount atomic.Int64
	cleanerOnce     sync.Once
	cleanerStopCh   chan struct{}
	closeOnce       sync.Once

	// Cleanup functions for the "selective source routing" installed when auto_route=false (executed when the TUN closes)
	selectiveCleanupMu sync.Mutex
	selectiveCleanup   []func()
}

// Compile-time assertion: TUNHandler must implement the singtun.Handler interface.
// If the signatures of the callback methods (JudgeFlow / NewDNSPacket / NewConnectionEx / NewPacketConnectionEx)
// do not match sing-tun, this will fail to compile.
var _ singtun.Handler = (*TUNHandler)(nil)

// maxUDPSessions bounds the TUN UDP session table (udpSessions). Caps at 2048 (aligned
// with internal/udp); without a matching cap here a flood of distinct UDP
// destinations would grow the map — one goroutine + one remote conn per session — until OOM.
const maxUDPSessions = 2048

func NewHandler(cfg *config.Config, r *route.Router, re *rules.Engine, um *upstream.Manager, dh *dns.Handler) *TUNHandler {
	h := &TUNHandler{
		router:        r,
		ruleEng:       re,
		upstreamMgr:   um,
		dnsHandler:    dh,
		cleanerStopCh: make(chan struct{}),
	}
	// connStats 指针字段:NewConnStats 分配共享实例,handler 与 liveTCP 同持
	// (掐断时 Remove 统计记录才作用在同一张表上)。
	h.connStats = NewConnStats()
	h.liveTCP = newLiveTCP(h.connStats)
	h.config.Store(cfg)
	return h
}

func (h *TUNHandler) startUDPCleaner() {
	h.cleanerOnce.Do(func() {
		safego.Go("tun.udpCleaner", func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					now := time.Now().Unix()
					h.udpSessions.Range(func(key, value any) bool {
						sess := value.(*tunUdpSession)
						if now-sess.lastActive.Load() > int64(sess.timeout.Seconds()) {
							sess.signalClose()
							h.deleteUDPSession(key.(string))
						}
						return true
					})
				case <-h.cleanerStopCh:
					h.udpSessions.Range(func(key, value any) bool {
						sess := value.(*tunUdpSession)
						sess.signalClose()
						h.deleteUDPSession(key.(string))
						return true
					})
					return
				}
			}
		})
	})
}

func (h *TUNHandler) Close() {
	h.closeOnce.Do(func() {
		close(h.cleanerStopCh)
		h.cleanSelectiveRoutes()
		fwmark.Disable()
	})
}

func (h *TUNHandler) setSelectiveCleanup(cleanups []func()) {
	h.selectiveCleanupMu.Lock()
	h.selectiveCleanup = append(h.selectiveCleanup, cleanups...)
	h.selectiveCleanupMu.Unlock()
}

func (h *TUNHandler) cleanSelectiveRoutes() {
	h.selectiveCleanupMu.Lock()
	cleanups := h.selectiveCleanup
	h.selectiveCleanup = nil
	h.selectiveCleanupMu.Unlock()
	for _, fn := range cleanups {
		fn()
	}
}

func (h *TUNHandler) ReloadConfig(cfg *config.Config) {
	h.config.Store(cfg)
}

// SetPortalManager attaches the captive portal manager.
func (h *TUNHandler) SetPortalManager(mgr *portal.Manager) {
	h.portalMgr.Store(mgr)
}

// SetConnStatsEnabled 开关连接监控(「联网状态」页):页面打开采集、关闭即停。
// 关闭时数据路径零开销(handler 只在 enabled 时登记/包装连接)。
func (h *TUNHandler) SetConnStatsEnabled(on bool) {
	h.connStats.SetEnabled(on)
}

// ConnectionStats 返回按 app(uid)分组的连接快照 JSON(供 UI 每秒轮询)。
// 默认采用按需轻量快照(仅当前查看的目标带 conns 明细),大幅降低 CPU 与 GC 压力。
func (h *TUNHandler) ConnectionStats() string {
	return h.connStats.SnapshotSummary()
}

// FullConnectionStats 返回全量连接快照(含所有连接明细)。
func (h *TUNHandler) FullConnectionStats() string {
	return h.connStats.Snapshot()
}

// SetConnStatsPin 固定某 app(uid)的连接不被 idle 清扫并在快照中下发明细;-1 解除。
func (h *TUNHandler) SetConnStatsPin(uid int32) {
	h.connStats.SetPin(uid)
}

// SetConnStatsPinIP 固定某下挂设备 IP 的连接不被 idle 清扫并在快照中下发明细;空串解除。
func (h *TUNHandler) SetConnStatsPinIP(ip string) {
	h.connStats.SetPinIP(ip)
}

// KillBlockedConnections 在 ACL 规则变更(Reload)后扫描现存连接,命中新封锁目标
// (域名/IP)的立即掐断 —— 让「加入 ACL」除了拒绝新连接,对现存连接也即时生效。
// 由 ACL reloader 回调调用(任何 ACL 变更都触发,幂等:只掐命中的)。
func (h *TUNHandler) KillBlockedConnections() {
	for _, hd := range h.liveTCP.snapshot() {
		host := hd.hostValue()
		blocked := (host != "" && h.ruleEng.IsDomainBlocked(host)) || h.ruleEng.IsIPBlocked(hd.ip)
		if blocked {
			slog.Info("TUN killed connection blocked by ACL", "host", host, "ip", hd.ip, "port", hd.port)
			hd.kill()
			// 立即注销,不等 relay 返回;relay 侧的 defer remove 幂等(已删则无操作)。
			h.liveTCP.remove(hd)
		}
	}
	h.udpSessions.Range(func(key, value any) bool {
		sess := value.(*tunUdpSession)
		if h.ruleEng.IsIPBlocked(sess.ip) {
			slog.Info("TUN killed UDP session blocked by ACL", "ip", sess.ip)
			sess.signalClose()
		}
		return true
	})
}

// ResetActiveConnections drops all active TCP connections and UDP sessions on the TUN interface.
// During physical network handover (e.g. Wi-Fi <-> Cellular), sockets bound to the old physical
// network are dead and would otherwise hang until TCP timeout (1-2 minutes).
// Terminating them prompts client apps (browsers, streaming) to reconnect immediately over the new network.
func (h *TUNHandler) ResetActiveConnections() {
	if h.liveTCP != nil {
		for _, hd := range h.liveTCP.snapshot() {
			hd.kill()
			h.liveTCP.remove(hd)
		}
	}
	h.udpSessions.Range(func(key, value any) bool {
		if sess, ok := value.(*tunUdpSession); ok {
			sess.signalClose()
		}
		return true
	})
	slog.Info("TUN reset all active TCP connections and UDP sessions due to network change")
}

// BlockClientIP blocks all traffic from client IP and kills its existing connections.
func (h *TUNHandler) BlockClientIP(ip string) {
	if ip == "" {
		return
	}
	h.blockedClientIPs.Store(ip, struct{}{})
	h.KillBySrcIP(ip)
}

// UnblockClientIP removes client IP from block list.
func (h *TUNHandler) UnblockClientIP(ip string) {
	if ip == "" {
		return
	}
	h.blockedClientIPs.Delete(ip)
}

// IsClientIPBlocked checks if client IP is blocked.
func (h *TUNHandler) IsClientIPBlocked(ip string) bool {
	if ip == "" {
		return false
	}
	_, blocked := h.blockedClientIPs.Load(ip)
	return blocked
}

// SetIsTethering sets whether this handler runs in the privileged hotspot tethering core.
func (h *TUNHandler) SetIsTethering(v bool) {
	h.isTethering.Store(v)
}

func isNAT64WKP(addr netip.Addr) bool {
	if !addr.Is6() {
		return false
	}
	b := addr.As16()
	return b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0
}

func unwrapNAT64(addr netip.Addr) netip.Addr {
	b := addr.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
}

// KillBySrcIP terminates all active TCP connections and UDP sessions originating from srcIP.
func (h *TUNHandler) KillBySrcIP(srcIP string) int {
	if srcIP == "" {
		return 0
	}
	count := 0
	if h.liveTCP != nil {
		for _, hd := range h.liveTCP.snapshot() {
			if hd.rec != nil && hd.rec.srcIP == srcIP {
				hd.kill()
				h.liveTCP.remove(hd)
				count++
			}
		}
	}
	prefix := srcIP + ":"
	if addr, err := netip.ParseAddr(strings.Trim(srcIP, "[]")); err == nil {
		if addr.Is6() {
			prefix = "[" + addr.String() + "]:"
		} else {
			prefix = addr.String() + ":"
		}
	}
	h.udpSessions.Range(func(key, value any) bool {
		k, ok := key.(string)
		if ok && strings.HasPrefix(k, prefix) {
			if sess, ok := value.(*tunUdpSession); ok {
				sess.signalClose()
				count++
			}
		}
		return true
	})
	slog.Info("TUN killed connections for client srcIP", "src_ip", srcIP, "count", count)
	return count
}

func (h *TUNHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) singtun.FlowVerdict {
	return singtun.FlowVerdict{Action: singtun.ActionAccept}
}

func (h *TUNHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
}

func (h *TUNHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	// TUN TCP 入口:每条连接在此分配 flow id。sing-tun 回调的 ctx 是栈级共享的,
	// 只 WithValue 派生(绝不 WithCancel/Timeout),后台 relay goroutine 拿走后也不会
	// 被入口返回取消;此后整条链路日志带同一个号。
	ctx = trace.WithFlow(ctx, trace.NextID())
	ll := trace.Log(ctx)
	host := destination.Addr.String()
	port := int(destination.Port)

	if isNAT64WKP(destination.Addr) {
		destination.Addr = unwrapNAT64(destination.Addr)
		host = destination.Addr.String()
		ll.Debug("unwrapped NAT64 destination", "from", destination.Addr, "to", host)
	}

	// Logged once per connection; at tens of thousands of connections/second, INFO is pure overhead, so the hot path is demoted to Debug
	ll.Debug("TUN new connection", "src", source, "dst", destination)

	if port == 53 && h.dnsHandler != nil && h.dnsHandler.Enabled() {
		clientIP := source.Addr.String()
		allowProxy := true
		portalMgr := h.portalMgr.Load()
		if portalMgr != nil && portalMgr.IsEnabled() {
			isLocalApp := false
			if uid := h.resolveUID(6, source, destination); uid >= 0 {
				isLocalApp = true
			}
			if !isLocalApp {
				allowProxy = portalMgr.IsIPProxyAllowed(clientIP)
			}
		}
		safego.Go("tun.handleTCPDNS", func() {
			h.handleTCPDNS(ctx, conn, host, port, allowProxy)
			if onClose != nil {
				onClose(nil)
			}
		})
		return
	}

	if h.IsClientIPBlocked(source.Addr.String()) {
		ll.Info("TUN blocked connection from blocked client IP", "src", source.Addr.String())
		netutil.SendEnhancedBlock(conn, port)
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	clientIP := source.Addr.String()
	portalMgr := h.portalMgr.Load()
	allowProxy := true
	if portalMgr != nil && portalMgr.IsEnabled() {
		// On Android: connections created by local apps on the host device have a valid app UID (>= 0).
		// Forwarded/tethered hotspot packets have UID = -1 (unknown / no local owner).
		// Local host apps must NEVER be intercepted by captive portal or counted against portal quotas.
		isLocalApp := false
		if uid := h.resolveUID(6, source, destination); uid >= 0 {
			isLocalApp = true
		}
		if !isLocalApp && !portalMgr.IsAuthorized(clientIP) {
			adminPort := 9090
			if cfg := h.config.Load(); cfg != nil && cfg.Listen.AdminPort > 0 {
				adminPort = cfg.Listen.AdminPort
			}
			// 放行网关 IP 与管理/门户端口：访客访问网关自身的连接直接放行
			if h.isGatewayDestination(host) || port == adminPort {
				// Permitted: allow client to reach the gateway / captive portal web service
			} else if port == 80 {
				// HTTP port 80: 302 redirect to captive portal login page
				h.servePortalRedirect(conn, clientIP, host, port, adminPort)
				if onClose != nil {
					onClose(nil)
				}
				return
			} else {
				// All other ports: fail-fast with TCP RST to trigger captive portal detection
				ll.Debug("TUN unauthenticated portal client TCP blocked with RST", "src", clientIP, "dst", destination)
				netutil.SendEnhancedBlock(conn, port)
				if onClose != nil {
					onClose(nil)
				}
				return
			}
		} else {
			if !isLocalApp {
				conn = h.wrapPortalTCP(clientIP, conn, portalMgr)
				allowProxy = portalMgr.IsIPProxyAllowed(clientIP)
			}
		}
	}

	if h.ruleEng == nil || h.router == nil {
		ll.Error("TUN handler not fully initialized (ruleEng or router is nil), closing connection")
		conn.Close()
		if onClose != nil {
			onClose(fmt.Errorf("handler not initialized"))
		}
		return
	}

	if netutil.IsUnroutableDestination(host) {
		ll.Warn("TUN dropping connection to unroutable destination", "host", host, "port", port)
		netutil.SendEnhancedBlock(conn, port)
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	if h.ruleEng.IsPortBlocked(port) {
		ll.Info("TUN blocked port by rule", "port", port)
		if port == 80 || port == 443 {
			netutil.SendEnhancedBlock(conn, port)
		} else {
			conn.Close()
		}
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	if h.ruleEng.IsIPBlocked(host) {
		ll.Info("TUN blocked IP by rule", "ip", host)
		if port == 80 || port == 443 {
			netutil.SendEnhancedBlock(conn, port)
		} else {
			conn.Close()
		}
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	if h.isUIDBlocked(6, source, destination) {
		ll.Info("TUN blocked UID by per-app rule", "src", source, "dst", destination)
		// 复用现有 block 模式:80/443 SetLinger(0)→RST,其余直接 Close(gvisor 半握手关闭
		// 同样发 RST),被拦应用立刻看到连接被拒,而不是黑洞卡死。
		netutil.SendEnhancedBlock(conn, port)
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	// 连接监控(「联网状态」页):懒开启,仅页面打开时采集。resolveUID 一次;
	// 与 isUIDBlocked 重复回调仅发生在「页面开着 + 名单非空」,连接建立频率低可接受。
	// 包装后 conn 交由下游(smart/普通转发)复用,字节全程计数。
	var rec *connRecord
	if h.connStats.Enabled() {
		uid := h.resolveUID(6, source, destination)
		rec = h.connStats.begin(uid, 6, source.Addr.String(), host, port)
		if rec != nil {
			conn = h.connStats.wrapTCP(conn, rec)
		}
	}
	// 活跃连接登记(「联网状态」页封禁时按 ACL 扫描掐断):必须在 wrap 之后,
	// 句柄持有的 app conn 与下游 relay 用的是同一个对象。rec 可空(页面未开)。
	hd := h.liveTCP.add(conn, host, port, rec)
	hd.clientIP = clientIP

	smartEnabled := h.config.Load().SmartProxy.Enabled && netutil.ContainsInt(h.config.Load().SmartProxy.Ports, port)

	if !allowProxy {
		ll.Info("TUN client has no proxy permission, forcing direct TCP connection", "client", clientIP, "host", host, "port", port)
		if !smartEnabled {
			remote, isProxy, err := h.router.EstablishDirectConnection(ctx, host, port, "")
			if err != nil {
				h.liveTCP.remove(hd)
				netutil.ResetConn(conn)
				if onClose != nil {
					onClose(err)
				}
				return
			}
			safego.Go("tun.handleConnectDirect", func() {
				hd.setRemote(remote)
				defer h.liveTCP.remove(hd)
				relay.TCPRelay(ctx, conn, remote, isProxy, nil)
				conn.Close()
				remote.Close()
				if onClose != nil {
					onClose(nil)
				}
			})
			return
		}

		safego.Go("tun.handleSmartConnectDirect", func() {
			h.handleSmartConnectDirect(ctx, conn, host, port, rec, hd)
			if onClose != nil {
				onClose(nil)
			}
		})
		return
	}

	if !smartEnabled {
		remote, isProxy, err := h.router.EstablishConnection(ctx, host, port, "", h.ruleEng)
		if err != nil {
			if isClientAbort(err) || errors.Is(ctx.Err(), context.Canceled) {
				ll.Debug("TUN connection aborted by client", "host", host, "port", port, "error", err)
			} else {
				ll.Warn("TUN failed to establish connection", "host", host, "port", port, "error", err)
			}
			// 成功路径的 remove 在 relay goroutine 的 defer 里;失败分支不建 goroutine,
			// 必须在这里手动摘表,否则代理故障时每个失败连接漏一个句柄,liveTCP 只增不减。
			h.liveTCP.remove(hd)
			netutil.ResetConn(conn)
			if onClose != nil {
				onClose(err)
			}
			return
		}
		safego.Go("tun.handleConnect", func() {
			hd.setRemote(remote)
			defer h.liveTCP.remove(hd)
			relay.TCPRelay(ctx, conn, remote, isProxy, nil)
			conn.Close()
			remote.Close()
			if onClose != nil {
				onClose(nil)
			}
		})
		return
	}

	safego.Go("tun.handleSmartConnect", func() {
		h.handleSmartConnect(ctx, conn, host, port, rec, hd)
		if onClose != nil {
			onClose(nil)
		}
	})
}

func (h *TUNHandler) handleSmartConnect(ctx context.Context, conn net.Conn, host string, port int, rec *connRecord, hd *tcpHandle) {
	defer conn.Close()
	defer h.liveTCP.remove(hd)
	ll := trace.Log(ctx)

	firstPkt, err := ReadClientHello(conn, 500*time.Millisecond)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			// Server-first protocol (SSH/FTP/SMTP/banner): client connects but sends 0 bytes initially.
			// Gracefully fallback to transparent stream without dropping the connection.
			ll.Debug("TUN first packet read timed out (likely server-first protocol), falling back to transparent stream", "host", host, "port", port)
			firstPkt = nil
		} else {
			if err != io.EOF {
				ll.Info("TUN error reading first packet", "error", err)
			}
			return
		}
	}

	domain := ExtractDomain(firstPkt)
	h.connStats.setHost(rec, domain)
	hd.setHost(domain)
	if domain != "" {
		// Logged once per connection; the hot path is demoted to Debug
		ll.Debug("extracted domain", "domain", domain)
		if h.ruleEng.IsDomainBlocked(domain) {
			ll.Info("TUN blocked domain (static rule)", "domain", domain)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
	}

	isLAN := h.router.BypassLAN() && netutil.IsLAN(host)
	isDomestic := isLAN || h.router.IsDomesticByIP(host)
	if isDomestic {
		remote, isProxy, err := h.router.EstablishConnection(ctx, host, port, domain, h.ruleEng)
		if err != nil {
			if isClientAbort(err) || errors.Is(ctx.Err(), context.Canceled) {
				ll.Debug("TUN domestic connection aborted", "host", host, "port", port, "domain", domain, "error", err)
			} else {
				ll.Warn("TUN failed to establish domestic connection", "host", host, "port", port, "domain", domain, "error", err)
			}
			netutil.ResetConn(conn)
			return
		}
		defer remote.Close()
		hd.setRemote(remote)
		if len(firstPkt) > 0 {
			if _, err := remote.Write(firstPkt); err != nil {
				ll.Debug("TUN error forwarding first packet", "error", err)
				netutil.ResetConn(conn)
				return
			}
		}
		ll.Info("TUN domestic connection established", "host", host, "port", port, "domain", domain)
		relay.TCPRelay(ctx, conn, remote, isProxy, nil)
		return
	}

	remote, prefix, isProxy, err := h.router.SmartConnectWithFallback(ctx, host, port, domain, firstPkt, h.ruleEng)
	if err != nil {
		if isClientAbort(err) || errors.Is(ctx.Err(), context.Canceled) {
			ll.Debug("TUN smart connect aborted", "host", host, "port", port, "domain", domain, "error", err)
		} else {
			ll.Warn("TUN smart connect failed", "host", host, "port", port, "domain", domain, "error", err)
		}
		netutil.ResetConn(conn)
		return
	}
	defer remote.Close()
	hd.setRemote(remote)
	ll.Info("TUN smart connection established", "host", host, "port", port, "domain", domain)

	var relayOpts []relay.RelayOption
	if !isProxy {
		relayOpts = append(relayOpts, relay.WithWatchdog(relay.WatchdogConfig{
			Timeout: h.router.WatchdogTimeout(),
			Host:    host,
			Port:    port,
			Domain:  domain,
			OnStall: func(hStr string, p int, d, reason string) {
				h.router.AddToBlacklist(hStr, p, d, reason)
			},
		}))
	}
	relay.TCPRelay(ctx, conn, remote, isProxy, prefix, relayOpts...)
}

func (h *TUNHandler) handleSmartConnectDirect(ctx context.Context, conn net.Conn, host string, port int, rec *connRecord, hd *tcpHandle) {
	ll := trace.Log(ctx)
	defer conn.Close()

	firstPkt, err := ReadClientHello(conn, 3*time.Second)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			firstPkt = nil
		} else {
			if err != io.EOF {
				ll.Info("TUN error reading first packet", "error", err)
			}
			return
		}
	}

	domain := ExtractDomain(firstPkt)
	h.connStats.setHost(rec, domain)
	hd.setHost(domain)
	if domain != "" {
		ll.Debug("extracted domain", "domain", domain)
		if h.ruleEng.IsDomainBlocked(domain) {
			ll.Info("TUN blocked domain (static rule)", "domain", domain)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
	}

	remote, isProxy, err := h.router.EstablishDirectConnection(ctx, host, port, domain)
	if err != nil {
		if isClientAbort(err) || errors.Is(ctx.Err(), context.Canceled) {
			ll.Debug("TUN direct connection aborted", "host", host, "port", port, "domain", domain, "error", err)
		} else {
			ll.Warn("TUN failed to establish direct connection", "host", host, "port", port, "domain", domain, "error", err)
		}
		netutil.ResetConn(conn)
		return
	}
	defer remote.Close()
	hd.setRemote(remote)
	if len(firstPkt) > 0 {
		if _, err := remote.Write(firstPkt); err != nil {
			ll.Debug("TUN error forwarding first packet", "error", err)
			netutil.ResetConn(conn)
			return
		}
	}
	ll.Info("TUN forced direct connection established", "host", host, "port", port, "domain", domain)
	relay.TCPRelay(ctx, conn, remote, isProxy, nil)
}

func (h *TUNHandler) isGatewayDestination(host string) bool {
	if host == "smartproxy.lan" || host == "localhost" {
		return true
	}
	portalMgr := h.portalMgr.Load()
	if portalMgr != nil && portalMgr.IsGatewayIP(host) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if cfg := h.config.Load(); cfg != nil {
		for _, addr := range cfg.TUN.Address {
			if tunIP, _, err := net.ParseCIDR(addr); err == nil {
				if tunIP.Equal(ip) {
					return true
				}
			}
		}
	}
	return false
}

func portalRedirectHost(cfg *config.Config, clientIP string) string {
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return "smartproxy.lan"
	}
	isV6 := ip.To4() == nil

	// 1. 动态查找包含访客 IP 的局域网网关接口（如物理热点 10.140.12.1 或 192.168.43.1）
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok {
					// 忽略回环与链路本地单播地址
					if ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
						continue
					}
					if ipNet.Contains(ip) {
						gw := ipNet.IP.String()
						if isV6 {
							return "[" + gw + "]"
						}
						return gw
					}
				}
			}
		}
	}

	// 2. 检查 AdminHost 中显式配置的非回环网关 IP
	if cfg != nil && cfg.Listen.AdminHost != "" {
		for _, host := range strings.Split(cfg.Listen.AdminHost, ",") {
			h := strings.TrimSpace(host)
			if h == "" || h == "127.0.0.1" || h == "::1" || h == "localhost" {
				continue
			}
			parsed := net.ParseIP(h)
			if parsed != nil && !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() {
				if isV6 && parsed.To4() == nil {
					return "[" + h + "]"
				} else if !isV6 && parsed.To4() != nil {
					return h
				}
			}
		}
	}

	// 3. 默认回退至 smartproxy.lan 统一域名
	return "smartproxy.lan"
}

func isCaptivePortalProbe(rawURL string) bool {
	return portal.IsCaptivePortalProbe(rawURL)
}

func (h *TUNHandler) servePortalRedirect(conn net.Conn, clientIP, host string, port, adminPort int) {
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	defer conn.Close()

	origURL := fmt.Sprintf("http://%s:%d/", host, port)
	br := bufio.NewReader(conn)
	var incomingReq *http.Request
	if req, err := http.ReadRequest(br); err == nil && req != nil {
		incomingReq = req
		reqHost := req.Host
		if reqHost == "" {
			reqHost = host
		}
		origURL = "http://" + reqHost + req.URL.RequestURI()
	}

	// Reset deadline for writing response
	_ = conn.SetDeadline(time.Now().Add(1 * time.Second))

	redirectHost := portalRedirectHost(h.config.Load(), clientIP)
	capportAPIURL := fmt.Sprintf("http://%s:%d/api/capport", redirectHost, adminPort)
	userPortalURL := fmt.Sprintf("http://%s:%d/portal?ip=%s", redirectHost, adminPort, url.QueryEscape(clientIP))
	if adminPort == 80 {
		capportAPIURL = fmt.Sprintf("http://%s/api/capport", redirectHost)
		userPortalURL = fmt.Sprintf("http://%s/portal?ip=%s", redirectHost, url.QueryEscape(clientIP))
	}

	// RFC 8908 Content Negotiation: if client requests application/captive+json or queries well-known capport,
	// respond directly with the standard JSON API response.
	if incomingReq != nil {
		accept := incomingReq.Header.Get("Accept")
		reqPath := incomingReq.URL.Path
		if strings.Contains(accept, "application/captive+json") ||
			reqPath == "/.well-known/captive-portal" || reqPath == "/.well-known/capport" || reqPath == "/api/capport" {
			status := portal.CapportStatus{
				Captive:          true,
				UserPortalURL:    userPortalURL,
				CanExtendSession: true,
			}
			if pMgr := h.portalMgr.Load(); pMgr != nil {
				status = pMgr.GetCapportStatus(clientIP, redirectHost, adminPort)
			}
			jsonBody, _ := json.Marshal(status)
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/captive+json\r\nContent-Length: %d\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\nCache-Control: private, no-cache, no-store, must-revalidate\r\nPragma: no-cache\r\nExpires: 0\r\n\r\n%s",
				len(jsonBody), jsonBody)
			_, _ = conn.Write([]byte(resp))
			return
		}
	}

	var target string
	if isCaptivePortalProbe(origURL) {
		target = userPortalURL
	} else {
		if adminPort == 80 {
			target = fmt.Sprintf("http://%s/portal?ip=%s&url=%s", redirectHost, url.QueryEscape(clientIP), url.QueryEscape(origURL))
		} else {
			target = fmt.Sprintf("http://%s:%d/portal?ip=%s&url=%s", redirectHost, adminPort, url.QueryEscape(clientIP), url.QueryEscape(origURL))
		}
	}
	body := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Web Authentication Redirect</title>
<meta http-equiv="Cache-control" content="no-cache">
<meta http-equiv="Pragma" content="no-cache">
<meta http-equiv="Expires" content="-1">
<meta http-equiv="refresh" content="0; URL=%s">
</head>
<body>
<p>Authentication Required. <a href="%s">Click here to log in</a>.</p>
</body>
</html>
`, target, target)

	resp := fmt.Sprintf("HTTP/1.1 302 Found\r\nLocation: %s\r\nCap-Port-API: %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\nCache-Control: no-cache, no-store, must-revalidate\r\nPragma: no-cache\r\nExpires: 0\r\n\r\n%s",
		target, capportAPIURL, len(body), body)

	_, _ = conn.Write([]byte(resp))
}

func (h *TUNHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	// TUN UDP 入口:每条 UDP 流会话在此分配 flow id(同样只 WithValue——handleDNS /
	// handleGenericUDP 各自在自己的 goroutine 里跑,取消语义由调用方控制,这里只贴值)。
	ctx = trace.WithFlow(ctx, trace.NextID())
	ll := trace.Log(ctx)
	host := destination.Addr.String()
	port := int(destination.Port)

	if isNAT64WKP(destination.Addr) {
		destination.Addr = unwrapNAT64(destination.Addr)
		host = destination.Addr.String()
		ll.Debug("unwrapped NAT64 UDP destination", "from", destination.Addr, "to", host)
	}

	ll.Debug("TUN new packet connection", "src", source, "dst", destination)

	if h.ruleEng == nil {
		ll.Error("TUN handler not fully initialized (ruleEng is nil), closing packet connection")
		conn.Close()
		if onClose != nil {
			onClose(fmt.Errorf("handler not initialized"))
		}
		return
	}

	if netutil.IsUnroutableDestination(host) {
		ll.Debug("TUN dropping packet to unroutable destination", "host", host, "port", port)
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	if h.ruleEng.IsPortBlocked(port) {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	if h.ruleEng.IsIPBlocked(host) {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	// DNS handler 启用时 53 端口走内置 DNS 管线;关闭时按普通 UDP 转发(passthrough),
	// 与 SOCKS5 入口的 DNS 分流一致——不能无条件进 handleDNS(HandleDNS 返回 nil 会静默丢包)。
	if port == 53 && h.dnsHandler != nil && h.dnsHandler.Enabled() {
		clientIP := source.Addr.String()
		allowProxy := true
		portalMgr := h.portalMgr.Load()
		if portalMgr != nil && portalMgr.IsEnabled() {
			isLocalApp := false
			if uid := h.resolveUID(17, source, destination); uid >= 0 {
				isLocalApp = true
			}
			if !isLocalApp {
				allowProxy = portalMgr.IsIPProxyAllowed(clientIP)
			}
		}
		safego.Go("tun.handleDNS", func() {
			h.handleDNS(ctx, conn, host, port, allowProxy)
			if onClose != nil {
				onClose(nil)
			}
		})
		return
	}

	portalMgr := h.portalMgr.Load()
	if portalMgr != nil && portalMgr.IsEnabled() {
		isLocalApp := false
		if uid := h.resolveUID(17, source, destination); uid >= 0 {
			isLocalApp = true
		}
		if !isLocalApp && !portalMgr.IsAuthorized(source.Addr.String()) {
			// 放行发往网关自身的 UDP 包（如网关 DNS、NTP 等）
			if !h.isGatewayDestination(host) {
				ll.Debug("TUN dropping non-gateway UDP packet from unauthenticated portal client", "src", source.Addr.String(), "dst", destination)
				conn.Close()
				if onClose != nil {
					onClose(nil)
				}
				return
			}
		}
		if !isLocalApp {
			conn = h.wrapPortalUDP(source.Addr.String(), conn, portalMgr)
		}
	}

	if h.IsClientIPBlocked(source.Addr.String()) {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	// 禁止联网:53 端口先放给 DNS 管线(被拦应用能解析、但数据连不上 → 直观的"无网络"),
	// 其余 UDP 命中已拦 UID 直接丢,不建会话不转发。
	if h.isUIDBlocked(17, source, destination) {
		ll.Info("TUN blocked UID by per-app rule", "src", source, "dst", destination)
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}

	// 连接监控(同 TCP):UDP 一律不解析域名(设计定稿),host 落目标 IP。
	if h.connStats.Enabled() {
		uid := h.resolveUID(17, source, destination)
		rec := h.connStats.begin(uid, 17, source.Addr.String(), host, port)
		if rec != nil {
			conn = h.connStats.wrapUDP(conn, rec)
		}
	}

	safego.Go("tun.handleGenericUDP", func() {
		h.handleGenericUDP(ctx, conn, source, destination)
		if onClose != nil {
			onClose(nil)
		}
	})
}

type tunUdpSession struct {
	lastActive atomic.Int64
	timeout    time.Duration
	closeCh    chan struct{}
	closeOnce  sync.Once
	ip         string // 目标 IP(「封禁」按 ACL 扫描掐断用)
}

func (s *tunUdpSession) signalClose() {
	s.closeOnce.Do(func() {
		// 与 SOCKS5 UDP 会话共用 udp.ActiveSessions,面板 udp_sessions 才一致。
		udp.ActiveSessions.Add(-1)
		close(s.closeCh)
	})
}

// storeUDPSession records a TUN UDP session under key, evicting the least-recently-active
// session when the table is at capacity so it stays bounded under a destination flood.
func (h *TUNHandler) storeUDPSession(key string, sess *tunUdpSession) {
	if h.countUDPSessions() >= maxUDPSessions {
		h.evictLeastRecentUDPSession()
	}
	if _, loaded := h.udpSessions.Swap(key, sess); !loaded {
		h.udpSessionCount.Add(1)
	}
}

func (h *TUNHandler) deleteUDPSession(key string) (*tunUdpSession, bool) {
	if v, loaded := h.udpSessions.LoadAndDelete(key); loaded {
		h.udpSessionCount.Add(-1)
		return v.(*tunUdpSession), true
	}
	return nil, false
}

func (h *TUNHandler) countUDPSessions() int {
	c := h.udpSessionCount.Load()
	if c < 0 {
		return 0
	}
	return int(c)
}

// evictLeastRecentUDPSession closes and removes the session that was active longest ago.
// Its own select unblocks via closeCh and its deferred cleanup runs normally.
// Uses bounded randomized sampling to avoid full-table O(N) Range scan under high concurrency.
func (h *TUNHandler) evictLeastRecentUDPSession() {
	var victimKey any
	var victimLast int64 = 1 << 62
	count := 0
	now := time.Now().Unix()
	h.udpSessions.Range(func(key, value any) bool {
		sess := value.(*tunUdpSession)
		act := sess.lastActive.Load()
		// If an expired session is encountered, immediately evict it
		if now-act > int64(sess.timeout.Seconds()) {
			victimKey = key
			return false
		}
		if act < victimLast {
			victimLast = act
			victimKey = key
		}
		count++
		return count < 32 // sample up to 32 items
	})
	if victimKey != nil {
		if v, ok := h.deleteUDPSession(victimKey.(string)); ok {
			v.signalClose()
		}
	}
}

type udpRemoteEntry struct {
	conn        net.Conn
	dst         M.Socksaddr
	isProxy     bool
	proxyHeader []byte // pre-built SOCKS5 UDP header (only used on the proxy path)

	// QUIC 黑洞判死观察(仅 B 路径的直连 remote 非 nil):直连期间喂客户端 datagram
	// 做 Initial 重传检测、回包解除;判死回调把该 dst 热切换成代理 remote。重传检测按
	// 每包解出的 DCID 分组,无需单独存流 DCID。
	wd *quic.Watchdog
}

// errBlockedDomain 表示目标按 QUIC 外层 SNI 命中 ACL block 域名规则,应丢流不建会话。
// 与普通拨号错误不同:sender 识别后把该 dst 记入 blockedDst,本会话内静默丢弃后续包,
// 不重复嗅探/刷日志。block IP/端口在更上层 UDP 入口(:371/:378)已拦,这里只补域名型。
var errBlockedDomain = errors.New("blocked domain by ACL")

func (h *TUNHandler) handleGenericUDP(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr) {
	defer conn.Close()

	// 本函数 = 一条 UDP 流会话的完整生命周期(入口已注入 flow id)。会话内所有 goroutine
	// (udpSend / remoteUDPReader / 判死回调)都是本函数派生的闭包或经参数携带,统一用这一个
	// 绑定了 flow 的 logger,slog.Logger 并发安全。
	ll := trace.Log(ctx)

	if h.upstreamMgr == nil || h.router == nil || h.ruleEng == nil {
		ll.Error("handleGenericUDP: handler not fully initialized (upstreamMgr, router, or ruleEng is nil)")
		return
	}

	clientIP := source.Addr.String()
	allowProxy := true
	portalMgr := h.portalMgr.Load()
	if portalMgr != nil && portalMgr.IsEnabled() {
		isLocalApp := false
		if uid := h.resolveUID(17, source, destination); uid >= 0 {
			isLocalApp = true
		}
		if !isLocalApp {
			allowProxy = portalMgr.IsIPProxyAllowed(clientIP)
		}
	}

	timeout := h.getUDPTimeout(int(destination.Port))
	sess := &tunUdpSession{
		ip:      destination.Addr.String(),
		timeout: timeout,
		closeCh: make(chan struct{}),
	}
	sess.lastActive.Store(time.Now().Unix())
	udp.ActiveSessions.Add(1)

	// key 必须带源:每个(源 app, 目标)UDP 流是独立 conn/会话,只按目标做 key 时,
	// 多 App 打同一目标(共用 DNS、同 CDN 的 QUIC)会 Store 互相覆盖、defer Delete 互删,
	// 被覆盖的会话对 cleaner/evict 不可见(500 上限失效),只能等 gVisor 5 分钟超时才死。
	sessKey := source.String() + "->" + destination.String()
	h.storeUDPSession(sessKey, sess)
	h.startUDPCleaner()
	defer h.deleteUDPSession(sessKey)
	defer sess.signalClose()

	var (
		mu         sync.Mutex
		remotes    = make(map[string]*udpRemoteEntry)
		blockedDst = make(map[string]struct{}) // 按 SNI 命中 ACL block 域名而判丢的 dst:会话内不再重复嗅探/刷日志
		remoteWg   sync.WaitGroup              // tracks remoteUDPReader goroutines (one per dialed remote)
		sendWg     sync.WaitGroup              // tracks the udpSend goroutine
		errCh      = make(chan error, 8)
	)

	// QUIC 智能配置快照(每次会话读当前值;判死窗口/嗅探预算/哑包开关)。
	q := h.config.Load().SmartProxy.Quic
	quicHold := time.Duration(q.HoldMs) * time.Millisecond
	quicTimeout := time.Duration(q.TimeoutMs) * time.Millisecond

	// dialDirect 打开一条直连 UDP socket(fwmark/1MB 缓冲/禁分片与 SOCKS5 路径共用
	// DirectUDPControl,dial 超时对齐 5s)。
	dialDirect := func(host string, port int) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second, Control: udp.DirectUDPControl}
		return d.DialContext(ctx, "udp", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	}

	// newProxyRemote 建一条走 UDP-capable 上游的代理 remote。dst 为该条 UDP 流的真实目标
	// (每包 pktDst),回包按它写回 tun;proxySel==nil 走聚合默认 fallback(判死/黑名单命中
	// 时传 nil 强制走默认上游)。
	newProxyRemote := func(dst M.Socksaddr, host string, port int, proxySel *upstream.Proxy, filter *upstream.GeoFilter) (*udpRemoteEntry, error) {
		remote, err := h.upstreamMgr.UDPAssociateSelectedFiltered(ctx, host, port, proxySel, filter)
		if err != nil {
			return nil, err
		}
		entry := &udpRemoteEntry{conn: remote, dst: dst, isProxy: true}
		entry.proxyHeader = buildSocks5UDPHeader(host, port)
		remoteWg.Add(1)
		safego.Go("tun.remoteUDPReader", func() {
			defer remoteWg.Done()
			defer remote.Close()
			h.remoteUDPReader(ll, conn, entry, errCh)
		})
		return entry, nil
	}

	// startDirectRemote 建一条直连 remote 并启动回包 reader。wd 非 nil 时该 remote 处于
	// QUIC 判死观察(哑包按开关先垫、Begin 启动计时)。
	startDirectRemote := func(dst M.Socksaddr, host string, port int, wd *quic.Watchdog) (*udpRemoteEntry, error) {
		rc, err := dialDirect(host, port)
		if err != nil {
			return nil, err
		}
		entry := &udpRemoteEntry{conn: rc, dst: dst, isProxy: false, wd: wd}
		if q.Dummy && wd != nil { // 哑包垫首(GFW 首包启发对抗);失败不致命
			if _, werr := rc.Write(quic.NewDummyDatagram()); werr != nil {
				ll.Debug("TUN QUIC dummy write failed", "error", werr)
			}
		}
		if wd != nil {
			wd.Begin()
		}
		remoteWg.Add(1)
		safego.Go("tun.remoteUDPReader", func() {
			defer remoteWg.Done()
			defer rc.Close()
			h.remoteUDPReader(ll, conn, entry, errCh)
		})
		return entry, nil
	}

	// switchToProxy 判死回调:把 remotes[key] 从直连热切换成代理。若 remotes[key] 已非
	// 判死前的直连(会话被并发替换/清理),丢弃新建代理不破坏现状;代理回包地址沿用旧
	// 直连的 dst,保证只切换出向路径、回包路径不变。
	switchToProxy := func(key, host string, port int) {
		pentry, err := newProxyRemote(destination, host, port, nil, nil)
		if err != nil {
			ll.Warn("QUIC flow dead but proxy fallback dial failed, staying direct",
				"dst", destination, "error", err)
			return
		}
		mu.Lock()
		cur, ok := remotes[key]
		if !ok || cur.isProxy { // 会话已清理 / 早已是代理(竞态重复切换)
			mu.Unlock()
			if pentry.wd != nil {
				pentry.wd.Stop()
			}
			pentry.conn.Close()
			return
		}
		pentry.dst = cur.dst
		remotes[key] = pentry
		mu.Unlock()
		// 关掉旧直连:其 reader 见 wd.Dead 静默退出,不会经 errCh 误杀整个会话
		if cur.wd != nil {
			cur.wd.Stop()
		}
		cur.conn.Close()
		ll.Info("UDP QUIC flow switched to proxy after blackhole", "dst", destination)
	}

	dialRemote := func(dst M.Socksaddr, firstDgram []byte) (*udpRemoteEntry, error) {
		host := dst.Addr.String()
		port := int(dst.Port)

		if !allowProxy {
			return startDirectRemote(dst, host, port, nil)
		}

		result, selected := h.upstreamMgr.SelectProxy(ctx, host, port, "", h.ruleEng)
		switch {
		case result == "direct":
			return startDirectRemote(dst, host, port, nil) // ACL 强制直连
		case strings.HasPrefix(result, "proxy_default"):
			filter := upstream.ParseGeoFilter(strings.TrimPrefix(result, "proxy_default"))
			if filter != nil {
				ll.Info("proxy rule matched default with geo filter", "dst", dst, "filter", filter.String())
			} else {
				ll.Warn("proxy rule matched but alias not found, forcing default proxy", "dst", dst)
			}
			return newProxyRemote(dst, host, port, nil, filter) // ACL 指定代理但节点缺失或走默认池
		case result != "fallback":
			return newProxyRemote(dst, host, port, selected, nil) // ACL 指定代理
		}

		// bypass_lan: 局域网地址直连,但绝对不能放行 UDP 53 端口!
		if h.router.BypassLAN() && netutil.IsLAN(host) && port != 53 {
			return startDirectRemote(dst, host, port, nil)
		}

		// fallback:chnroute 国内直连;判死过/国外再按 QUIC 智能决策
		if h.router.IsDomesticByIP(host) {
			return startDirectRemote(dst, host, port, nil) // 国内直连,无判死观察
		}
		if h.router.IsIPBlacklisted(host, port) {
			ll.Info("UDP target on dynamic blacklist, going proxy", "dst", dst)
			return newProxyRemote(dst, host, port, nil, nil)
		}
		if !q.Enabled || !intIn(q.Ports, port) {
			return newProxyRemote(dst, host, port, nil, nil) // 普通国外 UDP 走代理(现状)
		}

		// B 候选(国外 + QUIC 端口):首包短窗嗅探确认 QUIC,并尽力抠 SNI 走域名规则
		sniff := quic.NewSniff(quicHold, q.MaxBuffered)
		sniff.Ingest(firstDgram)
		if !sniff.QUIC() {
			ll.Info("UDP QUIC flow: non-QUIC payload on QUIC port, proxying", "dst", dst)
			return newProxyRemote(dst, host, port, nil, nil) // 该端口上的非 QUIC 载荷(罕见)照旧代理
		}
		sni := sniff.SNI()
		if e := sniff.ECH(); e != nil && e.Real {
			sni = "" // 真 ECH:外层 SNI 是混淆占位,域名规则作废
		}
		if sni != "" {
			// SNI 域名命中 ACL block 规则 → 丢流不建会话。block IP/端口在上层 UDP 入口
			// 已拦(:371/:378),域名型目标只能等抠出 SNI 才识别;DoH/预解析 IP 等绕过智能
			// DNS 的场景靠这里兜底。getOrCreateRemote 把该 dst 记入 blockedDst 静默后续包。
			if h.ruleEng.IsDomainBlocked(sni) {
				ll.Info("UDP QUIC flow: blocked domain by SNI, dropping", "dst", dst, "sni", sni)
				return nil, errBlockedDomain
			}
			// 动态域名黑名单(此前 TCP smart 超时 / QUIC 判死写入,见 BlacklistDomain):同
			// 域名换 IP 的 QUIC 目标(CDN/Google 轮换)直接走代理,不再对新 IP 重复直连判死。
			if h.router.IsDomainBlacklisted(sni, port) {
				ll.Info("UDP target on dynamic blacklist, going proxy", "dst", dst, "sni", sni)
				return newProxyRemote(dst, host, port, nil, nil)
			}
			r2, s2 := h.upstreamMgr.SelectProxy(ctx, host, port, sni, h.ruleEng)
			switch {
			case r2 == "direct":
				ll.Info("UDP QUIC flow: domain rule direct, no blackhole watch",
					"dst", dst, "sni", sni)
				return startDirectRemote(dst, host, port, nil) // 域名规则强制直连
			case strings.HasPrefix(r2, "proxy_default"):
				filter := upstream.ParseGeoFilter(strings.TrimPrefix(r2, "proxy_default"))
				if filter != nil {
					ll.Info("UDP QUIC flow: domain rule matched default with geo filter",
						"dst", dst, "sni", sni, "filter", filter.String())
				} else {
					ll.Warn("UDP QUIC flow: domain rule proxy but alias not found, forcing default proxy",
						"dst", dst, "sni", sni)
				}
				return newProxyRemote(dst, host, port, nil, filter) // 域名规则指定代理但节点缺失或走过滤默认池
			case r2 == "fallback":
				// 域名 ACL 未命中 → 国外 QUIC 目标,落到下方 B 直连判死观察
			default:
				ll.Info("UDP QUIC flow: domain rule proxy", "dst", dst, "sni", sni)
				return newProxyRemote(dst, host, port, s2, nil) // 域名规则指定代理
			}
		}

		// B 落地:国外 QUIC 先直连、挂判死 watchdog。判死条件 = Initial 重传 OR
		// timeout_ms 窗口内零服务器回包;回包即活。判死 → 写动态黑名单(IP+SNI)+
		// 热切换该 dst 到 UDP-capable 上游。
		key := dst.String()
		snipedSNI := sni // 判死回调写域名黑名单用(可能为空)
		wd := quic.NewWatchdog(quicTimeout, func(reason string) {
			args := []any{"dst", dst, "reason", reason}
			if snipedSNI != "" {
				args = append(args, "sni", snipedSNI)
			}
			ll.Info("UDP QUIC flow judged dead (GFW blackhole), switching to proxy", args...)
			h.router.BlacklistIP(host, port, "quic:"+reason)
			if snipedSNI != "" {
				h.router.BlacklistDomain(snipedSNI, port, "quic:"+reason)
			}
			switchToProxy(key, host, port)
		})
		entry, err := startDirectRemote(dst, host, port, wd)
		if err != nil {
			wd.Stop()
			return nil, err
		}
		trialArgs := []any{"dst", dst, "timeout_ms", int(quicTimeout / time.Millisecond)}
		if sni != "" {
			trialArgs = append(trialArgs, "sni", sni)
		}
		ll.Info("UDP QUIC flow: direct trial (blackhole watch)", trialArgs...)
		return entry, nil
	}

	getOrCreateRemote := func(dst M.Socksaddr, firstDgram []byte) (*udpRemoteEntry, error) {
		key := dst.String()

		// Fast path: the destination already exists, return under the lock without dialing
		mu.Lock()
		if entry, ok := remotes[key]; ok {
			mu.Unlock()
			return entry, nil
		}
		_, dropped := blockedDst[key]
		mu.Unlock()
		if dropped {
			// 本会话已判该 dst 按 ACL block 丢流:直接丢弃,不重复嗅探/刷日志
			return nil, errBlockedDomain
		}

		// Slow path: dial outside the lock (up to 10s), without blocking forwarding to other destinations in the same session
		entry, err := dialRemote(dst, firstDgram)
		if err != nil {
			if errors.Is(err, errBlockedDomain) {
				mu.Lock()
				blockedDst[key] = struct{}{}
				mu.Unlock()
			}
			return nil, err
		}

		// Double-check: a concurrent dial may have already created the same destination, so reuse the existing connection and close the redundant one just created
		mu.Lock()
		if existing, ok := remotes[key]; ok {
			mu.Unlock()
			if entry.wd != nil {
				entry.wd.Stop()
			}
			entry.conn.Close()
			return existing, nil
		}
		remotes[key] = entry
		mu.Unlock()
		return entry, nil
	}

	sendWg.Add(1)
	safego.Go("tun.udpSend", func() {
		defer sendWg.Done()
		for {
			buffer := buf.NewPacket()
			pktDst, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				// Non-blocking: once the main select exits nobody drains errCh, and a full
				// channel must not wedge the sender forever (it would also stall sendWg.Wait).
				select {
				case errCh <- err:
				default:
				}
				return
			}

			sess.lastActive.Store(time.Now().Unix())

			entry, err := getOrCreateRemote(pktDst, buffer.Bytes())
			if err != nil {
				ll.Debug("TUN UDP no remote for", "dst", pktDst, "error", err)
				buffer.Release()
				continue
			}

			if entry.isProxy {
				pktBufPtr := relay.UDPBufPool.Get().(*[]byte)
				pktBuf := *pktBufPtr
				proxyHeader := entry.proxyHeader
				copy(pktBuf, proxyHeader)
				payload := buffer.Bytes()
				payloadLen := len(payload)
				copy(pktBuf[len(proxyHeader):], payload)
				if _, err := entry.conn.Write(pktBuf[:len(proxyHeader)+payloadLen]); err != nil {
					relay.UDPBufPool.Put(pktBufPtr)
					buffer.Release()
					select {
					case errCh <- err:
					default:
					}
					return
				}
				// 上行计数:代理帧带 SOCKS5 header,语义与 internal/udp 一致
				udp.ProxyBytesUp.Add(int64(len(proxyHeader) + payloadLen))
				relay.UDPBufPool.Put(pktBufPtr)
			} else {
				// QUIC 判死观察中:每包先解密喂 watchdog(仅 Monitoring 期;判死条件 = Initial
				// 重传 OR 超时零回包,已见回包即退出本分支)。喂完即判死 → 回调已把该 dst 热切
				// 代理并关闭旧直连,本包丢弃,后续包走新代理。
				if wd := entry.wd; wd != nil && wd.Monitoring() {
					dcid, segs, _ := dpi.DecryptInitialDatagram(buffer.Bytes())
					if len(segs) > 0 {
						wd.OnClientDatagram(dcid, segs)
					}
					if wd.Dead() {
						buffer.Release()
						continue
					}
				}
				if _, err := entry.conn.Write(buffer.Bytes()); err != nil {
					// 写失败若正逢判死热切关闭旧直连(竞态窗口),属预期:丢本包,下一包自动
					// 走代理 remote,不误杀整个会话。
					if entry.wd != nil && entry.wd.Dead() {
						buffer.Release()
						continue
					}
					buffer.Release()
					select {
					case errCh <- err:
					default:
					}
					return
				}
				// 上行计数:直连写纯 payload
				udp.DirectBytesUp.Add(int64(len(buffer.Bytes())))
			}
			buffer.Release()
		}
	})

	select {
	case <-ctx.Done():
	case <-errCh:
	case <-sess.closeCh:
		ll.Debug("TUN UDP session closed by cleaner", "key", sessKey)
	}

	// Shut the sender down first: closing the tun packet conn makes its ReadPacket fail, and
	// sendWg.Wait() guarantees the sender has exited — so no dialRemote can Add(1) to
	// remoteWg any more, which would otherwise race with the Wait below (WaitGroup misuse
	// panic) or leak a freshly-dialed remote that the close loop has already walked past.
	// Any remote the sender finished dialing is already recorded in remotes by the time it
	// exits, so the close loop below covers it.
	conn.Close()
	sendWg.Wait()

	mu.Lock()
	for _, entry := range remotes {
		if entry.wd != nil {
			entry.wd.Stop()
		}
		entry.conn.Close()
	}
	mu.Unlock()
	remoteWg.Wait()
}

func (h *TUNHandler) remoteUDPReader(ll *slog.Logger, tunConn N.PacketConn, entry *udpRemoteEntry, errCh chan<- error) {
	pktBufPtr := relay.UDPBufPool.Get().(*[]byte)
	rawBuf := *pktBufPtr
	defer relay.UDPBufPool.Put(pktBufPtr)
	for {
		n, err := entry.conn.Read(rawBuf)
		if err != nil {
			// QUIC 判死直连被热切/主动关闭属预期:静默退出,不让 errCh 误杀整个会话
			// (switchToProxy 已用代理 remote 接管回包)。
			if entry.wd != nil && entry.wd.Dead() {
				return
			}
			select {
			case errCh <- err:
			default:
			}
			return
		}
		if !entry.isProxy && entry.wd != nil {
			// 首个服务器回包 = 流存活、保持直连,打一条日志(Monitoring 仅在首个回包前
			// 为 true → 每流只打一次);再解除判死。
			if entry.wd.Monitoring() {
				ll.Info("UDP QUIC flow: direct alive (server replied), keeping direct", "dst", entry.dst)
			}
			entry.wd.OnServerReply() // 任意服务器回包 = 流存活,解除判死
		}
		payloadStart := 0
		if entry.isProxy {
			if n < 4 {
				continue
			}
			atyp := rawBuf[3]
			switch atyp {
			case 0x01:
				payloadStart = 4 + 4 + 2
			case 0x03:
				if n < 5 {
					continue
				}
				payloadStart = 4 + 1 + int(rawBuf[4]) + 2
			case 0x04:
				payloadStart = 4 + 16 + 2
			}
			if payloadStart >= n {
				continue
			}
			// 下行计数:代理回包带 SOCKS5 header,语义与 internal/udp 一致
			udp.ProxyBytesDown.Add(int64(n))
		} else {
			// 下行计数:直连回包是纯 payload
			udp.DirectBytesDown.Add(int64(n))
		}
		// 下行回包写入 TUN:必须经 tunResponseBuffer 留出前导空间,不能直接 buf.As(rawBuf[...]):
		// TUN 包连接写路径(sing-tun GoPacketConn.transmit)会对 buffer 调 ExtendHeader
		// (IP 头 + UDP 头,IPv4=28 / IPv6=48 字节)补包头,而 buf.As 产出的 buffer start=0 没有任何前导空间,
		// ExtendHeader 会 panic("buffer overflow: capacity N,start 0, need 28")。
		// 该 panic 被 safego 兜住不闪退,但回包会被静默丢弃导致会话中断。
		respBuf, slicePtr := acquireTunResponseBuffer(rawBuf[payloadStart:n])
		if err := tunConn.WritePacket(respBuf, entry.dst); err != nil {
			releaseTunResponseBuffer(slicePtr)
			respBuf.Release()
			select {
			case errCh <- err:
			default:
			}
			return
		}
		releaseTunResponseBuffer(slicePtr)
		respBuf.Release()
	}
}

func (h *TUNHandler) getUDPTimeout(port int) time.Duration {
	switch port {
	case 53:
		return 5 * time.Second
	case 123:
		return 10 * time.Second
	case 443:
		return 60 * time.Second
	default:
		return 60 * time.Second
	}
}

func (h *TUNHandler) handleDNS(ctx context.Context, conn N.PacketConn, host string, port int, allowProxy ...bool) {
	defer conn.Close()
	ll := trace.Log(ctx)

	proxyAllowed := true
	if len(allowProxy) > 0 {
		proxyAllowed = allowProxy[0]
	}

	if h.dnsHandler == nil || h.ruleEng == nil {
		ll.Error("handleDNS: handler not fully initialized (dnsHandler or ruleEng is nil)")
		return
	}

	var writeMu sync.Mutex
	var wg sync.WaitGroup
	var closed atomic.Bool
	defer func() {
		closed.Store(true)
		wg.Wait()
	}()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			ll.Debug("DNS SetReadDeadline failed", "error", err)
			return
		}
		buffer := buf.NewPacket()
		addr, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		payload := buffer.Bytes()
		payloadCopy := make([]byte, len(payload))
		copy(payloadCopy, payload)
		buffer.Release()

		// Dispatch query asynchronously so concurrent queries (e.g. A and AAAA dual-stack)
		// on the same client socket do not block each other head-of-line.
		wg.Add(1)
		safego.Go("tun.handleDNSQuery", func() {
			defer wg.Done()
			response := h.dnsHandler.HandleDNS(ctx, payloadCopy, host, port, h.ruleEng, proxyAllowed)
			if response != nil {
				if closed.Load() {
					return
				}
				respBuf, slicePtr := acquireTunResponseBuffer(response)
				writeMu.Lock()
				var writeErr error
				if !closed.Load() {
					writeErr = conn.WritePacket(respBuf, addr)
				}
				writeMu.Unlock()
				if writeErr != nil {
					ll.Debug("DNS write response failed", "error", writeErr)
				}
				releaseTunResponseBuffer(slicePtr)
				respBuf.Release()
			}
		})
	}
}

func (h *TUNHandler) handleTCPDNS(ctx context.Context, conn net.Conn, targetIP string, targetPort int, allowProxy bool) {
	defer conn.Close()
	ll := trace.Log(ctx)
	if h.dnsHandler == nil || h.ruleEng == nil {
		ll.Error("handleTCPDNS: handler not fully initialized")
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	reqLen := binary.BigEndian.Uint16(lenBuf[:])
	if reqLen == 0 || reqLen > 4096 {
		return
	}
	reqBuf := make([]byte, reqLen)
	if _, err := io.ReadFull(conn, reqBuf); err != nil {
		return
	}
	resp := h.dnsHandler.HandleDNS(ctx, reqBuf, targetIP, targetPort, h.ruleEng, allowProxy)
	if len(resp) == 0 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return
	}
	_, _ = conn.Write(resp)
}

// tunResponseHeadroom 是写入 TUN 的数据报(DNS 响应 / UDP 回包)必须预留的前导字节数:
// TUN 包连接写路径(sing-tun GoPacketConn.transmit)要用 ExtendHeader 补 IPv4/IPv6 头 + UDP 头
// (28 / 48 字节)。取 128 远大于实际所需(且给链路前缀留了余量),容量由本函数自行分配,
// 不受 buf.UDPBufferSize 池上限约束。
const tunResponseHeadroom = 128
const dnsResponseHeadroom = tunResponseHeadroom

var tunResponseSlicePool = sync.Pool{
	New: func() any {
		b := make([]byte, tunResponseHeadroom+2048)
		return &b
	},
}

func acquireTunResponseBuffer(payload []byte) (*buf.Buffer, *[]byte) {
	if len(payload) <= 2048 {
		ptr := tunResponseSlicePool.Get().(*[]byte)
		padded := (*ptr)[:tunResponseHeadroom+len(payload)]
		copy(padded[tunResponseHeadroom:], payload)
		buffer := buf.As(padded)
		buffer.Advance(tunResponseHeadroom)
		return buffer, ptr
	}
	padded := make([]byte, tunResponseHeadroom+len(payload))
	copy(padded[tunResponseHeadroom:], payload)
	buffer := buf.As(padded)
	buffer.Advance(tunResponseHeadroom)
	return buffer, nil
}

func releaseTunResponseBuffer(ptr *[]byte) {
	if ptr != nil {
		tunResponseSlicePool.Put(ptr)
	}
}

// tunResponseBuffer 把回包 payload 拷进一个前导 tunResponseHeadroom 字节的切片,
// 用 buf.As 包装并 Advance 到 payload 起点后返回 —— 既让 ExtendHeader 有空间补包头,
// 又保持"未托管 buffer、Release 是 no-op"的语义不变。
func tunResponseBuffer(payload []byte) *buf.Buffer {
	padded := make([]byte, tunResponseHeadroom+len(payload))
	copy(padded[tunResponseHeadroom:], payload)
	buffer := buf.As(padded)
	buffer.Advance(tunResponseHeadroom)
	return buffer
}

func dnsResponseBuffer(payload []byte) *buf.Buffer {
	return tunResponseBuffer(payload)
}

var NewTUN = singtun.New
var NewTUNStack = createTUNStack

func createTUNStack(stackType string, stackOpts singtun.StackOptions) (singtun.Stack, error) {
	if stackType == "lwip" {
		return NewLWIPStack(stackOpts)
	}
	return singtun.NewStack(stackType, stackOpts)
}

var currentMemoryPressure atomic.Uint32

// SetMemoryPressure updates the memory pressure level (0=None, 1=Warning, 2=Critical).
func SetMemoryPressure(level int) {
	currentMemoryPressure.Store(uint32(level))
	if level > 0 {
		slog.Warn("TUN memory pressure updated", "level", level)
	}
}

// GetMemoryPressure returns current memory pressure.
func GetMemoryPressure() singtun.MemoryPressure {
	return singtun.MemoryPressure(currentMemoryPressure.Load())
}

func (h *TUNHandler) Start(ctx context.Context, cfg config.TUNConfig) (singtun.Tun, singtun.Stack, error) {
	if !cfg.Enabled {
		return nil, nil, nil
	}

	isFdMode := cfg.FileDescriptor != 0
	if isFdMode {
		cfg.AutoRoute = false
		if cfg.MTU == 0 {
			cfg.MTU = 1500
		}
		if cfg.Name == "" {
			cfg.Name = "tun"
		}
	}

	var inet4 []netip.Prefix
	var inet6 []netip.Prefix

	if len(cfg.Address) > 0 {
		for _, s := range cfg.Address {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid address prefix %s: %w", s, err)
			}
			if p.Addr().Is4() {
				inet4 = append(inet4, p)
			} else if p.Addr().Is6() {
				inet6 = append(inet6, p)
			}
		}
	} else {
		for _, s := range cfg.Inet4Address {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid IPv4 prefix %s: %w", s, err)
			}
			inet4 = append(inet4, p)
		}
		for _, s := range cfg.Inet6Address {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid IPv6 prefix %s: %w", s, err)
			}
			inet6 = append(inet6, p)
		}
	}

	// fd 模式(Android VpnService)下接口监控全程零消费:NativeTun.Start() 在
	// FileDescriptor != 0 时直接 return nil,RegisterMyInterface 永不调用;RegisterCallback
	// 需要 AutoRoute && android 而 fd 模式引擎已强制 AutoRoute=false;Close / UpdateRouteOptions
	// 也都判 FileDescriptor 短路。而 NewNetworkUpdateMonitor 在 Android 上会先探测 netlink
	// socket(monitor_linux.go 的 "banned by Google" 检查),SELinux untrusted_app 域不放行
	// netlink 时直接 ErrNetlinkBanned 让整条隧道起不来(真机实测报错)。所以 fd 模式跳过这两步,
	// 传 nil——monitor 只在非 fd 模式(t. 开原生 tun0)时按原样创建。
	var interfaceMonitor singtun.DefaultInterfaceMonitor
	if !isFdMode {
		// NativeTun.Start() (t.Start() below) internally calls options.InterfaceMonitor.
		// RegisterMyInterface, which must be non-nil or it will panic with a nil pointer. It is built with sing's default
		// implementation plus a NOP logger; this project does not register interface-change callbacks, so the monitor stays lazy.
		networkMonitor, err := singtun.NewNetworkUpdateMonitor(logger.NOP())
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create network monitor: %w", err)
		}
		interfaceMonitor, err = singtun.NewDefaultInterfaceMonitor(networkMonitor, logger.NOP(), singtun.DefaultInterfaceMonitorOptions{})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create interface monitor: %w", err)
		}
	}

	tunOpts := singtun.Options{
		Name:                 cfg.Name,
		MTU:                  uint32(cfg.MTU),
		Inet4Address:         inet4,
		Inet6Address:         inet6,
		AutoRoute:            cfg.AutoRoute,
		AutoRedirectMarkMode: cfg.AutoRedirect,
		FileDescriptor:       cfg.FileDescriptor,
		InterfaceMonitor:     interfaceMonitor,
	}

	t, err := NewTUN(tunOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create TUN: %w", err)
	}

	// t.Start() does two things: netlink.LinkSetUp brings the interface UP, and it installs
	// the auto_route source policy routes/rules (setRoute + setRules inside NativeTun.Start).
	// Previously omitting this call left tun0 DOWN and auto_route routing inactive, requiring a manual ip link set tun0 up.
	// In fd mode, NativeTun.Start() returns nil immediately (no-op) when FileDescriptor != 0, so mobile platforms are unaffected.
	if err := t.Start(); err != nil {
		t.Close()
		return nil, nil, fmt.Errorf("failed to start TUN: %w", err)
	}

	// When auto_route=false, install selective routing so that only traffic whose source address is in the TUN subnet
	// goes through tun0 (equivalent to the source-rule part of sing-tun auto_route, but without installing the full
	// from 0.0.0.0 hijack), which is safe for server/SSH scenarios. In fd mode routing is managed by the OS VPN, so it is skipped; Linux only.
	if !cfg.AutoRoute && !isFdMode {
		h.installSelectiveRoutes(cfg.Name, inet4, inet6)
	}

	// output_mark: set SO_MARK on the router's own outbound connections so routing rules can identify
	// and exclude the router itself (prevents loops). Only meaningful when auto_route=true (full hijack) and not in fd mode:
	// marking + ip rule (fwmark→main) + nftables exclude ports let the router itself and SSH bypass the TUN.
	// A failure to install must abort startup (otherwise it is a full hijack with no exclusion, and the server will hang).
	if cfg.OutputMark > 0 && cfg.AutoRoute && !isFdMode {
		fwmark.Configure(cfg.OutputMark)
		cleanup, err := installSelfExclude(cfg.OutputMark, cfg.RouteExcludePorts)
		if err != nil {
			t.Close()
			fwmark.Disable()
			return nil, nil, fmt.Errorf("install self-exclude rules: %w", err)
		}
		h.setSelectiveCleanup([]func(){cleanup})
		// sing-box 出站的 default_mark 在重建 config 时读取 fwmark 状态,此时 Configure 刚生效,
		// 立刻重建一次让已经建好的 outbound 实例带上 mark,避免首批流量回环。
		rebuildCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := singbox.GlobalEngine().Rebuild(rebuildCtx); err != nil {
			slog.Warn("failed to rebuild sing-box outbounds with fwmark", "error", err)
		}
		cancel()
	}

	stackType := cfg.Stack
	if stackType == "" {
		stackType = "gvisor"
	}

	// UDPTimeout/ICMPTimeout must be non-zero: sing-tun's UDP forwarder panics
	// directly in udpnat2.New when timeout==0 (previously omitted, causing the TUN to fail to start).
	//
	// Logger 必须非 nil:sing-tun 的 go 栈在所有错误分支上无保护地调 stack.logger.*,
	// StackOptions.Logger 在 sing-tun 内部也没有默认值兜底,传 nil 会让第一条错误日志
	// 变成 nil interface 调用 → 引擎 goroutine 未捕获 panic → 进程 SIGABRT(停止 VPN
	// 时必然触发)。详见 singlog.go 的类型注释。
	stackOpts := singtun.StackOptions{
		Context:        ctx,
		Tun:            t,
		TunOptions:     tunOpts,
		Handler:        h,
		Logger:         singLogger,
		UDPTimeout:     5 * time.Minute,
		ICMPTimeout:    30 * time.Second,
		MemoryPressure: GetMemoryPressure,
	}

	s, err := NewTUNStack(stackType, stackOpts)
	if err != nil {
		t.Close()
		return nil, nil, fmt.Errorf("failed to create stack %s: %w", stackType, err)
	}

	if err := s.Start(); err != nil {
		s.Close()
		t.Close()
		return nil, nil, fmt.Errorf("failed to start stack: %w", err)
	}

	name, err := t.Name()
	if err != nil {
		slog.Warn("TUN interface started but failed to get name", "error", err)
		name = "(unknown)"
	}
	slog.Info("TUN interface started", "name", name, "stack", stackType)
	return t, s, nil
}

// clientHelloBufPool recycles the pre-read buffer used by ReadClientHello.
// Most TLS/HTTP first packets are far smaller than 4096 bytes, so the pooled
// buffer is only used transiently and the actual payload is copied into a
// caller-owned slice of the exact size.
var clientHelloBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 4096)
		return &buf
	},
}

// isHTTPMethod checks if the buffer begins with a standard HTTP method.
func isHTTPMethod(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch string(b[:4]) {
	case "GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "CONN", "PATC", "TRAC", "PRI ":
		return true
	}
	return false
}

func ReadClientHello(conn net.Conn, timeout time.Duration) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	defer conn.SetReadDeadline(time.Time{})

	bufPtr := clientHelloBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer clientHelloBufPool.Put(bufPtr)

	if _, err := io.ReadFull(conn, buf[:5]); err != nil {
		return nil, err
	}

	if buf[0] >= 0x14 && buf[0] <= 0x17 {
		recordLen := int(binary.BigEndian.Uint16(buf[3:5]))
		if recordLen > len(buf)-5 {
			// Oversized TLS record: read into a dedicated buffer.
			payload := make([]byte, recordLen)
			if _, err := io.ReadFull(conn, payload); err != nil {
				return nil, err
			}
			out := make([]byte, 5+recordLen)
			copy(out, buf[:5])
			copy(out[5:], payload)
			return out, nil
		}
		if _, ioErr := io.ReadFull(conn, buf[5:5+recordLen]); ioErr != nil {
			return nil, ioErr
		}
		out := make([]byte, 5+recordLen)
		copy(out, buf[:5+recordLen])
		return out, nil
	}

	// If not standard HTTP verb prefix, it's non-TLS non-HTTP traffic (e.g. Tencent GVoice, game binary protocols).
	// No SNI/Host header can be extracted. Drain any already-arrived bytes from the kernel socket buffer
	// with a short deadline (10ms) and return immediately without stalling for 4096 bytes or full timeout.
	if !isHTTPMethod(buf[:5]) {
		conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
		n := 5
		if nn, _ := conn.Read(buf[5:]); nn > 0 {
			n += nn
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}

	// Standard HTTP request: read until "\r\n\r\n" or short bounded deadline.
	conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n := 5
	for n < len(buf) {
		if bytes.Contains(buf[:n], []byte("\r\n\r\n")) {
			break
		}
		nn, err := conn.Read(buf[n:])
		n += nn
		if err != nil {
			break
		}
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

func ExtractDomain(firstPkt []byte) string {
	if len(firstPkt) == 0 {
		return ""
	}
	if sni := dpi.ExtractSNI(firstPkt); sni != "" {
		return strings.ToLower(sni)
	}
	if httpHost := dpi.ExtractHTTPHost(firstPkt); httpHost != "" {
		return strings.ToLower(httpHost)
	}
	return ""
}

func buildSocks5UDPHeader(host string, port int) []byte {
	ip := net.ParseIP(host)
	if ip == nil {
		domain := []byte(host)
		buf := make([]byte, 4+1+len(domain)+2)
		buf[0] = 0
		buf[1] = 0
		buf[2] = 0
		buf[3] = 0x03
		buf[4] = byte(len(domain))
		copy(buf[5:], domain)
		binary.BigEndian.PutUint16(buf[5+len(domain):], uint16(port))
		return buf
	}
	if ip4 := ip.To4(); ip4 != nil {
		buf := make([]byte, 4+4+2)
		buf[0] = 0
		buf[1] = 0
		buf[2] = 0
		buf[3] = 0x01
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], uint16(port))
		return buf
	}
	buf := make([]byte, 4+16+2)
	buf[0] = 0
	buf[1] = 0
	buf[2] = 0
	buf[3] = 0x04
	copy(buf[4:20], ip.To16())
	binary.BigEndian.PutUint16(buf[20:22], uint16(port))
	return buf
}

// intIn 报告 v 是否在 int 切片内(QUIC 端口白名单用,量小不引 sort)。
func intIn(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func isClientAbort(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "context canceled") ||
		strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "connection reset by peer") ||
		strings.Contains(s, "broken pipe")
}

type portalCountingConn struct {
	net.Conn
	clientIP  string
	portalMgr *portal.Manager
	h         *TUNHandler
}

func (c *portalCountingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.portalMgr != nil {
		if c.portalMgr.AddTraffic(c.clientIP, int64(n)) {
			c.Conn.Close()
			if c.h != nil && c.h.liveTCP != nil {
				c.h.liveTCP.killByClientIP(c.clientIP)
			}
		}
	}
	return n, err
}

func (c *portalCountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 && c.portalMgr != nil {
		if c.portalMgr.AddTraffic(c.clientIP, int64(n)) {
			c.Conn.Close()
			if c.h != nil && c.h.liveTCP != nil {
				c.h.liveTCP.killByClientIP(c.clientIP)
			}
		}
	}
	return n, err
}

func (c *portalCountingConn) SetLinger(sec int) error {
	if sl, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		return sl.SetLinger(sec)
	}
	return nil
}

func (c *portalCountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *portalCountingConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (c *portalCountingConn) SetNoDelay(noDelay bool) error {
	if nd, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return nd.SetNoDelay(noDelay)
	}
	return nil
}

type portalCountingPacketConn struct {
	N.PacketConn
	clientIP  string
	portalMgr *portal.Manager
	h         *TUNHandler
}

func (c *portalCountingPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	addr, err := c.PacketConn.ReadPacket(buffer)
	if n := buffer.Len(); n > 0 && c.portalMgr != nil {
		if c.portalMgr.AddTraffic(c.clientIP, int64(n)) {
			c.PacketConn.Close()
		}
	}
	return addr, err
}

func (c *portalCountingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := c.PacketConn.WritePacket(buffer, destination)
	if n := buffer.Len(); n > 0 && c.portalMgr != nil {
		if c.portalMgr.AddTraffic(c.clientIP, int64(n)) {
			c.PacketConn.Close()
		}
	}
	return err
}

func (h *TUNHandler) wrapPortalTCP(clientIP string, conn net.Conn, mgr *portal.Manager) net.Conn {
	return &portalCountingConn{
		Conn:      conn,
		clientIP:  clientIP,
		portalMgr: mgr,
		h:         h,
	}
}

func (h *TUNHandler) wrapPortalUDP(clientIP string, conn N.PacketConn, mgr *portal.Manager) N.PacketConn {
	return &portalCountingPacketConn{
		PacketConn: conn,
		clientIP:   clientIP,
		portalMgr:  mgr,
		h:          h,
	}
}

