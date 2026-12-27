package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"smartproxy/internal/admin"
	"smartproxy/internal/adblock"
	"smartproxy/internal/safego"

	"smartproxy/internal/chnroute"
	"smartproxy/internal/config"
	"smartproxy/internal/dns"
	"smartproxy/internal/fwmark"
	"smartproxy/internal/lantern"
	"smartproxy/internal/netutil"
	"smartproxy/internal/portal"
	"smartproxy/internal/relay"
	"smartproxy/internal/route"
	"smartproxy/internal/rules"
	"smartproxy/internal/singbox"
	"smartproxy/internal/socks5"
	"smartproxy/internal/subscription"
	"smartproxy/internal/trace"
	"smartproxy/internal/tun"
	"smartproxy/internal/udp"
	"smartproxy/internal/upstream"
)

type Engine struct {
	Config      atomic.Pointer[config.Config]
	Chnroute    *chnroute.Trie
	RuleEng     *rules.Engine
	UpstreamMgr *upstream.Manager
	Router      *route.Router
	DNSHandler  *dns.Handler
	TUNHandler  *tun.TUNHandler

	tunDev          interface{}
	tunStack        interface{}
	listener        net.Listener
	cancel          context.CancelFunc
	stopOnce        sync.Once
	adminServer     *admin.Server
	reloadMu        sync.Mutex
	reloadFn        func()
	configPath      string
	clientSem       chan struct{}
	lanternProvider atomic.Pointer[lantern.Provider]
	subscriptionMgr *subscription.Manager
	adblockMgr      *adblock.Manager
	portalMgr       *portal.Manager
	tetheringBridge admin.TetheringBridge
	isTethering     atomic.Bool
}

func New(cfg *config.Config, cfgDir string) (*Engine, error) {
	if !filepath.IsAbs(cfg.Routing.ChnrouteFile) {
		cfg.Routing.ChnrouteFile = filepath.Join(cfgDir, cfg.Routing.ChnrouteFile)
	}
	if !filepath.IsAbs(cfg.Routing.ACLFile) {
		cfg.Routing.ACLFile = filepath.Join(cfgDir, cfg.Routing.ACLFile)
	}

	cn, err := chnroute.Load(cfg.Routing.ChnrouteFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load chnroute: %w", err)
	}

	ruleEng, err := rules.New(cfg.Routing.ACLFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load ACL rules: %w", err)
	}

	strategy := cfg.Upstream.Strategy
	if strategy == "" {
		strategy = "failover"
	}
	allowV4 := cfg.HasIPv4Forwarding()
	allowV6 := cfg.HasIPv6Forwarding()
	upstreamCfg := upstream.UpstreamConfig{
		Strategy:    strategy,
		HealthCheck: cfg.Upstream.HealthCheck,
		AllowIPv4:   &allowV4,
		AllowIPv6:   &allowV6,
		Chnroute:    cn,
	}
	for _, p := range cfg.Upstream.Proxies {
		upstreamCfg.Proxies = append(upstreamCfg.Proxies, upstream.ProxyEntry{
			Alias:    p.Alias,
			URL:      p.URL,
			UDPInTCP: p.UDPInTCP,
			IPv6:     p.IPv6,
			Enabled:  p.Enabled,
		})
	}
	upstreamMgr, err := upstream.NewManager(upstreamCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to setup upstream manager: %w", err)
	}

	smartTimeout := cfg.SmartProxy.SmartTimeout()
	blacklistTTL := time.Duration(cfg.SmartProxy.BlacklistTTL) * time.Second
	router := route.New(cn, upstreamMgr, cfg.Routing.BypassLAN, smartTimeout, cfg.SmartProxy.Ports, blacklistTTL, cfg.SmartProxy.WatchdogTimeout())
	router.SetDisableIPBlacklist(cfg.SmartProxy.DisableIPBlacklist)
	router.StartCleanup(60 * time.Second)

	preferMode, preferPorts := dns.ParseSpeedCheckMode(cfg.DNS.SpeedCheckMode)
	dnsHandler := dns.NewHandler(
		cfg.DNS.Cache.Size, cfg.DNS.Cache.TTL,
		cfg.DNS.Foreign.IPv4, cfg.DNS.Foreign.IPv6,
		cn, upstreamMgr,
		cfg.DNS.QueryTimeout, dns.BlockedIPv4, dns.BlockedIPv6,
		preferMode != dns.PreferNone, preferMode, preferPorts,
		cfg.DNS.Enabled,
	)
	dnsHandler.SetStaticRecords(cfg.DNS.StaticRecordsMap())
	dnsHandler.SetFilterAAAA(shouldFilterAAAA(cfg))

	adblockDir := cfgDir
	if adblockDir == "" && filepath.IsAbs(cfg.Routing.ACLFile) {
		adblockDir = filepath.Dir(cfg.Routing.ACLFile)
	}
	if adblockDir == "" {
		adblockDir = "."
	}
	adblockMgr := adblock.NewManager(adblockDir, cfg.DNS.Adblock, upstreamMgr, func(s *adblock.Set) {
		dnsHandler.SetAdFilter(s)
	})
	adblockMgr.Start()

	var lanternProvider *lantern.Provider
	if cfg.Lantern.Enabled {
		dataDir := cfg.Lantern.DataDir
		if dataDir == "" {
			dataDir = cfgDir
		}
		maxAcc := cfg.Lantern.MaxAccounts
		if maxAcc <= 0 {
			maxAcc = 5
		}
		lp, err := lantern.NewProvider(lantern.Config{
			DataDir:         dataDir,
			MaxAccounts:     maxAcc,
			FilterDeadNodes: cfg.Lantern.FilterDeadNodes,
		}, upstreamMgr)
		if err != nil {
			slog.Warn("failed to initialize lantern provider", "error", err)
		} else {
			lanternProvider = lp
			lanternProvider.Start()
		}
	}

	subMgr := subscription.NewManager(cfgDir, cfg.Upstream.Subscriptions, upstreamMgr)
	subMgr.SetChnroute(cn)
	upstreamMgr.SetOnNodeRemoved(func(aliases []string) {
		subMgr.RemoveNodes(aliases)
	})
	subMgr.Start()

	portalMgr := portal.NewManager(cfg)
	if cfgDir != "" {
		portalMgr.SetStoragePath(filepath.Join(cfgDir, "portal_traffic.json"))
	}
	if dnsHandler != nil {
		dnsHandler.SetPortalChecker(portalMgr)
	}
	tunHandler := tun.NewHandler(cfg, router, ruleEng, upstreamMgr, dnsHandler)
	tunHandler.SetPortalManager(portalMgr)

	eng := &Engine{
		Chnroute:        cn,
		RuleEng:         ruleEng,
		UpstreamMgr:     upstreamMgr,
		Router:          router,
		DNSHandler:      dnsHandler,
		TUNHandler:      tunHandler,
		portalMgr:       portalMgr,
		clientSem:       make(chan struct{}, maxConcurrentClients),
		subscriptionMgr: subMgr,
		adblockMgr:      adblockMgr,
	}
	eng.lanternProvider.Store(lanternProvider)
	eng.Config.Store(cfg)
	eng.loadWarmStateFromDir(cfgDir)
	return eng, nil
}

// SetUIDResolver 把 Android 侧的 UID 反查回调透传给 TUN handler(mobile 包注入,
// 供 per-app「禁止联网」拦截使用)。nil 时功能关闭。
func (e *Engine) SetUIDResolver(f tun.UIDResolverFunc) {
	e.TUNHandler.SetUIDResolver(f)
}

// SetPortalForcedDisabled ignores captive portal authentication in memory for this engine
// without modifying the configuration struct or disk files.
func (e *Engine) SetPortalForcedDisabled(disabled bool) {
	if e.portalMgr != nil {
		e.portalMgr.SetForcedDisabled(disabled)
	}
}

// SetIsTethering flags whether this engine runs as the privileged hotspot tethering core.
func (e *Engine) SetIsTethering(isTethering bool) {
	e.isTethering.Store(isTethering)
	if isTethering {
		// Shizuku 特权热点共享模式下，由于 Android 内核 IPv4 NAT (MASQUERADE) 会将所有客户端改写为 192.0.2.2，
		// 无法区分客户端来源 IP 和 MAC。因此在 Shizuku 模式下强制在内存中忽略/禁用门户登录认证，即使配置中 portal.enabled 为 true。
		e.SetPortalForcedDisabled(true)
	}
	if e.TUNHandler != nil {
		e.TUNHandler.SetIsTethering(isTethering)
	}
	if e.DNSHandler != nil {
		e.DNSHandler.SetIsTethering(isTethering)
	}
}

// SetConnStatsEnabled 开关连接监控(「联网状态」页):页面打开采集、关闭即停。
func (e *Engine) SetConnStatsEnabled(on bool) {
	e.TUNHandler.SetConnStatsEnabled(on)
}

// ConnectionStats 返回按 app(uid)分组的连接快照 JSON(供 UI 每秒轮询)。
func (e *Engine) ConnectionStats() string {
	if e.TUNHandler == nil {
		return ""
	}
	return e.TUNHandler.ConnectionStats()
}

// FullConnectionStats 返回全量连接快照(含所有连接明细)。
func (e *Engine) FullConnectionStats() string {
	if e.TUNHandler == nil {
		return ""
	}
	return e.TUNHandler.FullConnectionStats()
}

// KillClientConnections terminates all active connections for a client IP.
func (e *Engine) KillClientConnections(ip string) int {
	if e.TUNHandler == nil {
		return 0
	}
	return e.TUNHandler.KillBySrcIP(ip)
}

// KickPortalClient revokes portal sessions and kills active connections for a target client IP or MAC.
func (e *Engine) KickPortalClient(target, ip string) bool {
	revoked := false
	if e.portalMgr != nil {
		if target != "" && e.portalMgr.RevokeSession(target) {
			revoked = true
		}
		if ip != "" && ip != target && e.portalMgr.RevokeSession(ip) {
			revoked = true
		}
	}
	if target != "" {
		e.KillClientConnections(target)
	}
	if ip != "" && ip != target {
		e.KillClientConnections(ip)
	}
	e.KillClientConnections("192.0.2.2")
	return revoked
}

// BlockClientIP blocks all traffic from client IP and kills its existing connections.
func (e *Engine) BlockClientIP(ip string) {
	if e.TUNHandler != nil {
		e.TUNHandler.BlockClientIP(ip)
	}
}

// UnblockClientIP removes client IP from block list.
func (e *Engine) UnblockClientIP(ip string) {
	if e.TUNHandler != nil {
		e.TUNHandler.UnblockClientIP(ip)
	}
}

// IsClientIPBlocked checks if client IP is blocked.
func (e *Engine) IsClientIPBlocked(ip string) bool {
	if e.TUNHandler != nil {
		return e.TUNHandler.IsClientIPBlocked(ip)
	}
	return false
}

// SetConnStatsPin 固定「正在查看」的 app 的连接不被 idle 清扫(「联网状态」页
// 展开某应用明细时);-1 解除,解除后按 5s 宽限正常淡出。
func (e *Engine) SetConnStatsPin(uid int32) {
	if e.TUNHandler != nil {
		e.TUNHandler.SetConnStatsPin(uid)
	}
}

// SetConnStatsPinIP 固定「正在查看」的热点下挂设备 IP 的连接不被 idle 清扫并在快照中下发明细;空串解除。
func (e *Engine) SetConnStatsPinIP(ip string) {
	if e.TUNHandler != nil {
		e.TUNHandler.SetConnStatsPinIP(ip)
	}
}

// BlockConnection 把某条连接的目标(域名/IP)加入 ACL 封锁列表并立即生效:追加
// `block domain <d>` / `block ip <ip>` 到 acl.txt(去重),fsnotify 触发 RuleEng.Reload,
// reloader 回调随即 KillBlockedConnections 掐断现存匹配连接。域名小写化、去尾点;
// IP 剥离 IPv6 方括号。持久化在 acl.txt,重启保留。
func (e *Engine) BlockConnection(host string) error {
	aclPath := e.Config.Load().Routing.ACLFile
	if aclPath == "" {
		return fmt.Errorf("acl_file not configured")
	}
	value := strings.Trim(strings.TrimSpace(host), "[]")
	typ := "domain"
	if net.ParseIP(value) != nil {
		typ = "ip"
	} else {
		value = strings.ToLower(strings.TrimSuffix(value, "."))
	}
	line := "block " + typ + " " + value

	// 去重:已存在的行直接返回(不写文件就不触发 reload,零副作用)。
	exist, err := aclLineExists(aclPath, line)
	if err != nil {
		return err
	}
	if exist {
		slog.Info("ACL block already present", "line", line)
		return nil
	}

	f, err := os.OpenFile(aclPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("open acl file for append: %w", err)
	}
	defer f.Close()
	if _, err := f.WriteString("\n" + line + "\n"); err != nil {
		return fmt.Errorf("append acl entry: %w", err)
	}
	slog.Info("ACL block appended", "path", aclPath, "line", line)
	return nil
}

// aclLineExists 检查 acl 文件是否已含该行(忽略首尾空白;文件不存在视为未含)。
func aclLineExists(path, want string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == want {
			return true, nil
		}
	}
	return false, sc.Err()
}

// KillBlockedConnections 透传给 TUN handler:ACL 变更后掐断现存命中封锁目标的连接。
func (e *Engine) KillBlockedConnections() {
	e.TUNHandler.KillBlockedConnections()
}

// maxConcurrentClients bounds the SOCKS5 client handler goroutines (see clientSem).
const maxConcurrentClients = 1024

func (e *Engine) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	e.cancel = cancel

	isFdMode := e.Config.Load().TUN.FileDescriptor != 0
	if isFdMode {
		e.Config.Load().TUN.AutoRoute = false
	}

	if e.Config.Load().TUN.Enabled {
		tunDev, tunStack, err := e.TUNHandler.Start(ctx, e.Config.Load().TUN)
		if err != nil {
			// 失败也要清掉 New() 里已起的后台 goroutine(router cleanup、上游 health
			// 探测、DNS);只 cancel() 它们不会停,配置错误重试一次叠一套、持续空拨测。
			e.Stop()
			return fmt.Errorf("failed to start TUN: %w", err)
		}
		e.tunDev = tunDev
		e.tunStack = tunStack
	}

	// SOCKS5 listener is gated solely by listen.port: 0 disables it in any mode
	// (Android fd-mode default). >0 binds regardless of fd/desktop — enabling a
	// LAN-shared proxy on the phone. Empty listen.auth (=null or blank creds)
	// means the listener requires no client authentication.
	if lc := e.Config.Load().Listen; lc.Port > 0 {
		listenAddr := net.JoinHostPort(lc.Host, strconv.Itoa(lc.Port))
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			// e.Stop() 按正确顺序关 tunDev→tunStack→TUNHandler,并停掉 New() 起的后台
			// goroutine——替代原先只关 tun 的半截清理(那版漏了 health 探测/cleanup)。
			e.Stop()
			return fmt.Errorf("failed to listen: %w", err)
		}
		e.listener = ln
		if tcpl, ok := ln.(*net.TCPListener); ok {
			if err := netutil.EnableTCPFastOpen(tcpl); err != nil {
				slog.Warn("TCP_FASTOPEN not enabled on SOCKS5 listener", "err", err)
			}
		}
		slog.Info("SOCKS5 server listening", "addr", ln.Addr())
		safego.Go("engine.serve", func() { e.serve(ctx) })
	} else {
		slog.Info("SOCKS5 listener disabled (listen.port=0)")
	}

	lc := e.Config.Load().Listen
	if sockPath := lc.AdminSocket; sockPath != "" || lc.AdminPort > 0 {
		e.adminServer = admin.New(sockPath, e.Router, e.UpstreamMgr, e.DNSHandler, e.Chnroute)
		e.adminServer.SetAdblockManager(e.adblockMgr)
		e.adminServer.SetPortalManager(e.portalMgr)
		// 面板按 fd 模式裁剪菜单:下挂设备列表由 TUN 按源 IP 记账供给,只有 TUN 由
		// 外部 fd 提供(VpnService / Shizuku 热点核)时才可能有数据,非 fd 模式隐藏。
		e.adminServer.SetFDMode(isFdMode)
		if auth := lc.AdminAuth; auth != nil {
			e.adminServer.SetAdminAuth(auth)
		}
		if e.reloadFn != nil {
			e.adminServer.SetReloadConfig(e.reloadFn)
			e.adminServer.SetConfigSrc(func() *config.Config { return e.Config.Load() })
			e.adminServer.SetConfigPath(e.configPath)
		}
		e.adminServer.SetRefreshLantern(e.RefreshLantern)
		e.adminServer.SetLanternStatus(e.LanternStatus)
		e.adminServer.SetRefreshSubscription(e.RefreshSubscription)
		e.adminServer.SetSubscriptionsStatus(e.SubscriptionsStatus)
		e.adminServer.SetRemoveSubscriptionNodes(e.RemoveSubscriptionNodes)
		e.adminServer.SetTCPHost(lc.AdminHost)
		e.adminServer.SetTCPPort(lc.AdminPort)
		e.adminServer.SetRefreshInterval(lc.AdminRefreshInterval)
		// Extra SANs land in the auto-generated self-signed cert, so a LAN IP in
		// admin_cert_sans is covered without supplying admin_cert_file/admin_key_file.
		e.adminServer.SetTLS(lc.AdminCertFile, lc.AdminKeyFile, lc.AdminHTTPS, lc.AdminCertSANs...)
		e.adminServer.SetDeviceHooks(
			e.ConnectionStats,
			e.KillClientConnections,
			e.BlockClientIP,
			e.UnblockClientIP,
			e.IsClientIPBlocked,
		)
		e.adminServer.SetConnStatsEnabledHook(e.SetConnStatsEnabled)
		if e.tetheringBridge != nil {
			e.adminServer.SetTetheringBridge(e.tetheringBridge)
		}
		if err := e.adminServer.Start(); err != nil {
			e.Stop()
			return fmt.Errorf("failed to start admin server: %w", err)
		}
	}
	return nil
}

func (e *Engine) AdminServer() *admin.Server {
	return e.adminServer
}

// SetTetheringBridge passes the tethering bridge to the admin server.
func (e *Engine) SetTetheringBridge(b admin.TetheringBridge) {
	e.tetheringBridge = b
	if e.adminServer != nil {
		e.adminServer.SetTetheringBridge(b)
	}
}

// SubscriptionMgr returns the subscription manager instance.
func (e *Engine) SubscriptionMgr() *subscription.Manager {
	return e.subscriptionMgr
}

// RefreshSubscription triggers on-demand fetching for a subscription.
func (e *Engine) RefreshSubscription(ctx context.Context, name string) (int, error) {
	if e.subscriptionMgr == nil {
		return 0, fmt.Errorf("subscription manager is not running")
	}
	return e.subscriptionMgr.Refresh(ctx, name)
}

// SubscriptionsStatus reports the status of all subscriptions.
func (e *Engine) SubscriptionsStatus() []subscription.ItemState {
	if e.subscriptionMgr == nil {
		return nil
	}
	return e.subscriptionMgr.Status()
}

// RemoveSubscriptionNodes removes nodes matching the aliases from subscriptions.
func (e *Engine) RemoveSubscriptionNodes(aliases []string) int {
	if e.subscriptionMgr == nil {
		return 0
	}
	return e.subscriptionMgr.RemoveNodes(aliases)
}

// RefreshLantern triggers on-demand fetching and testing of Lantern nodes.
func (e *Engine) RefreshLantern(ctx context.Context) (int, error) {
	lp := e.lanternProvider.Load()
	if lp == nil {
		return 0, fmt.Errorf("lantern provider is not running or disabled")
	}
	return lp.Refresh(ctx)
}

// LanternStatus reports the status of the Lantern provider.
func (e *Engine) LanternStatus() map[string]interface{} {
	cfg := e.Config.Load()
	if cfg == nil || !cfg.Lantern.Enabled {
		return map[string]interface{}{
			"enabled":    false,
			"running":    false,
			"node_count": 0,
		}
	}
	if lp := e.lanternProvider.Load(); lp != nil {
		return lp.Status()
	}
	return map[string]interface{}{
		"enabled":    true,
		"running":    false,
		"node_count": 0,
	}
}

func (e *Engine) serve(ctx context.Context) {
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			if isConnClosed(err) {
				return
			}
			slog.Error("accept error", "error", err)
			// 退避:最典型是 EMFILE(fd 表打满),裸 continue 会在耗尽 fd 时 100% CPU
			// 热自旋狂调 Accept。短暂停一下(shutdown 可立即唤醒),fd 释放后 10ms 内自愈。
			select {
			case <-time.After(10 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		// Backpressure: when maxConcurrentClients handlers are busy, block accept
		// instead of spawning an unbounded goroutine per connection.
		select {
		case e.clientSem <- struct{}{}:
		case <-ctx.Done():
			conn.Close()
			return
		}
		safego.Go("engine.handleClient", func() {
			defer func() { <-e.clientSem }()
			e.handleClient(ctx, conn)
		})
	}
}

func (e *Engine) handleClient(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// SOCKS5 TCP 入口:每条连接在此分配 flow id(只加 value,取消语义沿用上面的
	// WithCancel),此后握手 / CONNECT / UDP ASSOCIATE / 转发日志全带同一个号。
	ctx = trace.WithFlow(ctx, trace.NextID())
	ll := trace.Log(ctx)

	conn.SetDeadline(time.Now().Add(30 * time.Second))
	defer conn.SetDeadline(time.Time{})

	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(15 * time.Second)
		tcp.SetNoDelay(true)
		netutil.SetKeepAliveInterval(tcp, 15*time.Second)
	}

	remoteAddr := conn.RemoteAddr().(*net.TCPAddr)
	localAddr := conn.LocalAddr().(*net.TCPAddr)
	localIP := localAddr.IP.String()

	rawIP := remoteAddr.IP.String()
	clientIP := rawIP
	if strings.HasPrefix(rawIP, "::ffff:") {
		clientIP = rawIP[7:]
	}
	ll.Debug("new connection", "remote", remoteAddr, "client_ip", clientIP)

	auth := e.Config.Load().Listen.Auth
	var verifier func(user, pass string) bool
	if auth != nil && auth.IsSocks5AuthEnabled() {
		verifier = auth.Match
	}

	authUser, err := socks5.HandshakeWithUser(conn, verifier)
	if err != nil {
		ll.Warn("handshake failed", "remote", remoteAddr, "error", err)
		return
	}

	if authUser != "" && e.portalMgr != nil {
		if e.portalMgr.IsQuotaExceeded(authUser) {
			ll.Warn("socks5 connection rejected: user traffic quota exceeded", "user", authUser, "remote", remoteAddr)
			conn.Close()
			return
		}
		conn = e.wrapUserConn(conn, authUser)
	}

	allowProxy := true
	if authUser != "" && e.portalMgr != nil {
		allowProxy = e.portalMgr.IsUserProxyAllowed(authUser)
	} else if clientIP != "" && e.portalMgr != nil {
		allowProxy = e.portalMgr.IsIPProxyAllowed(clientIP)
	}

	req, err := socks5.ReceiveRequest(conn)
	if err != nil {
		ll.Error("failed to read request", "remote", remoteAddr, "error", err)
		if pe, ok := err.(*socks5.ProtocolError); ok {
			socks5.SendReply(conn, pe.Reply, localIP, 0)
		}
		return
	}
	// Clear the handshake/request deadline only after the SOCKS5 request has been
	// read; it must not affect the subsequent long-lived relay connection.
	conn.SetDeadline(time.Time{})
	ll.Debug("request", "cmd", req.Command.String(), "dst", net.JoinHostPort(req.Host, strconv.Itoa(req.Port)))

	switch req.Command {
	case socks5.CommandConnect:
		e.handleConnect(ctx, conn, req, allowProxy)
	case socks5.CommandUDPAssociate:
		e.handleUDPAssociate(ctx, conn, clientIP, allowProxy)
	default:
		ll.Info("unsupported command", "cmd", req.Command.String())
		socks5.SendReply(conn, socks5.ReplyCmdNotSupported, localIP, 0)
	}
}

func (e *Engine) handleConnect(ctx context.Context, conn net.Conn, req *socks5.Request, allowProxy ...bool) {
	proxyAllowed := true
	if len(allowProxy) > 0 {
		proxyAllowed = allowProxy[0]
	}
	ll := trace.Log(ctx)
	host := req.Host
	port := req.Port
	localIP := conn.LocalAddr().(*net.TCPAddr).IP.String()

	if netutil.IsUnroutableDestination(host) {
		ll.Warn("dropping connection to unroutable destination", "host", host, "port", port)
		if port == 80 || port == 443 {
			socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
		socks5.SendReply(conn, socks5.ReplyHostUnreachable, localIP, 0)
		return
	}
	if e.RuleEng.IsPortBlocked(port) {
		ll.Info("blocked port by rule", "port", port)
		if port == 80 || port == 443 {
			socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
		socks5.SendReply(conn, socks5.ReplyNotAllowed, localIP, 0)
		return
	}
	if e.RuleEng.IsIPBlocked(host) {
		ll.Info("blocked IP by rule", "ip", host)
		if port == 80 || port == 443 {
			socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
		socks5.SendReply(conn, socks5.ReplyNotAllowed, localIP, 0)
		return
	}

	ip := net.ParseIP(host)

	if !proxyAllowed {
		domain := ""
		if ip == nil {
			domain = host
			if e.RuleEng.IsDomainBlocked(host) {
				ll.Info("blocked domain by rule", "domain", host)
				if port == 80 || port == 443 {
					socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0)
					netutil.SendEnhancedBlock(conn, port)
					return
				}
				socks5.SendReply(conn, socks5.ReplyNotAllowed, localIP, 0)
				return
			}
		}
		ll.Info("SOCKS5 client has no proxy permission, forcing direct connection", "host", host, "port", port)
		remote, isProxy, err := e.Router.EstablishDirectConnection(ctx, host, port, domain)
		if err != nil {
			ll.Error("failed to establish direct connection", "host", host, "port", port, "domain", domain, "error", err)
			socks5.SendReply(conn, replyForConnError(err), localIP, 0)
			return
		}
		defer remote.Close()
		if err := socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0); err != nil {
			return
		}
		e.relayTCP(ctx, conn, remote, isProxy, nil)
		return
	}
	isLAN := e.Router.BypassLAN() && netutil.IsLAN(host)
	isDomestic := isLAN
	if !isDomestic && ip != nil {
		isDomestic = e.Chnroute.Contains(ip)
	}
	smartEnabled := e.Config.Load().SmartProxy.Enabled && netutil.ContainsInt(e.Config.Load().SmartProxy.Ports, port)

	if !smartEnabled {
		// 非 smart 路径的 domain 规则:host 不是 IP 时它就是 CONNECT 的域名(SOCKS5
		// ATYP=0x03),必须作为 domain 传给规则匹配,否则 block/proxy domain 规则在这里
		// 永不命中(之前恒传 "" 是缺口)。拦截语义与上面的 IP/port 分支一致。
		domain := ""
		if ip == nil {
			domain = host
			if e.RuleEng.IsDomainBlocked(host) {
				ll.Info("blocked domain by rule", "domain", host)
				if port == 80 || port == 443 {
					socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0)
					netutil.SendEnhancedBlock(conn, port)
					return
				}
				socks5.SendReply(conn, socks5.ReplyNotAllowed, localIP, 0)
				return
			}
		}
		remote, isProxy, err := e.Router.EstablishConnection(ctx, host, port, domain, e.RuleEng)
		if err != nil {
			ll.Error("failed to establish connection", "host", host, "port", port, "domain", domain, "error", err)
			socks5.SendReply(conn, replyForConnError(err), localIP, 0)
			return
		}
		defer remote.Close()
		if err := socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0); err != nil {
			return
		}
		e.relayTCP(ctx, conn, remote, isProxy, nil)
		return
	}

	if err := socks5.SendReply(conn, socks5.ReplySuccess, localIP, 0); err != nil {
		return
	}
	firstPkt, err := tun.ReadClientHello(conn, 3*time.Second)
	if err != nil {
		ll.Debug("error reading first packet", "error", err)
		return
	}

	domain := tun.ExtractDomain(firstPkt)
	if domain != "" {
		ll.Debug("extracted domain", "domain", domain)
		if e.RuleEng.IsDomainBlocked(domain) {
			ll.Info("blocked domain (static rule)", "domain", domain)
			netutil.SendEnhancedBlock(conn, port)
			return
		}
	}

	if isDomestic {
		remote, isProxy, err := e.Router.EstablishConnection(ctx, host, port, domain, e.RuleEng)
		if err != nil {
			ll.Error("failed to establish domestic connection", "host", host, "port", port, "domain", domain, "error", err)
			return
		}
		defer remote.Close()
		if len(firstPkt) > 0 {
			if _, err := remote.Write(firstPkt); err != nil {
				return
			}
		}
		e.relayTCP(ctx, conn, remote, isProxy, nil)
		return
	}

	remote, prefix, isProxy, err := e.Router.SmartConnectWithFallback(ctx, host, port, domain, firstPkt, e.RuleEng)
	if err != nil {
		ll.Error("smart connect failed", "host", host, "port", port, "domain", domain, "error", err)
		return
	}
	defer remote.Close()
	ll.Info("smart connection established", "host", host, "port", port, "domain", domain)
	var relayOpts []relay.RelayOption
	if !isProxy {
		relayOpts = append(relayOpts, relay.WithWatchdog(relay.WatchdogConfig{
			Timeout: e.Router.WatchdogTimeout(),
			Host:    host,
			Port:    port,
			Domain:  domain,
			OnStall: func(hStr string, p int, d, reason string) {
				e.Router.AddToBlacklist(hStr, p, d, reason)
			},
		}))
	}
	e.relayTCP(ctx, conn, remote, isProxy, prefix, relayOpts...)
}

func getOutboundIPv4() net.IP {
	d := net.Dialer{Timeout: 2 * time.Second, Control: fwmark.Control}
	conn, err := d.Dial("udp4", "1.0.0.1:80")
	if err != nil {
		return getInterfaceIPv4()
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP
}

func getOutboundIPv6() net.IP {
	d := net.Dialer{Timeout: 2 * time.Second, Control: fwmark.Control}
	conn, err := d.Dial("udp6", "[2606:4700:4700::1111]:80")
	if err != nil {

		if ip := getInterfaceIPv6(); ip != nil {
			return ip
		}
		return net.ParseIP("::1")
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP
}

func getInterfaceIPv4() net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip4 := ipnet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4
			}
		}
	}
	return net.IPv4(127, 0, 0, 1)
}

func getInterfaceIPv6() net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip := ipnet.IP; ip.To4() == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				return ip
			}
		}
	}
	return nil
}

// Bounded worker pool parameters for UDP packet handling: replaces the "one goroutine per
// packet" approach, eliminating goroutine creation overhead while limiting concurrency and
// memory usage (drops packets when the queue is full, which UDP permits).
// QoS dual-priority queuing: small latency-sensitive packets (gaming inputs, DNS, ACK frames)
// bypass large throughput packets (QUIC video streams, downloads) to eliminate bufferbloat and lag spikes.
const (
	udpWorkerCount       = 8   // number of workers: determines how many blocking operations (DNS/session setup) can be tolerated at once
	udpHighPrioThreshold = 256 // packets <= 256 bytes (MOBA gaming, DNS, ACK) use the high-priority queue
	udpHighPrioQueueSize = 128 // dedicated queue for latency-sensitive small packets (gaming / DNS)
	udpLowPrioQueueSize  = 256 // queue for throughput-heavy large packets (streaming / download)
)

// udpJob carries a pending UDP packet and its owning pool buffer (returned to the pool after processing).
type udpJob struct {
	data []byte
	buf  *[]byte // buffer owned by UDPBufPool, returned to the pool after HandlePacket finishes
	addr net.Addr
}

func (e *Engine) handleUDPAssociate(ctx context.Context, conn net.Conn, clientIP string, allowProxy ...bool) {
	proxyAllowed := true
	if len(allowProxy) > 0 {
		proxyAllowed = allowProxy[0]
	}
	// ctx 已带控制 TCP 连接的 flow id;UDP 数据会话在 HandlePacket 内分配自己的 id 遮蔽。
	ll := trace.Log(ctx)
	var udpConn net.PacketConn
	var err error

	udpConn, err = net.ListenPacket("udp", ":0")
	tcpLocal := conn.LocalAddr().(*net.TCPAddr)
	if err != nil {
		ll.Warn("failed to create dual-stack UDP socket, trying IPv4", "error", err)
		udpConn, err = net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			ll.Error("failed to create UDP socket", "error", err)
			socks5.SendReply(conn, socks5.ReplyGeneralFailure, tcpLocal.IP.String(), 0)
			return
		}
	}
	// Enlarge the UDP socket send/receive buffers to reduce burst packet loss (best-effort, bounded by kernel limits)
	if u, ok := udpConn.(*net.UDPConn); ok {
		if err := udp.SetSocketBuffers(u); err != nil {
			ll.Debug("failed to enlarge UDP socket buffers", "error", err)
		}
	}

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	bindHost := localAddr.IP.String()

	if tcpLocal.IP.To4() != nil {

		if bindHost == "0.0.0.0" || bindHost == "::" {
			// BND 必须广告「客户端能到达且源校验能过」的地址。UDP socket 绑 0.0.0.0,
			// 所以客户端实际连到的本地 IP 必可达——loopback 客户端应广告 127.0.0.1
			// (源校验比对的 clientIP 就是 loopback)。getOutboundIPv4 会返回出站接口 IP:
			// 在 VPN 手机上是 TUN 网段 IP,loopback 客户端按它发 UDP 源地址变成该 IP,
			// 与 clientIP(127.0.0.1)不匹配 → 全部丢包,直连 UDP 流量不走的直接原因。
			if ip4 := tcpLocal.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
				bindHost = ip4.String()
			} else {
				bindHost = getOutboundIPv4().String()
				if bindHost == "" || bindHost == "<nil>" {
					bindHost = "127.0.0.1"
				}
			}
		}
	} else {

		if bindHost == "0.0.0.0" || bindHost == "::" {
			if !tcpLocal.IP.IsUnspecified() {
				bindHost = tcpLocal.IP.String()
			} else {
				bindHost = getOutboundIPv6().String()
				if bindHost == "" || bindHost == "<nil>" {
					bindHost = "::1"
				}
			}
		}
	}

	if err := socks5.SendReply(conn, socks5.ReplySuccess, bindHost, localAddr.Port); err != nil {
		udpConn.Close()
		return
	}

	// The SOCKS5 TCP control connection defines the lifetime of this UDP
	// association (RFC 1928): when the client closes it, tear the association
	// down immediately instead of waiting for an idle timeout or context
	// cancellation (which may never come when the timeout is disabled). The
	// client sends no more data on this connection after the request, so a
	// read that returns (EOF or error) means the association is over.
	controlClosed := make(chan struct{})
	safego.Go("engine.udpControlWatch", func() {
		defer close(controlClosed)
		var b [1]byte
		for {
			if _, err := conn.Read(b[:]); err != nil {
				return
			}
		}
	})

	ll.Debug("UDP ASSOCIATE bound", "addr", localAddr, "client", clientIP, "bindHost", bindHost)

	udpHandler := udp.NewHandler(e.Chnroute, e.Router, e.RuleEng,
		e.UpstreamMgr, e.DNSHandler, clientIP, udpConn,
		e.Config.Load().Listen.RelaxedUDPOriginCheck,
		time.Duration(e.Config.Load().Listen.UDPAssociateIdleTimeout)*time.Second,
		e.Config.Load().SmartProxy.Quic)
	udpHandler.SetAllowProxy(proxyAllowed)
	udpHandler.StartCleaner()
	defer udpHandler.Close()

	var lastActive atomic.Int64
	lastActive.Store(time.Now().Unix())

	highJobs := make(chan udpJob, udpHighPrioQueueSize)
	lowJobs := make(chan udpJob, udpLowPrioQueueSize)
	var workerWg sync.WaitGroup
	for i := 0; i < udpWorkerCount; i++ {
		workerWg.Add(1)
		safego.Go("engine.udpWorker", func() {
			defer workerWg.Done()
			hJobs := highJobs
			lJobs := lowJobs
			for {
				if hJobs == nil && lJobs == nil {
					return
				}
				// Prioritize latency-sensitive small packets (gaming inputs, DNS, ACK frames)
				// by checking the high-priority queue first before blocking.
				if hJobs != nil {
					select {
					case job, ok := <-hJobs:
						if !ok {
							hJobs = nil
							continue
						}
						udpHandler.HandlePacket(ctx, job.data, job.addr)
						relay.UDPBufPool.Put(job.buf)
						continue
					default:
					}
				}
				// Wait for packets from either queue
				select {
				case job, ok := <-hJobs:
					if !ok {
						hJobs = nil
						continue
					}
					udpHandler.HandlePacket(ctx, job.data, job.addr)
					relay.UDPBufPool.Put(job.buf)
				case job, ok := <-lJobs:
					if !ok {
						lJobs = nil
						continue
					}
					udpHandler.HandlePacket(ctx, job.data, job.addr)
					relay.UDPBufPool.Put(job.buf)
				}
			}
		})
	}
	// On exit, wait for workers to drain both queues (udpConn.Close has already unblocked the read loop and closed queues)
	defer workerWg.Wait()

	safego.Go("engine.udpRead", func() {
		defer func() {
			close(highJobs)
			close(lowJobs)
		}()
		for {
			// Each packet is read directly into a buffer fetched from the pool; buffer ownership is
			// transferred to the worker along with the packet, avoiding one copy. The buffer must be
			// >= 65535 bytes to avoid truncating UDP datagrams.
			bufPtr := relay.UDPBufPool.Get().(*[]byte)
			buf := *bufPtr
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				relay.UDPBufPool.Put(bufPtr)
				if isConnClosed(err) {
					return
				}
				ll.Debug("UDP read error", "error", err)
				return
			}
			lastActive.Store(time.Now().Unix())
			ll.Debug("received UDP packet from client", "addr", addr, "len", n)

			// QoS dual-priority queue dispatch:
			// Small packets (<= 256 bytes, like MOBA gaming, DNS, ACK frames) bypass bulk data
			// to eliminate bufferbloat and latency spikes.
			// Large packets (> 256 bytes, like QUIC video streams or file downloads) go to the bulk queue.
			job := udpJob{data: buf[:n], buf: bufPtr, addr: addr}
			if n <= udpHighPrioThreshold {
				select {
				case highJobs <- job:
				default:
					// High-priority queue full (rare burst): fall back to lowJobs rather than dropping directly
					select {
					case lowJobs <- job:
					default:
						relay.UDPBufPool.Put(bufPtr)
					}
				}
			} else {
				select {
				case lowJobs <- job:
				default:
					relay.UDPBufPool.Put(bufPtr)
				}
			}
		}
	})

	timeout := e.Config.Load().Listen.UDPAssociateIdleTimeout
	if timeout <= 0 {
		timeout = 60
	}
	idleTimeout := time.Duration(timeout) * time.Second
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			ll.Debug("engine context canceled, stopping UDP session", "client", clientIP)
			conn.Close()
			udpConn.Close()
			return
		case <-controlClosed:
			ll.Debug("TCP control connection closed, stopping UDP session", "client", clientIP)
			conn.Close()
			udpConn.Close()
			return
		case <-ticker.C:
			if time.Since(time.Unix(lastActive.Load(), 0)) > idleTimeout {
				if udpHandler.ActiveSessionCount() > 0 {
					ll.Debug("UDP session idle but upstream active, keeping alive",
						"activeSessions", udpHandler.ActiveSessionCount())
					lastActive.Store(time.Now().Unix())
					continue
				}
				ll.Debug("UDP ASSOCIATE idle timeout, closing",
					"client", clientIP, "timeout", idleTimeout)
				conn.Close()
				udpConn.Close()
				return
			}
		}
	}
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		slog.Info("[Go-Engine] Engine.Stop() entered")
		if e.cancel != nil {
			slog.Info("[Go-Engine] Cancelling context...")
			e.cancel()
		}
		if e.Router != nil {
			slog.Info("[Go-Engine] Stopping Router cleanup...")
			e.Router.StopCleanup()
		}
		if e.listener != nil {
			slog.Info("[Go-Engine] Closing listener...")
			e.listener.Close()
		}
		// 先关 tunDev(即 fd 模式下的 establish fd / 桌面 tun0)再关 gvisor 栈:
		// VPN 连接第一时间终止 → Android 状态栏图标立刻消失;fd 先关也让栈的读循环
		// 立即出错退出,剩余 drain 更快,避免"点击关闭后好几秒图标才消失"。连接直接
		// RST 而非 FIN,主动停止/重启可接受(重启路径 500ms 留白后重建)。
		if e.tunDev != nil {
			if closer, ok := e.tunDev.(interface{ Close() error }); ok {
				slog.Info("[Go-Engine] Closing tunDev file descriptor...")
				closer.Close()
				slog.Info("[Go-Engine] tunDev file descriptor closed")
			}
		}
		if e.tunStack != nil {
			if closer, ok := e.tunStack.(interface{ Close() error }); ok {
				slog.Info("[Go-Engine] Closing tunStack...")
				closer.Close()
				slog.Info("[Go-Engine] tunStack closed")
			}
		}
		if e.TUNHandler != nil {
			slog.Info("[Go-Engine] Closing TUNHandler...")
			e.TUNHandler.Close()
		}
		if e.DNSHandler != nil {
			slog.Info("[Go-Engine] Closing DNSHandler...")
			e.DNSHandler.Close()
		}
		if e.UpstreamMgr != nil {
			slog.Info("[Go-Engine] Stopping upstream manager...")
			e.UpstreamMgr.Stop()
			slog.Info("[Go-Engine] upstream manager stopped")
		}
		if lp := e.lanternProvider.Load(); lp != nil {
			slog.Info("[Go-Engine] Stopping lantern provider...")
			lp.Stop()
			slog.Info("[Go-Engine] lantern provider stopped")
		}
		if e.subscriptionMgr != nil {
			slog.Info("[Go-Engine] Stopping subscription manager...")
			e.subscriptionMgr.Stop()
			slog.Info("[Go-Engine] subscription manager stopped")
		}
		if e.adblockMgr != nil {
			slog.Info("[Go-Engine] Stopping adblock manager...")
			e.adblockMgr.Stop()
			slog.Info("[Go-Engine] adblock manager stopped")
		}
		if e.adminServer != nil {
			slog.Info("[Go-Engine] Stopping adminServer...")
			e.adminServer.Stop()
			slog.Info("[Go-Engine] adminServer stopped")
		}
		if e.portalMgr != nil {
			slog.Info("[Go-Engine] Closing portal manager...")
			e.portalMgr.Close()
		}
		slog.Info("[Go-Engine] Engine.Stop() completed")
	})
}
func (e *Engine) relayTCP(ctx context.Context, client, remote net.Conn, isProxy bool, prefix []byte, opts ...relay.RelayOption) {
	// ActiveConns 由 relay.TCPRelay 内部统一结算(与 TUN 入口共用同一实现)。
	relay.TCPRelay(ctx, client, remote, isProxy, prefix, opts...)
}

// ReloadConfig validates newCfg and applies all hot-reloadable runtime components.
//
// Architecture: Fail-Fast Preload + Best-Effort In-Memory Publication
//
// Phase 1 (Fail-Fast Preload): Validates newCfg and pre-parses external files
// (chnroute trie, ACL rule engine) into isolated in-memory instances without
// modifying any running engine state. If any validation or parsing step fails,
// it returns an error immediately with zero side-effects.
//
// Phase 2 (Best-Effort In-Memory Publication): Publishes the pre-built instances
// to active components via sequential atomic pointer swaps (Chnroute.Pull,
// RuleEng.Pull, UpstreamMgr.Reload, TUNHandler.ReloadConfig, DNSHandler, and
// finally Config.Store). Note: this provides clean in-memory publication without
// disk I/O or TOCTOU races, but is sequential rather than a single monolithic
// multi-component atomic transaction; no rollback is claimed across components.
func (e *Engine) ReloadConfig(newCfg *config.Config, cfgDir string) error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	if err := newCfg.Validate(); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	resolveFile := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(cfgDir, p)
	}

	oldCfg := e.Config.Load()
	var newChnTrie *chnroute.Trie
	if oldCfg == nil || newCfg.Routing.ChnrouteFile != oldCfg.Routing.ChnrouteFile {
		trie, err := chnroute.Load(resolveFile(newCfg.Routing.ChnrouteFile))
		if err != nil {
			return fmt.Errorf("failed to pre-load chnroute: %w", err)
		}
		newChnTrie = trie
	}

	var newRuleEng *rules.Engine
	if oldCfg == nil || newCfg.Routing.ACLFile != oldCfg.Routing.ACLFile {
		eng, err := rules.New(resolveFile(newCfg.Routing.ACLFile))
		if err != nil {
			return fmt.Errorf("failed to pre-load ACL rules: %w", err)
		}
		newRuleEng = eng
	}

	// All pre-checks and parsing passed (Phase 1: Fail-Fast Preload).
	// Phase 2: Best-Effort In-Memory Publication (sequential atomic pointer updates, zero disk I/O, zero TOCTOU).
	if newChnTrie != nil {
		e.Chnroute.Pull(newChnTrie)
		if e.UpstreamMgr != nil {
			e.UpstreamMgr.SetChnroute(e.Chnroute)
		}
		if e.subscriptionMgr != nil {
			e.subscriptionMgr.SetChnroute(e.Chnroute)
		}
	}
	if newRuleEng != nil {
		e.RuleEng.Pull(newRuleEng)
		if e.TUNHandler != nil {
			e.TUNHandler.KillBlockedConnections()
		}
	}

	strategy := newCfg.Upstream.Strategy
	if strategy == "" {
		strategy = "failover"
	}
	allowV4 := newCfg.HasIPv4Forwarding()
	allowV6 := newCfg.HasIPv6Forwarding()
	upstreamCfg := upstream.UpstreamConfig{
		Strategy:    strategy,
		HealthCheck: newCfg.Upstream.HealthCheck,
		AllowIPv4:   &allowV4,
		AllowIPv6:   &allowV6,
		Chnroute:    e.Chnroute,
	}
	for _, p := range newCfg.Upstream.Proxies {
		upstreamCfg.Proxies = append(upstreamCfg.Proxies, upstream.ProxyEntry{
			Alias:    p.Alias,
			URL:      p.URL,
			UDPInTCP: p.UDPInTCP,
			IPv6:     p.IPv6,
			Enabled:  p.Enabled,
		})
	}
	e.UpstreamMgr.Reload(upstreamCfg)

	if e.TUNHandler != nil {
		e.TUNHandler.ReloadConfig(newCfg)
	}

	smartTimeout := newCfg.SmartProxy.SmartTimeout()
	blacklistTTL := time.Duration(newCfg.SmartProxy.BlacklistTTL) * time.Second
	e.Router.UpdateConfig(smartTimeout, blacklistTTL, newCfg.Routing.BypassLAN)
	e.Router.SetWatchdogTimeout(newCfg.SmartProxy.WatchdogTimeout())
	e.Router.SetDisableIPBlacklist(newCfg.SmartProxy.DisableIPBlacklist)

	preferMode, preferPorts := dns.ParseSpeedCheckMode(newCfg.DNS.SpeedCheckMode)
	e.DNSHandler.UpdateConfig(
		newCfg.DNS.Foreign.IPv4, newCfg.DNS.Foreign.IPv6,
		newCfg.DNS.QueryTimeout, dns.BlockedIPv4, dns.BlockedIPv6,
		newCfg.DNS.Enabled,
		preferMode != dns.PreferNone, preferMode, preferPorts,
	)
	e.DNSHandler.SetStaticRecords(newCfg.DNS.StaticRecordsMap())
	e.DNSHandler.SetCacheConfig(newCfg.DNS.Cache.Size, time.Duration(newCfg.DNS.Cache.TTL)*time.Second)
	e.DNSHandler.SetFilterAAAA(shouldFilterAAAA(newCfg))

	if e.adminServer != nil {
		e.adminServer.SetAdminAuth(newCfg.Listen.AdminAuth)
	}
	if e.portalMgr != nil {
		e.portalMgr.UpdateConfig(newCfg)
		if e.isTethering.Load() {
			e.SetPortalForcedDisabled(true)
		}
	}

	if newCfg.Lantern.Enabled {
		if e.lanternProvider.Load() == nil {
			dataDir := newCfg.Lantern.DataDir
			if dataDir == "" {
				dataDir = cfgDir
			}
			maxAcc := newCfg.Lantern.MaxAccounts
			if maxAcc <= 0 {
				maxAcc = 5
			}
			lp, err := lantern.NewProvider(lantern.Config{
				DataDir:         dataDir,
				MaxAccounts:     maxAcc,
				FilterDeadNodes: newCfg.Lantern.FilterDeadNodes,
			}, e.UpstreamMgr)
			if err != nil {
				slog.Warn("failed to initialize lantern provider on reload", "error", err)
			} else {
				e.lanternProvider.Store(lp)
				lp.Start()
			}
		}
	} else {
		if lp := e.lanternProvider.Load(); lp != nil {
			lp.Stop()
			e.lanternProvider.Store(nil)
		}
	}

	if e.subscriptionMgr != nil {
		e.subscriptionMgr.Reload(newCfg.Upstream.Subscriptions)
	}

	if e.adblockMgr != nil {
		e.adblockMgr.Reload(newCfg.DNS.Adblock)
	}

	// Publish the new configuration snapshot after runtime components have
	// been updated. This Store is atomic for the Config pointer itself, but
	// ReloadConfig as a whole is intentionally not a cross-component transaction.
	e.Config.Store(newCfg)
	return nil
}

// shouldFilterAAAA determines whether AAAA (IPv6) DNS queries should be filtered.
// It returns true if explicitly enabled via dns.filter_aaaa, or if TUN is enabled
// but has no IPv6 addresses configured (preventing IPv6 DNS leakage / broken connectivity).
func shouldFilterAAAA(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.DNS.FilterAAAA {
		return true
	}
	if cfg.TUN.Enabled && !cfg.TUN.HasIPv6() {
		return true
	}
	return false
}

// ReloadACL reloads the ACL file currently configured in e.Config and terminates any
// active connections matching newly added block rules.
func (e *Engine) ReloadACL() error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	cfg := e.Config.Load()
	if cfg == nil || cfg.Routing.ACLFile == "" {
		return errors.New("acl_file not configured")
	}
	if err := e.RuleEng.Reload(cfg.Routing.ACLFile); err != nil {
		return err
	}
	if e.TUNHandler != nil {
		e.TUNHandler.KillBlockedConnections()
	}
	return nil
}

// ReloadChnroute reloads the chnroute CIDR file currently configured in e.Config.
func (e *Engine) ReloadChnroute() error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	cfg := e.Config.Load()
	if cfg == nil || cfg.Routing.ChnrouteFile == "" {
		return errors.New("chnroute_file not configured")
	}
	newTrie, err := chnroute.Load(cfg.Routing.ChnrouteFile)
	if err != nil {
		return err
	}
	e.Chnroute.Pull(newTrie)
	if e.UpstreamMgr != nil {
		e.UpstreamMgr.SetChnroute(e.Chnroute)
	}
	if e.subscriptionMgr != nil {
		e.subscriptionMgr.SetChnroute(e.Chnroute)
	}
	return nil
}

// HandleNetworkChange responds to underlying network switches (e.g. Wi-Fi <-> Cellular).
// It resets stale connections, clears DNS caches, drains dead proxy connection pools,
// resets circuit breaker failure counts, and rebuilds outbound engines.
func (e *Engine) HandleNetworkChange() {
	slog.Info("engine: processing physical network change event")

	// 1. Terminate in-flight TUN connections bound to the old network
	if e.TUNHandler != nil {
		e.TUNHandler.ResetActiveConnections()
	}

	// 2. Clear cached DNS records (which might contain stale or failed lookups)
	if e.DNSHandler != nil {
		e.DNSHandler.ClearCache()
	}

	// 3. Purge UDP pool, reset proxy circuit breakers, and probe all nodes
	if e.UpstreamMgr != nil {
		e.UpstreamMgr.HandleNetworkChange()
	}

	// 4. Rebuild sing-box outbounds so stateful protocols (QUIC/Hysteria2/TUIC/etc.) re-bind
	safego.Go("engine.singbox.rebuildOnNetworkChange", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := singbox.GlobalEngine().Rebuild(ctx); err != nil {
			slog.Warn("failed to rebuild sing-box outbounds on network change", "error", err)
		}
	})
}

func (e *Engine) SetReloadFn(fn func()) {
	e.reloadFn = fn
}

// UpstreamActiveNodeStatus returns the current primary upstream routing status.
func (e *Engine) UpstreamActiveNodeStatus() upstream.UpstreamActiveNodeStatus {
	if e == nil || e.UpstreamMgr == nil {
		return upstream.UpstreamActiveNodeStatus{
			Strategy:  "failover",
			AllowIPv4: true,
			AllowIPv6: true,
		}
	}
	return e.UpstreamMgr.ActiveNodeStatus()
}

// SetUpstreamStrategy sets the current default upstream selection strategy.
func (e *Engine) SetUpstreamStrategy(strategy string) {
	if e != nil && e.UpstreamMgr != nil {
		e.UpstreamMgr.SetStrategy(strategy)
		if cur := e.Config.Load(); cur != nil {
			cp := cur.Clone()
			cp.Upstream.Strategy = strategy
			e.Config.Store(cp)
		}
	}
}

// CycleUpstreamStrategy cycles the current default upstream selection strategy.
func (e *Engine) CycleUpstreamStrategy() string {
	if e != nil && e.UpstreamMgr != nil {
		newStrat := e.UpstreamMgr.CycleStrategy()
		if cur := e.Config.Load(); cur != nil {
			cp := cur.Clone()
			cp.Upstream.Strategy = newStrat
			e.Config.Store(cp)
		}
		return newStrat
	}
	return ""
}

// TriggerNodeReprobe initiates an active probe across all upstream proxies.
func (e *Engine) TriggerNodeReprobe() {
	if e != nil && e.UpstreamMgr != nil {
		e.UpstreamMgr.ProbeAll()
	}
}

// SetScreenState propagates the device screen interactive state to upstream manager.
func (e *Engine) SetScreenState(screenOn bool) {
	if e != nil && e.UpstreamMgr != nil {
		e.UpstreamMgr.SetScreenState(screenOn)
	}
}

func (e *Engine) SetConfigPath(path string) {
	e.configPath = path
}

func isConnClosed(err error) bool {
	return errors.Is(err, net.ErrClosed)
}

func replyForConnError(err error) socks5.Reply {
	if err == nil {
		return socks5.ReplySuccess
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return socks5.ReplyTTLExpired
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		msg := opErr.Error()
		switch {
		case strings.Contains(msg, "connection refused"):
			return socks5.ReplyConnRefused
		case strings.Contains(msg, "no route to host"):
			return socks5.ReplyNetUnreachable
		case strings.Contains(msg, "no such host"), strings.Contains(msg, "host is down"):
			return socks5.ReplyHostUnreachable
		}
	}
	return socks5.ReplyGeneralFailure
}

type userCountingConn struct {
	net.Conn
	username  string
	portalMgr *portal.Manager
}

func (c *userCountingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.portalMgr != nil && c.username != "" {
		if c.portalMgr.AddTrafficForUser(c.username, int64(n)) {
			c.Conn.Close()
		}
	}
	return n, err
}

func (c *userCountingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 && c.portalMgr != nil && c.username != "" {
		if c.portalMgr.AddTrafficForUser(c.username, int64(n)) {
			c.Conn.Close()
		}
	}
	return n, err
}

func (c *userCountingConn) SetLinger(sec int) error {
	if sl, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		return sl.SetLinger(sec)
	}
	return nil
}

func (c *userCountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *userCountingConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (c *userCountingConn) SetNoDelay(noDelay bool) error {
	if nd, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return nd.SetNoDelay(noDelay)
	}
	return nil
}

func (e *Engine) wrapUserConn(conn net.Conn, username string) net.Conn {
	return &userCountingConn{
		Conn:      conn,
		username:  username,
		portalMgr: e.portalMgr,
	}
}
