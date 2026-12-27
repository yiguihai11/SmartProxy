package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"smartproxy/internal/config"
	"smartproxy/internal/engine"
	"smartproxy/internal/logbuf"
	"smartproxy/internal/netutil"
	"smartproxy/internal/route"
	"smartproxy/internal/singbox"
	"smartproxy/internal/tun"
)

var (
	globalEngine    *engine.Engine
	engineMu        sync.Mutex
	lifecycleMu     sync.Mutex
	cancelFunc      context.CancelFunc
	routerWatcher   *config.Watcher
	uidResolver     UIDResolver
	tetheringBridge TetheringBridge
	isTethering     bool
)

// SetIsTethering flags whether this engine instance is running as the privileged hotspot/tethering core.
// For the host VPN (SmartProxyVpnService), isTethering is false, which forces portal.enabled to false
// in-memory to ensure the local phone is never intercepted or subjected to guest captive portal authentication.
func SetIsTethering(v bool) {
	engineMu.Lock()
	defer engineMu.Unlock()
	isTethering = v
	slog.Info("[Go-Bridge] SetIsTethering called", "isTethering", v)
}

// TetheringBridge 让 Go 管理面板与 Android Kotlin 层的热点/共享管理能力打通(AIDL 复用)。
// gomobile 会把该接口绑定成 Java 接口,Kotlin 侧实现并注册:
//
//	Mobile.setTetheringBridge(TetheringBridge)
//
// 提供系统权威客户端查询、Wi-Fi 软热点底层硬件级拉黑/解封等能力。
type TetheringBridge interface {
	GetTetheredClients() string
	BlockClient(mac string) bool
	UnblockClient(mac string) bool
	GetBlockedClients() string
	KickClient(target, ip string) bool
}

// SetTetheringBridge 注册热点下挂设备管理 Bridge。
func SetTetheringBridge(b TetheringBridge) {
	engineMu.Lock()
	defer engineMu.Unlock()
	tetheringBridge = b
	slog.Info("[Go-Bridge] SetTetheringBridge called", "set", b != nil)
	if globalEngine != nil {
		globalEngine.SetTetheringBridge(b)
	}
}

// UIDResolver 让 Go TUN 路径按连接反查所属 app UID(per-app「禁止联网」拦截)。
// gomobile 会把该接口绑定成 Java 接口,Kotlin 侧实现并回注册:
//
//	Mobile.setUIDResolver(UIDResolver)
//
// proto: 6=TCP, 17=UDP;四元组即连接两端地址。返回 UID,未知返回 -1。
// 实现见 Android UIDResolver.kt(ConnectivityManager.getConnectionOwnerUid)。
type UIDResolver interface {
	ResolveUID(proto int32, localIP string, localPort int32, remoteIP string, remotePort int32) int32
}

// SetUIDResolver 注册 UID 反查回调(Android 侧 establish 前调用一次;可重复调用覆盖)。
// StartRouter 启动引擎时把它注入 TUN handler。
func SetUIDResolver(r UIDResolver) {
	engineMu.Lock()
	defer engineMu.Unlock()
	uidResolver = r
	slog.Info("[Go-Bridge] SetUIDResolver called", "set", r != nil)
}

// NotifyMemoryPressure 通知 Go 协议栈当前系统的内存压力等级 (0=None, 1=Warning, 2=Critical)。
// Android 侧可在 ComponentCallbacks2.onTrimMemory 回调中调用。
func NotifyMemoryPressure(level int32) {
	tun.SetMemoryPressure(int(level))
}

// NotifyNetworkChange is called by the Android VpnService when the underlying default network changes
// (e.g. Wi-Fi <-> Mobile Data). It triggers an immediate recovery flow: purging stale UDP pools,
// clearing dead connections, resetting circuit breakers, and probing proxies.
func NotifyNetworkChange() {
	slog.Info("[Go-Bridge] NotifyNetworkChange received")
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()

	if eng != nil {
		eng.HandleNetworkChange()
	}
}

// SetSystemDNS updates the system DNS servers used by Go's default resolver and sing-box engine.
// Called by Android Kotlin layer (SmartProxyVpnService and DnsDialog).
func SetSystemDNS(v4 string, v6 string) {
	slog.Info("[Go-Bridge] SetSystemDNS called", "v4", v4, "v6", v6)
	netutil.SetSystemDNS(v4, v6)
	if v4 != "" {
		_ = singbox.GlobalEngine().SetDNS(v4)
	}
}

// Android→Go 反向桥已删除(2026-08,停 VPN 后图标赖着不掉排查):configReload 曾经
// AndroidBridge.Vpn("restart") 触发 Android 侧自动重启,但该异步重启循环存在竞态——
// 用户显式停止后仍可能在 delayed start 把隧道拉起,状态栏图标不消失。现改为 App 侧
// 显式重建(ACTION_RESTART,主线程原子停→建),Go 侧不再向 Android 发任何命令。

func StartRouter(configPath string, tunFd int, tunEnabled bool) error {
	slog.Info("[Go-Bridge] StartRouter called", "configPath", configPath, "tunFd", tunFd, "tunEnabled", tunEnabled)
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	// tunFd 经 detachFd 交给 Go 后,Kotlin 不再能关它;真正把 fd 交出去是
	// eng.Start 建 TUN 栈那一刻。此前的任何错误返回都必须由 Go 侧关闭,
	// 否则每次失败的 start 泄漏一个 tun fd(报告 P1#10)。
	closeFdOnErr := func(err error) error {
		if tunFd > 0 {
			unix.Close(tunFd)
		}
		engineMu.Lock()
		uidResolver = nil
		engineMu.Unlock()
		return err
	}

	engineMu.Lock()
	if globalEngine != nil {
		engineMu.Unlock()
		slog.Warn("[Go-Bridge] StartRouter failed: router is already running")
		return closeFdOnErr(fmt.Errorf("router is already running"))
	}
	engineMu.Unlock()

	// 从文件加载配置(与桌面端 config.Load 同路径):Kotlin 侧把最终 config 落到
	// filesDir/config.json 再传路径,引擎不再收 JSON 串;config.Load 会补默认值。
	cfg, err := config.Load(configPath)
	if err != nil {
		slog.Error("[Go-Bridge] StartRouter failed to load config", "error", err)
		return closeFdOnErr(fmt.Errorf("failed to load config: %w", err))
	}

	// slog 级别跟随 config.log_level(与桌面 cmd/smartproxy main.go 的 setLogLevel
	// 同一套映射):config.Load 已把空值补成 "INFO"(config/loader.go),所以默认 INFO,
	// 引擎的连接级 Debug 日志(NewConnectionEx)与面板 /logs 的 debug 条目随之被过滤。
	// 调试期想临时放开,把 config 的 log_level 改成 "DEBUG" 即可。
	// 输出仍同时进 logbuf.Default 环形缓冲(纯 Go 面板 Logs 页 GET /logs 才读得到,
	// 否则 logbuf 恒空显示 "No logs available"),并转发到 stdout(logcat GoLog tag)。
	applyLogLevel(cfg.LogLevel)

	// 服务模式(Android §8):tunEnabled=false = 仅代理(SOCKS5)——不建 TUN 隧道,只跑
	// 引擎 SOCKS5。config.json 的 listen.port 写死 1080 作 SOCKS5 文档占位(host "::"
	// 全接口双栈、auth 空 = 无鉴权,局域网可达——用户对仅代理模式的显式选择);但引擎
	// 只要 listen.port>0 就绑 SOCKS5、不分模式,所以 VPN 模式(tunEnabled)必须显式归零,
	// 隧道模式才不暴露无鉴权代理。老设备 config 缺省 port=0 时仅代理补 1080。
	// admin 不受影响:管理面板固定绑 ":AdminPort"(不读 Listen.Host)。
	cfg.TUN.Enabled = tunEnabled
	cfg.TUN.FileDescriptor = tunFd
	cfg.TUN.AutoRoute = false
	if tunEnabled {
		cfg.Listen.Port = 0
	} else if cfg.Listen.Port == 0 {
		cfg.Listen.Port = 1080
	}

	cfgDir := filepath.Dir(configPath)
	eng, err := engine.New(cfg, cfgDir)
	if err != nil {
		slog.Error("[Go-Bridge] StartRouter failed to create engine", "error", err)
		return closeFdOnErr(err)
	}

	// 注入 UID 反查回调(per-app「禁止联网」):Kotlin 侧 establish 前 setUIDResolver 注册,
	// TUN handler 按连接回问 Android 连接所属 UID,命中 config.tun.blocked_uids 即拦截。
	// nil(桌面端/未注册)= 功能关闭,不影响其它路径。
	if uidResolver != nil {
		res := uidResolver
		eng.SetUIDResolver(func(proto int32, localIP string, localPort int32, remoteIP string, remotePort int32) int32 {
			return res.ResolveUID(proto, localIP, localPort, remoteIP, remotePort)
		})
	}

	if tetheringBridge != nil {
		eng.SetTetheringBridge(tetheringBridge)
	}
	eng.SetIsTethering(isTethering)

	// 纯 Go 面板机制(与 cmd/smartproxy/main.go L138-233 对齐):面板 PUT /config
	// 写 configPath → fsnotify 监听目录 → configReload 热重载。此前移动端从未装配
	// (SetReloadFn/SetConfigPath 缺省),/config 一律 503,面板只能走 /api/prefs 桥。
	aclPath := cfg.Routing.ACLFile
	watcher := config.NewWatcher()
	watcher.AddFile("config", configPath)
	watcher.AddFile("acl", aclPath)
	watcher.AddFile("chnroute", cfg.Routing.ChnrouteFile)

	// Serialize write-side reload triggers with the fsnotify debounce goroutine
	// so config load + publish ordering is preserved (admin PUT /config calls
	// this synchronously; the watcher fires from a timer goroutine).
	var configReloadMu sync.Mutex
	configReload := func() {
		configReloadMu.Lock()
		defer configReloadMu.Unlock()
		newCfg, err := config.Load(configPath)
		if err != nil {
			slog.Error("failed to reload config", "path", configPath, "error", err)
			return
		}
		oldCfg := eng.Config.Load()
		if err := eng.ReloadConfig(newCfg, cfgDir); err != nil {
			slog.Error("failed to apply config reload", "error", err)
			return
		}
		applyLogLevel(newCfg.LogLevel)
		if oldCfg != nil {
			if newCfg.Routing.ACLFile != oldCfg.Routing.ACLFile {
				watcher.ReplaceFile("acl", newCfg.Routing.ACLFile)
			}
			if newCfg.Routing.ChnrouteFile != oldCfg.Routing.ChnrouteFile {
				watcher.ReplaceFile("chnroute", newCfg.Routing.ChnrouteFile)
			}
		}
		slog.Info("config reloaded")
	}
	watcher.SetConfigReloader(configReload)
	eng.SetReloadFn(configReload)
	eng.SetConfigPath(configPath)

	watcher.SetACLReloader(func() {
		if err := eng.ReloadACL(); err != nil {
			slog.Error("failed to reload ACL", "error", err)
		} else {
			slog.Info("ACL rules reloaded")
		}
	})
	watcher.SetChnRouteReloader(func() {
		if err := eng.ReloadChnroute(); err != nil {
			slog.Error("failed to reload chnroute", "error", err)
		} else {
			slog.Info("chnroute reloaded")
		}
	})
	watcher.Start()
	routerWatcher = watcher

	ctx, cancel := context.WithCancel(context.Background())
	if err := eng.Start(ctx); err != nil {
		slog.Error("[Go-Bridge] StartRouter eng.Start failed", "error", err)
		cancel()
		// eng.Start 失败内部已 e.Stop()(停 health 探测/router cleanup/TUN,fd 也按
		// 正确顺序关了)。这里补停本桥在 Start 前启动的 fsnotify watcher——否则重试
		// StartRouter 会 new 一个新 watcher 顶掉 routerWatcher,旧 watcher goroutine 泄漏。
		if routerWatcher != nil {
			routerWatcher.Stop()
			routerWatcher = nil
		}
		return err
	}

	// TUN 模式下 fd 已交给 gvisor 栈(TUN 栈持有并负责关闭);仅代理模式
	// (tunEnabled=false)没有 TUN 栈,fd 无人接管,成功路径也要关掉。
	if !tunEnabled {
		if tunFd > 0 {
			unix.Close(tunFd)
		}
	}

	engineMu.Lock()
	globalEngine = eng
	cancelFunc = cancel
	engineMu.Unlock()
	slog.Info("[Go-Bridge] StartRouter completed successfully")
	return nil
}

func StopRouter() {
	slog.Info("[Go-Bridge] StopRouter called, acquiring lifecycle lock...")
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()

	engineMu.Lock()
	eng := globalEngine
	globalEngine = nil
	cancel := cancelFunc
	cancelFunc = nil
	watcher := routerWatcher
	routerWatcher = nil
	uidResolver = nil
	tetheringBridge = nil
	isTethering = false
	engineMu.Unlock()

	if cancel != nil {
		slog.Info("[Go-Bridge] Cancelling engine context...")
		cancel()
	}
	if watcher != nil {
		slog.Info("[Go-Bridge] Stopping routerWatcher...")
		watcher.Stop()
		slog.Info("[Go-Bridge] routerWatcher stopped")
	}
	if eng != nil {
		slog.Info("[Go-Bridge] Stopping globalEngine...")
		eng.Stop()
		slog.Info("[Go-Bridge] globalEngine stopped successfully")
	}
	slog.Info("[Go-Bridge] StopRouter completed")
}

func IsRunning() bool {
	engineMu.Lock()
	defer engineMu.Unlock()
	return globalEngine != nil
}

// 不导出:gomobile bind 只绑定导出类型。GetStatus 返回 JSON 串,无需把
// internal/route.BlacklistEntry 暴露成 Java 类(跨包绑定徒增 AAR 面)。
type routerStatus struct {
	IsRunning       bool                   `json:"is_running"`
	IPBlacklist     []route.BlacklistEntry `json:"ip_blacklist"`
	DomainBlacklist []route.BlacklistEntry `json:"domain_blacklist"`
}

func GetStatus() (string, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return `{"is_running":false}`, nil
	}
	ipBL, domainBL := globalEngine.Router.BlacklistSnapshot()
	status := routerStatus{
		IsRunning:       true,
		IPBlacklist:     ipBL,
		DomainBlacklist: domainBL,
	}
	data, err := json.Marshal(status)
	if err != nil {
		return "", fmt.Errorf("failed to marshal status: %v", err)
	}
	return string(data), nil
}

// SetConnStatsEnabled 开关连接监控(「联网状态」页):页面打开采集、关闭即停。
// 不开页面引擎零开销;由联网状态页 onCreate/onDestroy 调用。
func SetConnStatsEnabled(enabled bool) {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return
	}
	globalEngine.SetConnStatsEnabled(enabled)
}

// SetConnStatsPin 固定某 app(uid)的连接不被 idle 清扫(「联网状态」页展开该应用
// 明细时):正在查看的明细无流量也不消失,收起 / 切到别处后按 5s 宽限淡出。
// -1 解除。引擎未运行是 no-op。
func SetConnStatsPin(uid int32) {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return
	}
	globalEngine.SetConnStatsPin(uid)
}

// SetConnStatsPinIP 固定某下挂设备 IP 的连接并在快照中下发明细;空串解除。
func SetConnStatsPinIP(ip string) {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return
	}
	globalEngine.SetConnStatsPinIP(ip)
}

// GetConnectionStats 返回按 app(uid)分组的连接快照 JSON,供「联网状态」页每秒轮询。
// 仅为当前查看的应用或下挂设备下发明细,其余仅下发聚合统计,大幅缩减开销。
// 引擎未运行返回 {"apps":[]}。
func GetConnectionStats() (string, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return `{"apps":[]}`, nil
	}
	if isTethering {
		return globalEngine.FullConnectionStats(), nil
	}
	return globalEngine.ConnectionStats(), nil
}

// GetActiveNodeStatus returns the current primary upstream node and routing strategy as JSON:
// {"strategy":"latency", "v4_node":"...", "v4_latency_ms":45, "v6_node":"...", "v6_latency_ms":88, "dual_stack_node":true, "allow_ipv4":true, "allow_ipv6":true}
func GetActiveNodeStatus() string {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()

	if eng == nil {
		return `{"strategy":"failover","v4_node":"","v4_latency_ms":0,"v6_node":"","v6_latency_ms":0,"dual_stack_node":false,"allow_ipv4":true,"allow_ipv6":true}`
	}
	status := eng.UpstreamActiveNodeStatus()
	data, err := json.Marshal(status)
	if err != nil {
		return `{"strategy":"failover","v4_node":"","v4_latency_ms":0,"v6_node":"","v6_latency_ms":0,"dual_stack_node":false,"allow_ipv4":true,"allow_ipv6":true}`
	}
	return string(data)
}

// ExportWarmState returns a serialized JSON snapshot of dynamic blacklist, DNS cache,
// and upstream node health/latency/circuit states. Returns "{}" if engine is not running.
func ExportWarmState() string {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng == nil {
		return "{}"
	}
	data, err := eng.ExportWarmStateJSON()
	if err != nil {
		slog.Error("[Go-Bridge] ExportWarmState failed", "error", err)
		return "{}"
	}
	return string(data)
}

// ImportWarmState imports dynamic blacklist, DNS cache, and node health into running engine.
func ImportWarmState(stateJSON string) bool {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng == nil || stateJSON == "" || stateJSON == "{}" {
		return false
	}
	if err := eng.ImportWarmStateJSON([]byte(stateJSON)); err != nil {
		slog.Error("[Go-Bridge] ImportWarmState failed", "error", err)
		return false
	}
	return true
}

// SetUpstreamStrategy sets the current default upstream selection strategy.
func SetUpstreamStrategy(strategy string) {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng != nil {
		eng.SetUpstreamStrategy(strategy)
	}
}

// CycleUpstreamStrategy cycles through supported routing strategies and returns the new strategy.
func CycleUpstreamStrategy() string {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng != nil {
		return eng.CycleUpstreamStrategy()
	}
	return ""
}

// TriggerNodeReprobe initiates an active health probe across all upstream proxies.
func TriggerNodeReprobe() {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng != nil {
		eng.TriggerNodeReprobe()
	}
}

// SetScreenInteractive notifies the engine whether the device screen is currently interactive/on.
// When screen is off, background health probes are suspended to conserve battery, unless tethering is active.
func SetScreenInteractive(screenOn bool) {
	engineMu.Lock()
	eng := globalEngine
	tether := isTethering
	engineMu.Unlock()
	if eng != nil {
		if tether {
			screenOn = true
		}
		eng.SetScreenState(screenOn)
	}
}

// BlockConnection 把某条连接的目标(域名/IP)加入 ACL 封锁列表并立即生效:写 acl.txt
// → fsnotify → RuleEng.Reload → KillBlockedConnections 掐断现存匹配连接。
// 「联网状态」页「封禁」按钮调用;error 走 gomobile 抛 Java 异常约定。
func BlockConnection(host string) error {
	engineMu.Lock()
	defer engineMu.Unlock()
	if globalEngine == nil {
		return fmt.Errorf("engine not running")
	}
	return globalEngine.BlockConnection(host)
}

// KickPortalClient revokes an active captive portal session for a target IP or MAC.
func KickPortalClient(target, ip string) bool {
	engineMu.Lock()
	eng := globalEngine
	engineMu.Unlock()
	if eng == nil {
		return false
	}
	return eng.KickPortalClient(target, ip)
}

// GetGoLogs 返回 Go 引擎环形日志缓冲(logbuf.Default)快照的 JSON,形如
// [{"id":1,"time":"2026-09-08 12:00:00","level":"INFO","message":"..."}]。
// 与控制面板 GET /logs 同源(同一块 logbuf,level 即 DEBUG/INFO/WARN/ERROR)。
// Android「Go 日志」tab 走这里读、不走 logcat:gomobile 把 os.Stdout 全标成 logcat
// I 优先级(见 x/mobile internal/mobileinit/mobileinit_android.go,stdout→ANDROID_LOG_INFO),
// Go slog 日志在 logd 里没有级别区分,logcat 的 tag 优先级过滤对它完全失效。
// logbuf 自带 RWMutex,无需 engineMu;引擎未运行时缓冲为空,返回 "[]"。
func GetGoLogs() string {
	entries := logbuf.Default.GetAll()
	if entries == nil {
		entries = []logbuf.LogEntry{}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// ClearGoLogs 清空 Go 日志环形缓冲与今日文件日志(对应控制面板 POST /logs/clear)。
func ClearGoLogs() {
	logbuf.Default.Clear()
}

// ClearLogs 与 ClearGoLogs 同义，清空内存环形缓冲并截断当天的日志文件。
func ClearLogs() {
	logbuf.Default.Clear()
}

// InitFileLogger 初始化融合日志文件记录器:保存至 dir(Android 侧为 context.cacheDir/logs),
// 按天轮转 smartproxy_yyyy-MM-dd.log,保留 retentionDays 天(默认 3 天)。
func InitFileLogger(dir string, retentionDays int) error {
	return logbuf.InitFileLogger(dir, retentionDays)
}

// LogAndroid 供 Android Kotlin 层写入应用事件/崩溃日志至融合日志管线(内存缓冲+按天文件)。
// source 会以 [source] 形式前置在消息头(若 source 为空则默认 Android)。
func LogAndroid(level string, source string, message string) {
	if source == "" {
		source = "Android"
	}
	logbuf.AddExternalLog(source, level, message)
}

// GetLogFiles 返回现存的所有按天日志文件名称列表(JSON 数组格式: ["smartproxy_2026-09-24.log", ...])。
func GetLogFiles() string {
	files := logbuf.ListLogFiles()
	if files == nil {
		files = []string{}
	}
	data, err := json.Marshal(files)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// ReadLogFile 读取指定按天日志文件的内容(最多 maxLines 条),返回 JSON 字符串。
func ReadLogFile(filename string, maxLines int) string {
	entries, err := logbuf.ReadLogFile(filename, maxLines)
	if err != nil || entries == nil {
		return "[]"
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return "[]"
	}
	return string(data)
}

// applyLogLevel 重设全局 slog logger 的级别:输出同时进 logbuf.Default 环形缓冲(供纯 Go
// 面板 Logs 页 GET /logs)并转发 stdout(logcat GoLog tag)。引擎启动与 configReload 热更
// log_level 共用——对齐桌面 cmd/smartproxy 的 setLogLevel,改日志级别不再需要重启引擎。
func applyLogLevel(level string) {
	lvl := slogLevelFromConfig(level)
	slog.SetDefault(slog.New(logbuf.NewSlogHandlerLevel(
		slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}),
		logbuf.Default, lvl,
	)))
}

// slogLevelFromConfig 把 config.log_level 映射成 slog 级别,与桌面端
// cmd/smartproxy main.go 的映射保持一致;未知值回退 INFO(和 config.Load 补默认一致)。
func slogLevelFromConfig(level string) slog.Level {
	switch strings.ToUpper(level) {
	case "DEBUG":
		return slog.LevelDebug
	case "INFO":
		return slog.LevelInfo
	case "WARN":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
