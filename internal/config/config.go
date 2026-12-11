package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	LogLevel   string         `json:"log_level"`
	Listen     ListenConfig   `json:"listen"`
	TUN        TUNConfig      `json:"tun"`
	Upstream   UpstreamConf   `json:"upstream"`
	Routing    RoutingConf    `json:"routing"`
	DNS        DNSConf        `json:"dns"`
	SmartProxy SmartProxyConf `json:"smart_proxy"`
	Lantern    LanternConf    `json:"lantern"`
}

type LanternConf struct {
	Enabled         bool   `json:"enabled"`
	DataDir         string `json:"data_dir"`
	MaxAccounts     int    `json:"max_accounts"`
	FilterDeadNodes bool   `json:"filter_dead_nodes"`
}

type TUNConfig struct {
	Enabled        bool     `json:"enabled"`
	Name           string   `json:"name"`
	MTU            int      `json:"mtu"`
	Address        []string `json:"address"`
	Inet4Address   []string `json:"inet4_address,omitempty"`
	Inet6Address   []string `json:"inet6_address,omitempty"`
	AutoRoute      bool     `json:"auto_route"`
	AutoRedirect   bool     `json:"auto_redirect"`
	FileDescriptor int      `json:"-"`
	Stack          string   `json:"stack"`
	// OutputMark applies SO_MARK to outbound connections made by the router itself
	// (so routing rules can identify and exclude it, preventing loops). 0 = disabled
	// (default, zero behavior change); >0 = enabled and uses this mark value.
	// When auto_route=true, it automatically adds an ip rule (fwmark→main) and an
	// nftables output-chain rule to exclude itself and the ports listed in
	// RouteExcludePorts.
	OutputMark int `json:"output_mark"`
	// RouteExcludePorts lists local ports excluded by OutputMark (default [22] SSH),
	// effective only when auto_route=true and output_mark>0.
	RouteExcludePorts []int `json:"route_exclude_ports"`
	// BlockedUIDs lists app UIDs whose traffic is dropped (per-app "禁止联网").
	// Android 侧 establish 时由 AppPrefs.blockedApps 解析成 UID 写进 config.json;
	// TUN 路径按连接经 UIDResolver 反查 UID,命中即拦截。空/缺省 = 不启用。
	BlockedUIDs []int32 `json:"blocked_uids"`
}

// HasIPv4 reports whether any IPv4 address prefix is configured in Address or Inet4Address.
func (t TUNConfig) HasIPv4() bool {
	for _, s := range t.Address {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			return true
		}
	}
	for _, s := range t.Inet4Address {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			return true
		}
	}
	return false
}

// HasIPv6 reports whether any IPv6 address prefix is configured in Address or Inet6Address.
func (t TUNConfig) HasIPv6() bool {
	for _, s := range t.Address {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() {
			return true
		}
	}
	for _, s := range t.Inet6Address {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is6() {
			return true
		}
	}
	return false
}

// MarshalJSON renders a TUNConfig with nil slice fields as empty arrays ("[]")
// instead of JSON null. A config with no IPv6 address (feature off) then reads
// as "inet6_address": [] — self-documenting for someone editing the raw config —
// rather than null, which Go emits for nil slices and reads as an opaque error.
// Behaviorally nil and [] are identical (len() == 0), so this is lossless.
func (t TUNConfig) MarshalJSON() ([]byte, error) {
	type alias TUNConfig
	if t.Address == nil {
		t.Address = []string{}
	}
	if len(t.Inet4Address) == 0 {
		t.Inet4Address = nil
	}
	if len(t.Inet6Address) == 0 {
		t.Inet6Address = nil
	}
	if t.RouteExcludePorts == nil {
		t.RouteExcludePorts = []int{}
	}
	if t.BlockedUIDs == nil {
		t.BlockedUIDs = []int32{}
	}
	return json.Marshal(alias(t))
}

type ListenConfig struct {
	Host                    string         `json:"host"`
	Port                    int            `json:"port"`
	Auth                    *AuthConf      `json:"auth"`
	Portal                  *PortalConf    `json:"portal,omitempty"`
	RelaxedUDPOriginCheck   bool           `json:"relaxed_udp_origin_check"`
	UDPAssociateIdleTimeout int            `json:"udp_associate_idle_timeout"`
	AdminSocket             string         `json:"admin_socket"`
	AdminHost               string         `json:"admin_host"`
	AdminPort               int            `json:"admin_port"`
	AdminAuth               *AdminAuthConf `json:"admin_auth"`
	AdminRefreshInterval    int            `json:"admin_refresh_interval"`
	// AdminHTTPS serves the TCP admin listener over TLS and 301-redirects plain
	// HTTP to https (same host:port, dual-protocol sniffing). Default true: a
	// self-signed cert+key is auto-generated next to the config file unless
	// AdminCertFile/AdminKeyFile point at real ones. Set false to keep plain HTTP.
	AdminHTTPS bool `json:"admin_https"`
	// AdminCertFile/AdminKeyFile are optional PEM paths overriding the auto-generated
	// self-signed certificate. Both must be set together.
	AdminCertFile string `json:"admin_cert_file"`
	AdminKeyFile  string `json:"admin_key_file"`
	// AdminCertSANs lists extra hostnames or IP addresses to include in the
	// auto-generated self-signed certificate's SAN (beyond the built-in
	// localhost/127.0.0.1/::1) — e.g. the LAN IP the panel is reached through
	// ("192.168.1.1") — so the browser's hostname-mismatch warning disappears for
	// that address. Ignored when AdminCertFile/AdminKeyFile are set.
	AdminCertSANs []string `json:"admin_cert_sans"`
}

type AdminAuthConf struct {
	Enabled  bool   `json:"enabled"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthUserConf defines individual user credentials and limits for multi-user authentication.
type AuthUserConf struct {
	Username          string `json:"username"`
	Password          string `json:"password"`
	MaxDevices        int    `json:"max_devices,omitempty"`         // 0 or omitted = default 1 device; -1 = unlimited
	TrafficLimitBytes int64  `json:"traffic_limit_bytes,omitempty"` // Quota in bytes. 0 = unlimited. e.g. 1073741824 = 1GB
	TrafficLimitMB    int64  `json:"traffic_limit_mb,omitempty"`    // Convenience field in JSON: Quota in Megabytes (1024 * 1024 bytes)
	ResetCycle        string `json:"reset_cycle,omitempty"`         // "daily", "monthly" (or "monthly:15"), "weekly" (or "weekly:1"), "none"/""
	ResetDay          int    `json:"reset_day,omitempty"`           // Day of cycle: 1-31 for monthly (e.g. 15 = 15th of month), 1-7 for weekly (1=Mon..7=Sun)
	AllowProxy        *bool  `json:"allow_proxy,omitempty"`         // nil or true = allowed to use proxy; false = direct only (all traffic + DNS direct)
}

// IsProxyAllowed returns true if the user is permitted to use proxy nodes.
// If AllowProxy is nil, it defaults to true.
func (u *AuthUserConf) IsProxyAllowed() bool {
	if u == nil || u.AllowProxy == nil {
		return true
	}
	return *u.AllowProxy
}

// EffectiveTrafficLimit returns the effective traffic quota in bytes.
func (u *AuthUserConf) EffectiveTrafficLimit() int64 {
	if u.TrafficLimitBytes > 0 {
		return u.TrafficLimitBytes
	}
	if u.TrafficLimitMB > 0 {
		return u.TrafficLimitMB * 1024 * 1024
	}
	return 0
}

// PortalConf controls the Wi-Fi hotspot Captive Portal.
type PortalConf struct {
	Enabled            bool     `json:"enabled"`
	Title              string   `json:"title,omitempty"`
	LeaseHours         int      `json:"lease_hours,omitempty"`
	AutoReauthByCookie bool     `json:"auto_reauth_by_cookie,omitempty"`
	ExemptMACs         []string `json:"exempt_macs,omitempty"`
	ExemptIPs          []string `json:"exempt_ips,omitempty"`
}

func (p *PortalConf) LeaseDuration() time.Duration {
	if p == nil || p.LeaseHours <= 0 {
		return 24 * time.Hour
	}
	return time.Duration(p.LeaseHours) * time.Hour
}

func (p *PortalConf) PortalTitle() string {
	if p == nil || strings.TrimSpace(p.Title) == "" {
		return "SmartProxy Hotspot"
	}
	return p.Title
}

type AuthConf struct {
	Enabled bool           `json:"enabled"` // SOCKS5 authentication switch (default false)
	Users   []AuthUserConf `json:"users,omitempty"`
}

// IsSocks5AuthEnabled reports whether SOCKS5 listener should require authentication.
// Defaults to false. Requires auth.enabled to be true plus valid credentials configured.
func (a *AuthConf) IsSocks5AuthEnabled() bool {
	if a == nil || !a.Enabled || !a.HasCredentials() {
		return false
	}
	return true
}

// UserTrafficLimit returns the effective traffic quota in bytes for the specified user.
func (a *AuthConf) UserTrafficLimit(user string) int64 {
	if a == nil {
		return 0
	}
	for _, u := range a.Users {
		if u.Username == user {
			return u.EffectiveTrafficLimit()
		}
	}
	return 0
}

// ParseResetCycle parses a reset_cycle string and optional resetDay into a normalized cycle kind
// ("none", "daily", "monthly", "weekly") and the target day (1-31 for monthly, 1-7 for weekly).
// Returns kind="" if the cycle string cannot be recognized.
func ParseResetCycle(cycleStr string, resetDay int) (kind string, targetDay int) {
	c := strings.ToLower(strings.TrimSpace(cycleStr))
	if c == "" || c == "none" {
		if resetDay >= 1 && resetDay <= 31 {
			return "monthly", resetDay
		}
		return "none", 0
	}
	if c == "daily" || c == "day" {
		return "daily", 0
	}

	// Pure numeric string e.g. "15" or "5" -> monthly on that day
	if n, err := strconv.Atoi(c); err == nil {
		if n >= 1 && n <= 31 {
			return "monthly", n
		}
		return "", 0
	}

	// Weekly e.g. "weekly", "weekly:1", "weekly:monday", "weekly:mon"
	if strings.HasPrefix(c, "weekly") || strings.HasPrefix(c, "week") {
		sub := ""
		if idx := strings.IndexAny(c, ":-_/"); idx != -1 {
			sub = strings.TrimSpace(c[idx+1:])
		}
		day := resetDay
		if sub != "" {
			switch sub {
			case "1", "mon", "monday", "一", "周一", "星期一":
				day = 1
			case "2", "tue", "tuesday", "二", "周二", "星期二":
				day = 2
			case "3", "wed", "wednesday", "三", "周三", "星期三":
				day = 3
			case "4", "thu", "thursday", "四", "周四", "星期四":
				day = 4
			case "5", "fri", "friday", "五", "周五", "星期五":
				day = 5
			case "6", "sat", "saturday", "六", "周六", "星期六":
				day = 6
			case "7", "0", "sun", "sunday", "日", "天", "周日", "星期日":
				day = 7
			default:
				if n, err := strconv.Atoi(sub); err == nil && n >= 1 && n <= 7 {
					day = n
				} else {
					return "", 0
				}
			}
		}
		if day < 1 || day > 7 {
			day = 1
		}
		return "weekly", day
	}

	// Monthly e.g. "monthly", "monthly:15", "month:28", "monthly-5"
	if strings.HasPrefix(c, "monthly") || strings.HasPrefix(c, "month") {
		sub := ""
		if idx := strings.IndexAny(c, ":-_/"); idx != -1 {
			sub = strings.TrimSpace(c[idx+1:])
		}
		day := resetDay
		if sub != "" {
			if n, err := strconv.Atoi(sub); err == nil && n >= 1 && n <= 31 {
				day = n
			} else {
				return "", 0
			}
		}
		if day < 1 || day > 31 {
			day = 1
		}
		return "monthly", day
	}

	return "", 0
}

// UserResetCycle returns the configured reset cycle string ("daily", "monthly", "monthly:15", "weekly:1", "none", or "")
// for the specified user. Defaults to "none" when empty or unset.
func (a *AuthConf) UserResetCycle(user string) string {
	if a == nil {
		return "none"
	}
	for _, u := range a.Users {
		if u.Username == user {
			kind, day := ParseResetCycle(u.ResetCycle, u.ResetDay)
			switch kind {
			case "daily":
				return "daily"
			case "monthly":
				if day > 1 {
					return fmt.Sprintf("monthly:%d", day)
				}
				return "monthly"
			case "weekly":
				return fmt.Sprintf("weekly:%d", day)
			default:
				return "none"
			}
		}
	}
	return "none"
}

// UserResetCycleInfo returns the cycle kind ("none", "daily", "monthly", "weekly") and target day for the specified user.
func (a *AuthConf) UserResetCycleInfo(user string) (kind string, day int) {
	if a == nil {
		return "none", 0
	}
	for _, u := range a.Users {
		if u.Username == user {
			kind, day := ParseResetCycle(u.ResetCycle, u.ResetDay)
			if kind == "" {
				return "none", 0
			}
			return kind, day
		}
	}
	return "none", 0
}

// HasCredentials reports whether any multi-user credentials are defined.
func (a *AuthConf) HasCredentials() bool {
	if a == nil {
		return false
	}
	for _, u := range a.Users {
		if strings.TrimSpace(u.Username) != "" && strings.TrimSpace(u.Password) != "" {
			return true
		}
	}
	return false
}

// Match verifies the given username and password against configured multi-user credentials.
func (a *AuthConf) Match(user, pass string) bool {
	if a == nil {
		return false
	}
	for _, u := range a.Users {
		if u.Username != "" && u.Password != "" && u.Username == user && u.Password == pass {
			return true
		}
	}
	return false
}

// UserMaxDevices returns the maximum concurrent devices allowed for the user.
// Defaults to 1 device if omitted or 0. Set to -1 for unlimited devices.
func (a *AuthConf) UserMaxDevices(user string) int {
	if a == nil {
		return 1
	}
	for _, u := range a.Users {
		if u.Username == user {
			if u.MaxDevices < 0 {
				return 0 // 0 represents unlimited in portal session manager
			}
			if u.MaxDevices == 0 {
				return 1 // Default to 1 device per account
			}
			return u.MaxDevices
		}
	}
	return 1
}

// UserExists checks if user exists in credentials.
func (a *AuthConf) UserExists(user string) bool {
	if a == nil {
		return false
	}
	for _, u := range a.Users {
		if u.Username == user {
			return true
		}
	}
	return false
}

type UpstreamConf struct {
	Default       string             `json:"default,omitempty"`
	Strategy      string             `json:"strategy,omitempty"`
	HealthCheck   HealthCheckConf    `json:"health_check"`
	Proxies       []ProxyEntry       `json:"proxies"`
	Subscriptions []SubscriptionConf `json:"subscriptions,omitempty"`
}

// UnmarshalJSON unmarshals an UpstreamConf, transparently normalizing legacy "default" into Strategy.
func (u *UpstreamConf) UnmarshalJSON(b []byte) error {
	type Alias UpstreamConf
	var aux struct {
		Alias
		LegacyDefault string `json:"default"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*u = UpstreamConf(aux.Alias)
	if u.Strategy == "" && aux.LegacyDefault != "" {
		u.Strategy = aux.LegacyDefault
	}
	u.Default = ""
	return nil
}

type SubscriptionConf struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	Type           string `json:"type,omitempty"`            // "auto", "sip008", "base64", "clash", "sing-box"
	UpdateInterval string `json:"update_interval,omitempty"` // e.g. "12h", "24h"
	Enabled        bool   `json:"enabled"`
	// UseProxy 为指针以区分「旧配置缺字段(nil)」与「显式关闭」:nil 视为默认走代理。
	UseProxy *bool `json:"use_proxy,omitempty"`
}

// UsesProxy 返回该订阅是否通过现有节点代理拉取;字段缺省(nil)时默认开启。
func (s SubscriptionConf) UsesProxy() bool {
	return s.UseProxy == nil || *s.UseProxy
}

type HealthCheckConf struct {
	Enabled            bool   `json:"enabled"`
	URL                string `json:"url"`
	Interval           int    `json:"interval"`
	Timeout            int    `json:"timeout"`
	TCPTimeoutMs       int    `json:"tcp_timeout_ms,omitempty"`
	UDPTimeoutMs       int    `json:"udp_timeout_ms,omitempty"`
	FailuresThreshold  int    `json:"failures"`
	SuccessesThreshold int    `json:"successes"`
	OpenCoolDown       int    `json:"open_cool_down"`
	AutoDisableSingle  bool   `json:"auto_disable_if_single_proxy"`
	// UDPProbeDNS is the DNS server the active UDP health probe queries through a
	// UDP-capable upstream (host:port, default "1.1.1.1:53"). A valid DNS response
	// means the node's UDP relay works.
	UDPProbeDNS string `json:"udp_probe_dns,omitempty"`
	// UDPProbeDomain is the query name the UDP health probe resolves (default "dns.google").
	UDPProbeDomain string `json:"udp_probe_domain,omitempty"`
}

type ProxyEntry struct {
	Alias string `json:"alias"`
	URL   string `json:"url"`
	// UDPInTCP selects the hev UDP-in-TCP relay (socks5/socks5h only, see
	// upstream.Proxy.UDPInTCP): UDP is framed over the node's TCP connection, so the
	// node needs no UDP listener. Edited from the panel's Add/Edit Proxy checkbox.
	UDPInTCP bool `json:"udp_in_tcp,omitempty"`
	// IPv6 allows manually forcing IPv6 outbound capability (true = force enable, false = force disable).
	// If omitted or nil, SmartProxy automatically probes and discovers whether the node can reach IPv6 targets.
	IPv6 *bool `json:"ipv6,omitempty"`
	// Enabled controls whether this node is active. If false, node starts disabled.
	Enabled *bool `json:"enabled,omitempty"`
}

// UnmarshalJSON unmarshals a ProxyEntry, transparently normalizing legacy "enable" or "disabled" fields into Enabled.
func (p *ProxyEntry) UnmarshalJSON(b []byte) error {
	type Alias ProxyEntry
	var aux struct {
		Alias
		LegacyEnable   *bool `json:"enable"`
		LegacyDisabled bool  `json:"disabled"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*p = ProxyEntry(aux.Alias)
	if p.Enabled == nil {
		if aux.LegacyEnable != nil {
			p.Enabled = aux.LegacyEnable
		} else if aux.LegacyDisabled {
			f := false
			p.Enabled = &f
		}
	}
	return nil
}

// IsDisabled reports whether this proxy entry has been explicitly turned off in config.
func (p ProxyEntry) IsDisabled() bool {
	return p.Enabled != nil && !*p.Enabled
}

type RoutingConf struct {
	ChnrouteFile string `json:"chnroute_file"`
	ACLFile      string `json:"acl_file"`
	BypassLAN    bool   `json:"bypass_lan"`
}

type DNSConf struct {
	Enabled        bool       `json:"enabled"`
	FilterAAAA     bool       `json:"filter_aaaa"`
	Cache          DNSCacheC  `json:"cache"`
	Foreign        DNSForeign `json:"foreign"`
	QueryTimeout   int        `json:"query_timeout"`
	SpeedCheckMode string     `json:"speed_check_mode"`
	// StaticRecords maps hostnames to fixed IPs served directly by the built-in DNS
	// interceptor (hosts-override semantics; checked before block rules and cache).
	// The same host may appear multiple times to attach both an IPv4 and an IPv6
	// address. Edited by hand in the config file.
	StaticRecords []StaticRecord `json:"static_records"`
	Adblock       AdblockConf    `json:"adblock"`
}

// AdblockConf controls optional DNS-level advertising/tracker domain filtering.
type AdblockConf struct {
	Enabled    bool              `json:"enabled"`
	AutoUpdate *bool             `json:"auto_update,omitempty"` // nil = true
	CacheFile  string            `json:"cache_file"`            // 默认 "adblock_cache.txt";Android 侧 App 写绝对路径
	Lists      []AdblockListConf `json:"lists,omitempty"`
	Whitelist  []string          `json:"whitelist,omitempty"`
}

func (c AdblockConf) AutoUpdateEnabled() bool {
	return c.AutoUpdate == nil || *c.AutoUpdate
}

type AdblockListConf struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	Enabled        bool   `json:"enabled"`
	UpdateInterval string `json:"update_interval,omitempty"` // 默认 "24h"
	UseProxy       *bool  `json:"use_proxy,omitempty"`       // nil = true(走代理,清单多在墙外)
}

func (s AdblockListConf) UsesProxy() bool {
	return s.UseProxy == nil || *s.UseProxy
}

// StaticRecord is a single host→IP(s) static DNS entry. The same host may carry
// multiple entries or one entry with multiple IPs to attach both an IPv4 and an
// IPv6 address.
type StaticRecord struct {
	Host string `json:"host"`
	IP   IPList `json:"ip"`
}

// IPList is a []string that also unmarshals from a plain JSON string, so a static
// record's "ip" field accepts either a single address ("1.2.3.4") or an array of
// addresses (["1.2.3.4", "::1"]).
type IPList []string

func (l *IPList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*l = nil
		return nil
	}
	if b[0] == '[' {
		var arr []string
		if err := json.Unmarshal(b, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	*l = []string{s}
	return nil
}

type DNSCacheC struct {
	Size int `json:"size"`
	TTL  int `json:"ttl"`
}

type DNSForeign struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

type SmartProxyConf struct {
	Enabled            bool               `json:"enabled"`
	Timeout            int                `json:"timeout"`
	TimeoutMs          int                `json:"timeout_ms,omitempty"`
	Ports              []int              `json:"ports"`
	BlacklistTTL       int                `json:"blacklist_ttl"`
	DisableIPBlacklist bool               `json:"disable_ip_blacklist,omitempty"`
	WatchdogTimeoutMs  int                `json:"watchdog_timeout_ms,omitempty"`
	Quic               SmartProxyQuicConf `json:"quic"`
}

// SmartTimeout returns the effective timeout for smart proxy direct connection verification.
// If TimeoutMs > 0, it takes precedence (allowing sub-second / millisecond granularity such
// as 1100ms for 1.1s, consistent with Quic.TimeoutMs). Otherwise, Timeout (seconds) is used.
func (s SmartProxyConf) SmartTimeout() time.Duration {
	if s.TimeoutMs > 0 {
		return time.Duration(s.TimeoutMs) * time.Millisecond
	}
	if s.Timeout > 0 {
		return time.Duration(s.Timeout) * time.Second
	}
	return 2 * time.Second
}

// WatchdogTimeout returns the timeout for detecting silent GFW drops/blackholes on
// direct connections. Defaults to 2 seconds if not explicitly configured.
func (s SmartProxyConf) WatchdogTimeout() time.Duration {
	if s.WatchdogTimeoutMs > 0 {
		return time.Duration(s.WatchdogTimeoutMs) * time.Millisecond
	}
	return 2 * time.Second
}

// SmartProxyQuicConf 配置 UDP/443 QUIC(HTTP/3)被动 SNI 识别与 GFW 黑洞自愈。
//
// Enabled=false(默认)时全部 QUIC 逻辑不激活,UDP 路径与历史行为逐字节一致:
//   - 不尝试解密 QUIC Initial、不按 SNI 选路、不先直连判死翻代理。
//
// 端口默认 {443,8443,853};有状态短窗(max_buffered/hold_ms)只影响 QUIC 候选流
// 的首个数据报,非 QUIC 流零延迟放行;Dummy 仅在直连路径、转发真 Initial 前
// 生效;TimeoutMs 是"直连建好无服务器回包即判 GFW 黑洞"的窗口。
type SmartProxyQuicConf struct {
	Enabled     bool  `json:"enabled"`
	Ports       []int `json:"ports"`
	MaxBuffered int   `json:"max_buffered"`
	HoldMs      int   `json:"hold_ms"`
	Dummy       bool  `json:"dummy"`
	TimeoutMs   int   `json:"timeout_ms"`
}

// Clone returns a complete deep copy of Config. All nested slices, pointers, and
// complex sub-structures are thoroughly duplicated so that subsequent mutations
// cannot affect the original snapshot. Nil slices and empty non-nil slices are
// strictly distinguished to prevent JSON serialization drift between null and [].
//
// MAINTAINER NOTICE: Whenever adding new fields with mutable references
// (pointer, slice, map, interface) to Config or its sub-structs, Clone() MUST
// be updated simultaneously to preserve copy-on-write snapshot isolation.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c

	// Listen
	if c.Listen.Auth != nil {
		auth := *c.Listen.Auth
		if c.Listen.Auth.Users != nil {
			auth.Users = make([]AuthUserConf, len(c.Listen.Auth.Users))
			for i, u := range c.Listen.Auth.Users {
				auth.Users[i] = u
				if u.AllowProxy != nil {
					val := *u.AllowProxy
					auth.Users[i].AllowProxy = &val
				}
			}
		}
		cp.Listen.Auth = &auth
	}
	if c.Listen.Portal != nil {
		portal := *c.Listen.Portal
		portal.ExemptMACs = cloneStringSlice(c.Listen.Portal.ExemptMACs)
		portal.ExemptIPs = cloneStringSlice(c.Listen.Portal.ExemptIPs)
		cp.Listen.Portal = &portal
	}
	if c.Listen.AdminAuth != nil {
		adminAuth := *c.Listen.AdminAuth
		cp.Listen.AdminAuth = &adminAuth
	}
	cp.Listen.AdminCertSANs = cloneStringSlice(c.Listen.AdminCertSANs)

	// TUN
	cp.TUN.Address = cloneStringSlice(c.TUN.Address)
	cp.TUN.Inet4Address = cloneStringSlice(c.TUN.Inet4Address)
	cp.TUN.Inet6Address = cloneStringSlice(c.TUN.Inet6Address)
	cp.TUN.RouteExcludePorts = cloneIntSlice(c.TUN.RouteExcludePorts)
	cp.TUN.BlockedUIDs = cloneInt32Slice(c.TUN.BlockedUIDs)

	// Upstream
	if c.Upstream.Proxies != nil {
		if len(c.Upstream.Proxies) == 0 {
			cp.Upstream.Proxies = []ProxyEntry{}
		} else {
			cp.Upstream.Proxies = make([]ProxyEntry, len(c.Upstream.Proxies))
			for i, p := range c.Upstream.Proxies {
				cp.Upstream.Proxies[i] = p
				cp.Upstream.Proxies[i].IPv6 = cloneBoolPtr(p.IPv6)
				cp.Upstream.Proxies[i].Enabled = cloneBoolPtr(p.Enabled)
			}
		}
	}
	if c.Upstream.Subscriptions != nil {
		if len(c.Upstream.Subscriptions) == 0 {
			cp.Upstream.Subscriptions = []SubscriptionConf{}
		} else {
			cp.Upstream.Subscriptions = make([]SubscriptionConf, len(c.Upstream.Subscriptions))
			for i, s := range c.Upstream.Subscriptions {
				cp.Upstream.Subscriptions[i] = s
				cp.Upstream.Subscriptions[i].UseProxy = cloneBoolPtr(s.UseProxy)
			}
		}
	}

	// DNS
	if c.DNS.StaticRecords != nil {
		if len(c.DNS.StaticRecords) == 0 {
			cp.DNS.StaticRecords = []StaticRecord{}
		} else {
			cp.DNS.StaticRecords = make([]StaticRecord, len(c.DNS.StaticRecords))
			for i, r := range c.DNS.StaticRecords {
				cp.DNS.StaticRecords[i].Host = r.Host
				if r.IP != nil {
					if len(r.IP) == 0 {
						cp.DNS.StaticRecords[i].IP = IPList{}
					} else {
						cp.DNS.StaticRecords[i].IP = make(IPList, len(r.IP))
						copy(cp.DNS.StaticRecords[i].IP, r.IP)
					}
				}
			}
		}
	}
	cp.DNS.Adblock.AutoUpdate = cloneBoolPtr(c.DNS.Adblock.AutoUpdate)
	if c.DNS.Adblock.Lists != nil {
		if len(c.DNS.Adblock.Lists) == 0 {
			cp.DNS.Adblock.Lists = []AdblockListConf{}
		} else {
			cp.DNS.Adblock.Lists = make([]AdblockListConf, len(c.DNS.Adblock.Lists))
			for i, l := range c.DNS.Adblock.Lists {
				cp.DNS.Adblock.Lists[i] = l
				cp.DNS.Adblock.Lists[i].UseProxy = cloneBoolPtr(l.UseProxy)
			}
		}
	}
	cp.DNS.Adblock.Whitelist = cloneStringSlice(c.DNS.Adblock.Whitelist)

	// SmartProxy
	cp.SmartProxy.Ports = cloneIntSlice(c.SmartProxy.Ports)
	cp.SmartProxy.Quic.Ports = cloneIntSlice(c.SmartProxy.Quic.Ports)

	return &cp
}

func cloneStringSlice(s []string) []string {
	if s == nil {
		return nil
	}
	if len(s) == 0 {
		return []string{}
	}
	res := make([]string, len(s))
	copy(res, s)
	return res
}

func cloneIntSlice(s []int) []int {
	if s == nil {
		return nil
	}
	if len(s) == 0 {
		return []int{}
	}
	res := make([]int, len(s))
	copy(res, s)
	return res
}

func cloneInt32Slice(s []int32) []int32 {
	if s == nil {
		return nil
	}
	if len(s) == 0 {
		return []int32{}
	}
	res := make([]int32, len(s))
	copy(res, s)
	return res
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// HasIPv4Forwarding reports whether IPv4 traffic interception / forwarding is enabled.
func (c *Config) HasIPv4Forwarding() bool {
	if c == nil {
		return true
	}
	if c.TUN.Enabled {
		return c.TUN.HasIPv4()
	}
	return true
}

// HasIPv6Forwarding reports whether IPv6 traffic interception / forwarding is enabled.
func (c *Config) HasIPv6Forwarding() bool {
	if c == nil {
		return true
	}
	if c.DNS.FilterAAAA {
		return false
	}
	if c.TUN.Enabled {
		return c.TUN.HasIPv6()
	}
	return true
}

func (c *Config) Validate() error {
	var errs []string

	if c.Listen.Port < 0 || c.Listen.Port > 65535 {
		errs = append(errs, "listen.port must be 0 (socks5 disabled) or between 1 and 65535")
	}
	if c.DNS.QueryTimeout <= 0 {
		errs = append(errs, "dns.query_timeout must be positive")
	}
	if c.SmartProxy.Timeout <= 0 && c.SmartProxy.TimeoutMs <= 0 {
		errs = append(errs, "smart_proxy.timeout or smart_proxy.timeout_ms must be positive")
	}
	if c.SmartProxy.BlacklistTTL <= 0 {
		errs = append(errs, "smart_proxy.blacklist_ttl must be positive")
	}
	if c.SmartProxy.WatchdogTimeoutMs < 0 {
		errs = append(errs, "smart_proxy.watchdog_timeout_ms must not be negative")
	}
	if q := c.SmartProxy.Quic; q.Enabled {
		if len(q.Ports) == 0 {
			errs = append(errs, "smart_proxy.quic.ports must not be empty when quic is enabled")
		}
		if q.MaxBuffered <= 0 {
			errs = append(errs, "smart_proxy.quic.max_buffered must be positive")
		}
		if q.HoldMs < 0 {
			errs = append(errs, "smart_proxy.quic.hold_ms must not be negative")
		}
		if q.TimeoutMs <= 0 {
			errs = append(errs, "smart_proxy.quic.timeout_ms must be positive")
		}
		for _, p := range q.Ports {
			if p < 1 || p > 65535 {
				errs = append(errs, fmt.Sprintf("smart_proxy.quic.ports contains invalid port %d", p))
			}
		}
	}
	for i, p := range c.Upstream.Proxies {
		if p.URL == "" {
			errs = append(errs, fmt.Sprintf("upstream.proxies[%d].url is empty", i))
		}
	}
	for i, s := range c.Upstream.Subscriptions {
		if strings.TrimSpace(s.Name) == "" {
			errs = append(errs, fmt.Sprintf("upstream.subscriptions[%d].name is empty", i))
		}
		if strings.TrimSpace(s.URL) == "" {
			errs = append(errs, fmt.Sprintf("upstream.subscriptions[%d].url is empty", i))
		}
	}
	if c.DNS.Cache.Size <= 0 {
		errs = append(errs, "dns.cache.size must be positive")
	}
	if hc := c.Upstream.HealthCheck; hc.Enabled {
		if hc.URL == "" {
			errs = append(errs, "upstream.health_check.url must not be empty")
		}
		if hc.Interval <= 0 {
			errs = append(errs, "upstream.health_check.interval must be positive")
		}
		if hc.Timeout <= 0 {
			errs = append(errs, "upstream.health_check.timeout must be positive")
		}
	}
	if lc := c.Listen; (lc.AdminCertFile == "") != (lc.AdminKeyFile == "") {
		errs = append(errs, "listen.admin_cert_file and listen.admin_key_file must be both set or both empty")
	}
	if c.Listen.Auth != nil {
		seenUsers := make(map[string]bool)
		for i, u := range c.Listen.Auth.Users {
			if strings.TrimSpace(u.Username) == "" || strings.TrimSpace(u.Password) == "" {
				errs = append(errs, fmt.Sprintf("listen.auth.users[%d] username and password must not be empty", i))
			}
			if u.MaxDevices < -1 {
				errs = append(errs, fmt.Sprintf("listen.auth.users[%d].max_devices must not be less than -1", i))
			}
			if u.TrafficLimitBytes < 0 {
				errs = append(errs, fmt.Sprintf("listen.auth.users[%d].traffic_limit_bytes must not be negative", i))
			}
			if u.TrafficLimitMB < 0 {
				errs = append(errs, fmt.Sprintf("listen.auth.users[%d].traffic_limit_mb must not be negative", i))
			}
			if strings.TrimSpace(u.ResetCycle) != "" || u.ResetDay != 0 {
				kind, _ := ParseResetCycle(u.ResetCycle, u.ResetDay)
				if kind == "" && strings.TrimSpace(u.ResetCycle) != "" {
					errs = append(errs, fmt.Sprintf("listen.auth.users[%d].reset_cycle %q is invalid (allowed: daily, monthly, monthly:<day 1-31>, weekly, weekly:<1-7>, none, or day number 1-31)", i, u.ResetCycle))
				}
				if u.ResetDay != 0 && (u.ResetDay < 1 || u.ResetDay > 31) {
					errs = append(errs, fmt.Sprintf("listen.auth.users[%d].reset_day must be between 1 and 31, got %d", i, u.ResetDay))
				}
			}
			if seenUsers[u.Username] {
				errs = append(errs, fmt.Sprintf("listen.auth.users[%d] duplicate username %q", i, u.Username))
			}
			seenUsers[u.Username] = true
		}
	}
	if c.Listen.Portal != nil && c.Listen.Portal.Enabled {
		if c.Listen.Auth == nil || !c.Listen.Auth.HasCredentials() {
			errs = append(errs, "listen.portal requires listen.auth credentials to be configured")
		}
		if c.Listen.Portal.LeaseHours < 0 {
			errs = append(errs, "listen.portal.lease_hours must not be negative")
		}
		for i, mac := range c.Listen.Portal.ExemptMACs {
			if _, err := net.ParseMAC(strings.TrimSpace(mac)); err != nil {
				errs = append(errs, fmt.Sprintf("listen.portal.exempt_macs[%d] invalid MAC %q: %v", i, mac, err))
			}
		}
		for i, ip := range c.Listen.Portal.ExemptIPs {
			if net.ParseIP(strings.TrimSpace(ip)) == nil {
				errs = append(errs, fmt.Sprintf("listen.portal.exempt_ips[%d] invalid IP %q", i, ip))
			}
		}
	}
	for i, san := range c.Listen.AdminCertSANs {
		if strings.TrimSpace(san) == "" {
			errs = append(errs, fmt.Sprintf("listen.admin_cert_sans[%d] must not be empty", i))
		}
	}
	for i, sr := range c.DNS.StaticRecords {
		if strings.TrimSpace(sr.Host) == "" {
			errs = append(errs, fmt.Sprintf("dns.static_records[%d].host must not be empty", i))
		}
		if len(sr.IP) == 0 {
			errs = append(errs, fmt.Sprintf("dns.static_records[%d].ip must not be empty", i))
		}
		for j, ip := range sr.IP {
			if net.ParseIP(strings.TrimSpace(ip)) == nil {
				errs = append(errs, fmt.Sprintf("dns.static_records[%d].ip[%d] must be a valid IP", i, j))
			}
		}
	}
	if c.TUN.Enabled && c.TUN.Stack != "" {
		switch c.TUN.Stack {
		case "gvisor", "mixed", "system", "lwip":
		case "go":
			// sing-tun 0.9.7 起删除了 Go 用户态协议栈，旧配置里的 "go" 直连启动会报
			// "unknown stack: go"。这里给出可操作的迁移提示，而不是一句泛泛的非法值。
			errs = append(errs, "tun.stack 'go' is no longer supported: sing-tun removed the Go userspace stack, use 'gvisor', 'mixed', 'system', or 'lwip'")
		default:
			errs = append(errs, fmt.Sprintf("tun.stack must be one of 'gvisor', 'mixed', 'system', or 'lwip', got %q", c.TUN.Stack))
		}
	}
	if c.DNS.Adblock.Enabled {
		if strings.TrimSpace(c.DNS.Adblock.CacheFile) == "" {
			errs = append(errs, "dns.adblock.cache_file must not be empty when enabled")
		}
	}
	if len(c.DNS.Adblock.Lists) > 32 {
		errs = append(errs, "dns.adblock.lists exceeds maximum limit of 32")
	}
	for i, l := range c.DNS.Adblock.Lists {
		if l.Enabled {
			if strings.TrimSpace(l.Name) == "" {
				errs = append(errs, fmt.Sprintf("dns.adblock.lists[%d].name must not be empty", i))
			}
			u := strings.TrimSpace(l.URL)
			if u == "" || !(strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) {
				errs = append(errs, fmt.Sprintf("dns.adblock.lists[%d].url must be a valid http(s) URL", i))
			}
		}
	}
	if len(c.DNS.Adblock.Whitelist) > 5000 {
		errs = append(errs, "dns.adblock.whitelist exceeds maximum limit of 5000")
	}
	for j, d := range c.DNS.Adblock.Whitelist {
		if !IsValidAdblockDomain(d) {
			errs = append(errs, fmt.Sprintf("dns.adblock.whitelist[%d] %q is not a valid domain (must be 2-8 labels)", j, d))
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("config validation failed:\n  - %s", strings.Join(errs, "\n  - "))
}

// normHost lowercases a hostname and strips a trailing dot, the canonical form
// used for static-record host lookups and merging.
func normHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// SetStaticRecordIP inserts ip into host's static record, replacing existing
// addresses of the same address family (IPv4 vs IPv6) while preserving the other
// family — so pinning a new IPv4 on a host that already has both families keeps its
// IPv6 untouched. When host has no record yet, a new one is appended. The input
// slice is not modified; a new slice is returned.
func SetStaticRecordIP(records []StaticRecord, host string, ip net.IP) []StaticRecord {
	host = normHost(host)
	newAddr := ip.String()
	wantV4 := ip.To4() != nil
	for i := range records {
		cur := normHost(records[i].Host)
		if cur != host {
			continue
		}
		var kept IPList
		for _, a := range records[i].IP {
			parsed := net.ParseIP(a)
			if parsed == nil {
				continue
			}
			if (parsed.To4() != nil) == wantV4 {
				continue // drop the family being replaced
			}
			kept = append(kept, a)
		}
		kept = append(kept, newAddr)
		// Copy the whole slice and set the new IP on the copied element so the
		// caller's slice is never mutated.
		next := make([]StaticRecord, len(records))
		copy(next, records)
		next[i].IP = kept
		return next
	}
	next := make([]StaticRecord, len(records)+1)
	copy(next, records)
	next[len(records)] = StaticRecord{Host: host, IP: IPList{newAddr}}
	return next
}

// SetStaticRecordIPs is the batch form of SetStaticRecordIP: it replaces host's
// addresses of the same family as the given ips wholesale with the full new list,
// while preserving addresses of the opposite family. Used to pin a multi-answer
// cache row (all entries share the row's family) as a static record.
func SetStaticRecordIPs(records []StaticRecord, host string, ips []net.IP) []StaticRecord {
	host = normHost(host)
	if len(ips) == 0 {
		return records
	}
	addrs := make(IPList, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, ip.String())
	}
	familyV4 := ips[0].To4() != nil
	for i := range records {
		cur := normHost(records[i].Host)
		if cur != host {
			continue
		}
		var kept IPList
		for _, a := range records[i].IP {
			parsed := net.ParseIP(a)
			if parsed == nil {
				continue
			}
			if (parsed.To4() != nil) == familyV4 {
				continue // drop the family being replaced wholesale
			}
			kept = append(kept, a)
		}
		kept = append(kept, addrs...)
		// Copy the whole slice and set the new IPs on the copied element so the
		// caller's slice is never mutated.
		next := make([]StaticRecord, len(records))
		copy(next, records)
		next[i].IP = kept
		return next
	}
	next := make([]StaticRecord, len(records)+1)
	copy(next, records)
	next[len(records)] = StaticRecord{Host: host, IP: addrs}
	return next
}

// RemoveStaticRecordIP removes ip from host's static record; when the record's IP
// list becomes empty the whole host record is dropped. The input slice is not
// modified; a new slice is returned.
func RemoveStaticRecordIP(records []StaticRecord, host string, ip net.IP) []StaticRecord {
	host = normHost(host)
	out := make([]StaticRecord, 0, len(records))
	for _, r := range records {
		if normHost(r.Host) != host {
			out = append(out, r)
			continue
		}
		var kept IPList
		for _, a := range r.IP {
			parsed := net.ParseIP(a)
			if parsed != nil && parsed.Equal(ip) {
				continue
			}
			kept = append(kept, a)
		}
		if len(kept) > 0 {
			r.IP = kept
			out = append(out, r)
		}
	}
	return out
}

// RemoveStaticRecord drops host's static record entirely. The input slice is not
// modified; a new slice is returned.
func RemoveStaticRecord(records []StaticRecord, host string) []StaticRecord {
	host = normHost(host)
	out := make([]StaticRecord, 0, len(records))
	for _, r := range records {
		if normHost(r.Host) != host {
			out = append(out, r)
		}
	}
	return out
}

// ReplaceStaticRecord is the edit operation: it drops oldHost's record (and, if
// different, any existing record already carrying host) and sets host's record to
// exactly ips, so every host ends up with at most one record. When host == oldHost
// the record's IP list is replaced in place. A host with no ips is simply removed.
// The input slice is not modified; a new slice is returned.
func ReplaceStaticRecord(records []StaticRecord, oldHost, host string, ips []net.IP) []StaticRecord {
	oldHost = normHost(oldHost)
	host = normHost(host)
	ipStrs := make(IPList, 0, len(ips))
	for _, ip := range ips {
		ipStrs = append(ipStrs, ip.String())
	}
	out := make([]StaticRecord, 0, len(records)+1)
	for _, r := range records {
		cur := normHost(r.Host)
		if cur == oldHost {
			continue // the record being edited is dropped
		}
		if host != "" && cur == host {
			continue // a pre-existing record for the new host is replaced below
		}
		out = append(out, r)
	}
	if host != "" && len(ipStrs) > 0 {
		out = append(out, StaticRecord{Host: host, IP: ipStrs})
	}
	return out
}

// StaticRecordsMap normalizes the static record list into a host→IPs lookup table:
// host is lowercased with a trailing dot stripped, all listed IPs for a host are
// grouped (so an IPv4 and an IPv6 address coexist for one host), and invalid
// entries are skipped. Returns nil when no records are configured.
func (d DNSConf) StaticRecordsMap() map[string][]net.IP {
	var m map[string][]net.IP
	for _, r := range d.StaticRecords {
		host := normHost(r.Host)
		if host == "" {
			continue
		}
		for _, entry := range r.IP {
			ip := net.ParseIP(strings.TrimSpace(entry))
			if ip == nil {
				continue
			}
			if m == nil {
				m = make(map[string][]net.IP)
			}
			m[host] = append(m[host], ip)
		}
	}
	return m
}

func DefaultConfig() *Config {
	return &Config{
		LogLevel: "INFO",
		Listen: ListenConfig{
			Host:                    "::",
			Port:                    1080,
			RelaxedUDPOriginCheck:   true,
			UDPAssociateIdleTimeout: 60,
			AdminRefreshInterval:    3,
			AdminHTTPS:              true,
		},
		TUN: TUNConfig{
			Enabled:           false,
			Name:              "tun0",
			MTU:               1500,
			Address:           []string{"172.19.0.1/30"},
			AutoRoute:         false,
			AutoRedirect:      false,
			Stack:             "gvisor",
			OutputMark:        0,
			RouteExcludePorts: []int{22},
		},
		Upstream: UpstreamConf{
			Strategy: "failover",
			HealthCheck: HealthCheckConf{
				Enabled:            false,
				URL:                "http://cp.cloudflare.com/generate_204",
				Interval:           60,
				Timeout:            2,
				TCPTimeoutMs:       1500,
				UDPTimeoutMs:       1000,
				FailuresThreshold:  2,
				SuccessesThreshold: 1,
				OpenCoolDown:       30,
				AutoDisableSingle:  true,
				UDPProbeDNS:        "1.1.1.1:53",
				UDPProbeDomain:     "dns.google",
			},
		},
		Routing: RoutingConf{
			ChnrouteFile: "chnroute.txt",
			BypassLAN:    true,
		},
		DNS: DNSConf{
			Enabled:      true,
			QueryTimeout: 3,
			Cache: DNSCacheC{
				Size: 10000,
				TTL:  300,
			},
			Foreign: DNSForeign{
				IPv4: "1.1.1.1:53",
				IPv6: "[2606:4700:4700::1111]:53",
			},
		},
		SmartProxy: SmartProxyConf{
			Enabled:            true,
			Timeout:            2,
			Ports:              []int{80, 443},
			BlacklistTTL:       300,
			DisableIPBlacklist: false,
		},
		Lantern: LanternConf{
			Enabled:         false,
			MaxAccounts:     5,
			FilterDeadNodes: true,
		},
	}
}

// IsValidAdblockDomain checks whether d is a valid 2..8 label ASCII domain name.
func IsValidAdblockDomain(d string) bool {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	labels := 0
	start := 0
	for i := 0; i <= len(d); i++ {
		if i == len(d) || d[i] == '.' {
			part := d[start:i]
			if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return false
			}
			for j := 0; j < len(part); j++ {
				c := part[j]
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
					return false
				}
			}
			labels++
			start = i + 1
		}
	}
	return labels >= 2 && labels <= 8
}
