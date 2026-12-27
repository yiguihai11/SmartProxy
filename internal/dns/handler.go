package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"golang.org/x/sync/singleflight"

	"smartproxy/internal/adblock"
	"smartproxy/internal/chnroute"
	"smartproxy/internal/fwmark"
	"smartproxy/internal/netutil"
	"smartproxy/internal/relay"
	"smartproxy/internal/rules"
	"smartproxy/internal/safego"
	"smartproxy/internal/trace"
	"smartproxy/internal/upstream"
)

// BlockedIP is the response IP backfilled when a domain is blocked; hardcoded and not configurable.
const (
	BlockedIPv4 = "0.0.0.0"
	BlockedIPv6 = "::"
)

type dnsConfig struct {
	foreignIPv4     string
	foreignIPv4Port int
	foreignIPv6     string
	foreignIPv6Port int
	queryTimeout    time.Duration
	blockedIP       string
	blockedIP6      string
	enabled         bool
	preference      *Preference
	filterAAAA      bool
}

type Handler struct {
	cfg         atomic.Pointer[dnsConfig]
	cache       *Cache
	directCache *Cache
	chnroute    *chnroute.Trie
	upstreamMgr *upstream.Manager
	group       singleflight.Group
	// staticRecords is the host→IPs override table (hosts-override semantics,
	// checked before block rules and cache). The whole map is swapped atomically on
	// config reload so readers always see a consistent snapshot.
	staticRecords atomic.Pointer[map[string][]net.IP]
	adFilter      atomic.Pointer[adblock.Set]
	isTethering   atomic.Bool
	portalChecker atomic.Pointer[PortalChecker]
}

// PortalChecker reports whether the captive portal is currently enabled.
type PortalChecker interface {
	IsEnabled() bool
}

func NewHandler(cacheSize, cacheTTL int,
	foreignIPv4, foreignIPv6 string,
	cn *chnroute.Trie, mgr *upstream.Manager,
	queryTimeout int, blockedIP, blockedIP6 string,
	preferEnabled bool, preferMode PreferMode, preferPorts []int,
	enabled bool) *Handler {

	h := &Handler{
		cache:       NewCache(cacheSize, time.Duration(cacheTTL)*time.Second),
		directCache: NewCache(cacheSize, time.Duration(cacheTTL)*time.Second),
		chnroute:    cn,
		upstreamMgr: mgr,
	}
	h.storeConfig(foreignIPv4, foreignIPv6, queryTimeout, blockedIP, blockedIP6,
		enabled, preferEnabled, preferMode, preferPorts, false)
	return h
}

func (h *Handler) storeConfig(
	foreignIPv4, foreignIPv6 string,
	queryTimeout int, blockedIP, blockedIP6 string,
	enabled bool, preferEnabled bool, preferMode PreferMode, preferPorts []int,
	filterAAAA bool,
) {
	v4Host, v4Port := netutil.ParseHostPort(foreignIPv4, 53)
	v6Host, v6Port := netutil.ParseHostPort(foreignIPv6, 53)
	h.cfg.Store(&dnsConfig{
		foreignIPv4:     v4Host,
		foreignIPv4Port: v4Port,
		foreignIPv6:     v6Host,
		foreignIPv6Port: v6Port,
		queryTimeout:    time.Duration(queryTimeout) * time.Second,
		blockedIP:       blockedIP,
		blockedIP6:      blockedIP6,
		enabled:         enabled,
		preference:      NewPreference(preferEnabled, preferMode, preferPorts),
		filterAAAA:      filterAAAA,
	})
	if filterAAAA {
		h.cache.ClearType(dns.TypeAAAA)
		if h.directCache != nil {
			h.directCache.ClearType(dns.TypeAAAA)
		}
	}
}

// SetFilterAAAA dynamically enables or disables filtering of AAAA (IPv6) DNS queries.
// When enabled, AAAA queries immediately return an empty NOERROR answer (NODATA),
// and any cached AAAA records are purged.
func (h *Handler) SetFilterAAAA(filter bool) {
	old := h.cfg.Load()
	if old == nil {
		return
	}
	if old.filterAAAA == filter {
		return
	}
	next := *old
	next.filterAAAA = filter
	h.cfg.Store(&next)
	if filter {
		h.cache.ClearType(dns.TypeAAAA)
		if h.directCache != nil {
			h.directCache.ClearType(dns.TypeAAAA)
		}
	}
	slog.Info("DNS handler filter_aaaa updated", "filter_aaaa", filter)
}

// FilterAAAA reports whether AAAA filtering is currently enabled.
func (h *Handler) FilterAAAA() bool {
	cfg := h.cfg.Load()
	return cfg != nil && cfg.filterAAAA
}

// ClearCache purges all cached DNS entries, ensuring stale or failed lookups
// from a previous network interface do not linger across network handovers.
func (h *Handler) ClearCache() {
	if h != nil {
		if h.cache != nil {
			h.cache.Clear()
		}
		if h.directCache != nil {
			h.directCache.Clear()
		}
		slog.Info("DNS handler cache cleared")
	}
}

// SetIsTethering sets whether this handler runs in the privileged hotspot tethering core.
func (h *Handler) SetIsTethering(v bool) {
	h.isTethering.Store(v)
}

// SetPortalChecker registers the captive portal state checker.
func (h *Handler) SetPortalChecker(checker PortalChecker) {
	if checker == nil {
		h.portalChecker.Store(nil)
	} else {
		h.portalChecker.Store(&checker)
	}
}

// isTetheringPortalActive reports whether captive portal is enabled on the hotspot tethering side.
func (h *Handler) isTetheringPortalActive() bool {
	if !h.isTethering.Load() {
		return false
	}
	ptr := h.portalChecker.Load()
	if ptr == nil || *ptr == nil {
		return false
	}
	return (*ptr).IsEnabled()
}

func (h *Handler) UpdateConfig(
	foreignIPv4, foreignIPv6 string,
	queryTimeout int, blockedIP, blockedIP6 string,
	enabled bool, preferEnabled bool, preferMode PreferMode, preferPorts []int,
) {
	old := h.cfg.Load()
	filterAAAA := false
	if old != nil {
		filterAAAA = old.filterAAAA
	}
	h.storeConfig(foreignIPv4, foreignIPv6, queryTimeout, blockedIP, blockedIP6,
		enabled, preferEnabled, preferMode, preferPorts, filterAAAA)
	slog.Info("DNS handler config updated",
		"foreignIPv4", foreignIPv4, "foreignIPv6", foreignIPv6,
		"queryTimeout", queryTimeout, "enabled", enabled, "filter_aaaa", filterAAAA)
}

// SetCacheConfig 热更 DNS 缓存容量与默认 TTL(dns.cache.size / dns.cache.ttl),
// 配置 reload 时调用;此前这两个值只在 NewHandler 建缓存时读一次,改了不生效。
func (h *Handler) SetCacheConfig(maxSize int, defaultTTL time.Duration) {
	if h.cache != nil {
		h.cache.UpdateConfig(maxSize, defaultTTL)
	}
	if h.directCache != nil {
		h.directCache.UpdateConfig(maxSize, defaultTTL)
	}
}

func (h *Handler) Enabled() bool {
	return h.cfg.Load().enabled
}

func (h *Handler) IsDomestic(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return h.chnroute.Contains(parsed)
}

// isPrivateIP reports whether ip targets a private/local unicast address. Private DNS
// servers (LAN router, self-hosted) must be queried directly — see the private branch
// in HandleDNS — because the foreign/proxy branch cannot reach them.
func isPrivateIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// SetAdFilter 原子替换广告过滤快照;传 nil 表示未启用(立即全放行)。
// 只由 adblock.Manager 在订阅刷新 / 白名单变更 / 停用时调用。
func (h *Handler) SetAdFilter(s *adblock.Set) { h.adFilter.Store(s) }

func (h *Handler) HandleDNS(ctx context.Context, queryWire []byte, targetIP string, targetPort int, engine *rules.Engine, allowProxy ...bool) []byte {
	cfg := h.cfg.Load()
	if !cfg.enabled {
		return nil
	}
	proxyAllowed := true
	if len(allowProxy) > 0 {
		proxyAllowed = allowProxy[0]
	}
	// ctx 由入口(TUN UDP / SOCKS5-UDP)注入 flow id;查日志从这一条一直追到转发结束。
	ll := trace.Log(ctx)

	msg := new(dns.Msg)
	if err := msg.Unpack(queryWire); err != nil {
		ll.Error("invalid DNS query", "error", err)
		return nil
	}
	if len(msg.Question) == 0 {
		return nil
	}

	qname := strings.TrimSuffix(msg.Question[0].Name, ".")
	qname = strings.ToLower(qname)
	qtype := msg.Question[0].Qtype
	// Logging INFO for every query is pure overhead under high query rates; the hot path is downgraded to Debug
	ll.Debug("handling DNS query", "qname", qname, "qtype", qtype)

	if cfg.filterAAAA && qtype == dns.TypeAAAA {
		ll.Debug("filter_aaaa: dropping AAAA query, returning NODATA", "qname", qname)
		return buildNODATAResponse(msg)
	}

	// RFC 7050 IPv4-only prefix discovery (NAT64 WKP) for tethered clients when portal is active
	if h.isTetheringPortalActive() && !cfg.filterAAAA && qname == "ipv4only.arpa" {
		if qtype == dns.TypeAAAA {
			resp := new(dns.Msg)
			resp.SetReply(msg)
			resp.Authoritative = true
			resp.Answer = append(resp.Answer,
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
					AAAA: net.ParseIP("64:ff9b::192.0.0.170"),
				},
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
					AAAA: net.ParseIP("64:ff9b::192.0.0.171"),
				},
			)
			if wire, err := resp.Pack(); err == nil {
				ll.Debug("answered RFC 7050 ipv4only.arpa query with NAT64 WKP")
				return wire
			}
		}
	}

	// Static records are authoritative overrides: answer before block rules so an
	// explicit hosts-style entry always wins over a blocklist or stale cache.
	if m := h.staticRecords.Load(); m != nil && len(*m) > 0 {
		if ips, ok := (*m)[qname]; ok {
			ll.Debug("static record hit", "qname", qname)
			if resp, ok := buildStaticResponse(msg, ips, cfg.filterAAAA); ok {
				return resp
			}
		}
	}

	if engine != nil && engine.IsDomainBlocked(qname) {
		ll.Info("blocked DNS query", "domain", qname)
		return h.buildFakeResponse(queryWire)
	}

	if s := h.adFilter.Load(); s != nil && s.Blocked(qname) {
		// 刻意用 Debug:广告过滤命中率高,Info 会把 logbuf 与面板 SSE 打爆(§2 决策 9)。
		// 命中计数由 Set.Blocked 内部完成,这里不重复统计。
		ll.Debug("blocked DNS query by ad filter", "domain", qname)
		return h.buildFakeResponse(queryWire)
	}

	targetCache := h.cache
	if !proxyAllowed && h.directCache != nil {
		targetCache = h.directCache
	}

	if cached := targetCache.Get(qname, qtype); cached != nil {
		if h.isTetheringPortalActive() && !cfg.filterAAAA && qtype == dns.TypeAAAA {
			parsed := new(dns.Msg)
			if err := parsed.Unpack(cached); err == nil {
				hasAAAA := false
				for _, ans := range parsed.Answer {
					if ans.Header().Rrtype == dns.TypeAAAA {
						hasAAAA = true
						break
					}
				}
				if !hasAAAA {
					if synth := h.synthesizeDNS64(ctx, msg, qname, targetIP, targetPort, engine, proxyAllowed); len(synth) > 0 {
						cached = synth
						targetCache.Set(qname, qtype, cached, 0)
					}
				}
			}
		}
		ll.Debug("DNS cache hit", "qname", qname, "qtype", qtype, "responseLen", len(cached), "direct", !proxyAllowed)
		if len(cached) >= 2 && (cached[0] != queryWire[0] || cached[1] != queryWire[1]) {
			cachedCp := make([]byte, len(cached))
			copy(cachedCp, cached)
			cachedCp[0], cachedCp[1] = queryWire[0], queryWire[1]
			return cachedCp
		}
		return cached
	}

	isProxyDomain := false
	if proxyAllowed && engine != nil {
		if pAlias, matched := engine.MatchProxyRule(targetIP, targetPort, qname); matched && !strings.EqualFold(pAlias, "direct") {
			isProxyDomain = true
		}
	}

	// Coalesce concurrent queries: same domain|type AND same target DNS server requested
	// simultaneously → query once. targetIP/targetPort must be part of the key: the query
	// branch (private-direct / domestic / foreign) and the answer both depend on which DNS
	// server the client asked, so coalescing across different servers would answer one
	// client with the other server's result — and the private branch could even send a
	// public-IP query direct (bypassing the proxy) or a private one via proxy.
	key := qname + "|" + strconv.Itoa(int(qtype)) + "|" + targetIP + "|" + strconv.Itoa(targetPort)
	if !proxyAllowed {
		key += "|direct"
	}
	result, err, _ := h.group.Do(key, func() (interface{}, error) {
		// P1#13: the merged query must not ride the first caller's connection ctx.
		// singleflight fans this fn out to every concurrent requester for the same
		// domain|type; if that leader's connection dies mid-flight, its cancelled ctx
		// would abort the shared upstream query and SERVFAIL the whole batch. Use an
		// independent budget so one client's disconnect only costs itself.
		fctx, cancel := context.WithTimeout(context.Background(), cfg.queryTimeout)
		defer cancel()
		// 取消语义独立,但 flow 值仍带过:把入口的 flow id 贴到 fctx 上,共享查询的上游
		// 拨号日志能串回发起者;ctx 无 id(如测试传 background)时 fll 退回 slog.Default。
		if id, ok := trace.Flow(ctx); ok {
			fctx = trace.WithFlow(fctx, id)
		}
		fll := trace.Log(fctx)

		if !proxyAllowed {
			// Client account has proxy permission disabled: resolve strictly directly without upstream proxies.
			fll.Debug("querying DNS directly (proxy disallowed for client)", "target", fmt.Sprintf("%s:%d", targetIP, targetPort), "qname", qname)
			presp, perr := h.QueryUDPVerifyID(fctx, queryWire, targetIP, targetPort)
			if perr != nil {
				fll.Warn("direct DNS query failed for proxy-disallowed client", "target", fmt.Sprintf("%s:%d", targetIP, targetPort), "error", perr)
				return nil, nil
			}
			presp = sanitizeResponse(presp, cfg.filterAAAA, !isPrivateIP(targetIP))
			if isCacheableResponse(presp) && h.isDNSClean(fll, presp) {
				if h.directCache != nil {
					h.directCache.Set(qname, qtype, presp, 0)
				}
			}
			return presp, nil
		}

		// Private/local DNS servers (LAN router, self-hosted) must be queried directly:
		// chnroute never classifies them as domestic, and the foreign/proxy branch
		// cannot reach them — routing them there SERVFAILs. SOCKS5 and TUN UDP paths
		// share this one pipeline, so both treat private targets identically.
		if isPrivateIP(targetIP) {
			fll.Debug("querying private DNS directly", "target", fmt.Sprintf("%s:%d", targetIP, targetPort))
			presp, perr := h.QueryUDPVerifyID(fctx, queryWire, targetIP, targetPort)
			if perr != nil {
				// 私有 DNS 直连失败/响应 ID 不匹配时静默丢弃(返回 nil 让 HandleDNS 不回复),
				// 与 SOCKS5 历史语义一致:伪造或失配的响应绝不转发、绝不缓存,客户端靠自身
				// 解析器超时重试。不要在这里改回 SERVFAIL——会违反
				// TestHandleDNS_PrivatePathRejectsMismatchedID 钉死的「不回复」语义。
				fll.Warn("private DNS query failed, dropping", "target", fmt.Sprintf("%s:%d", targetIP, targetPort), "error", perr)
				return nil, nil
			}
			cacheable := isCacheableResponse(presp)
			if cacheable && h.isDNSClean(fll, presp) {
				h.cache.Set(qname, qtype, presp, 0)
			} else if !cacheable {
				fll.Warn("DNS error response not cached", "qname", qname, "rcode", dnsRcode(presp))
			} else {
				fll.Warn("private DNS response polluted, returning as-is", "qname", qname)
			}
			return presp, nil
		}

		isDomestic := h.IsDomestic(targetIP)
		filterLAN := !isPrivateIP(targetIP)

		// If this domain is explicitly assigned to a proxy by rules, route its DNS
		// resolution directly through foreign DNS via proxy, bypassing domestic DNS.
		// This prevents domestic DNS pollution, eliminates 30-50ms redundant lookup latency,
		// and prevents domain lookup leaks to the domestic resolver.
		if isProxyDomain {
			fll.Debug("querying foreign DNS via proxy for proxy-rule domain", "qname", qname)
			foreignHost := cfg.foreignIPv4
			foreignPort := cfg.foreignIPv4Port
			if !isDomestic {
				foreignHost = targetIP
				foreignPort = targetPort
			} else if strings.Contains(targetIP, ":") {
				foreignHost = cfg.foreignIPv6
				foreignPort = cfg.foreignIPv6Port
			}
			resp, rerr := h.queryForeignDNSWithRetry(fctx, queryWire, foreignHost, foreignPort)
			if rerr != nil {
				fll.Error("foreign DNS query failed for proxy domain, answering SERVFAIL", "qname", qname, "error", rerr)
				return h.buildSERVFAIL(queryWire), nil
			}
			resp = sanitizeResponse(resp, cfg.filterAAAA, filterLAN)
			if isCacheableResponse(resp) {
				h.cache.Set(qname, qtype, resp, 0)
			}
			return resp, nil
		}

		var resp []byte
		var rerr error

		if isDomestic {
			fll.Debug("querying domestic DNS", "target", fmt.Sprintf("%s:%d", targetIP, targetPort))
			foreignHost := cfg.foreignIPv4
			foreignPort := cfg.foreignIPv4Port
			if strings.Contains(targetIP, ":") {
				foreignHost = cfg.foreignIPv6
				foreignPort = cfg.foreignIPv6Port
			}

			// Hedged domestic DNS query:
			// Normal domestic DNS returns in 10-50ms. If domestic DNS doesn't return
			// within 150ms (packet loss, carrier IPv6 stall), start foreign query via proxy in parallel.
			const dnsHedgeDelay = 150 * time.Millisecond
			type dnsQueryResult struct {
				resp []byte
				err  error
				from string
			}
			resCh := make(chan dnsQueryResult, 2)
			domCtx, cancelDom := context.WithCancel(fctx)
			defer cancelDom()
			foreignCtx, cancelForeign := context.WithCancel(fctx)
			defer cancelForeign()

			safego.Go("dns.domesticQuery", func() {
				dResp, dErr := h.QueryUDPVerifyID(domCtx, queryWire, targetIP, targetPort)
				resCh <- dnsQueryResult{resp: dResp, err: dErr, from: "domestic"}
			})

			hedgeTimer := time.NewTimer(dnsHedgeDelay)
			defer hedgeTimer.Stop()

			var foreignLaunched atomic.Bool
			launchForeign := func() {
				if foreignLaunched.CompareAndSwap(false, true) {
					safego.Go("dns.foreignHedgeQuery", func() {
						fResp, fErr := h.queryForeignDNSWithRetry(foreignCtx, queryWire, foreignHost, foreignPort)
						resCh <- dnsQueryResult{resp: fResp, err: fErr, from: "foreign"}
					})
				}
			}

			var domesticFailedOrPolluted bool
			var foreignFailed bool

			for {
				select {
				case <-fctx.Done():
					return nil, fctx.Err()

				case <-hedgeTimer.C:
					fll.Debug("domestic DNS slow (>150ms), launching foreign hedge query", "qname", qname)
					launchForeign()

				case qRes := <-resCh:
					if qRes.from == "domestic" {
						if qRes.err != nil {
							domesticFailedOrPolluted = true
							fll.Warn("domestic DNS query failed, falling back to foreign DNS", "qname", qname, "error", qRes.err)
							if foreignFailed {
								return h.buildSERVFAIL(queryWire), nil
							}
							launchForeign()
							continue
						}
						// Check pollution and preference
						if preferred, cached, clean := h.isDNSCleanAndPrefer(fctx, qRes.resp, qname); clean {
							cancelForeign()
							resp = sanitizeResponse(preferred, cfg.filterAAAA, filterLAN)
							if cached && isCacheableResponse(resp) {
								h.cache.Set(qname, qtype, resp, 0)
							}
							return resp, nil
						}
						// Domestic response is polluted by GFW: discard and launch/wait for foreign
						domesticFailedOrPolluted = true
						fll.Warn("domestic DNS response polluted, falling back to foreign DNS", "qname", qname)
						if foreignFailed {
							return h.buildSERVFAIL(queryWire), nil
						}
						launchForeign()
						continue
					} else { // from == "foreign"
						if qRes.err != nil {
							foreignFailed = true
							fll.Warn("foreign DNS fallback failed", "qname", qname, "error", qRes.err)
							if domesticFailedOrPolluted {
								return h.buildSERVFAIL(queryWire), nil
							}
							// Domestic query is still in flight: do not answer SERVFAIL prematurely
							continue
						}
						cancelDom()
						resp = sanitizeResponse(qRes.resp, cfg.filterAAAA, filterLAN)
						if isCacheableResponse(resp) {
							h.cache.Set(qname, qtype, resp, 0)
						}
						return resp, nil
					}
				}
			}
		} else {
			fll.Debug("querying foreign DNS via proxy", "target", fmt.Sprintf("%s:%d", targetIP, targetPort))
			resp, rerr = h.queryForeignDNSWithRetry(fctx, queryWire, targetIP, targetPort)
			if rerr != nil {
				fll.Error("foreign DNS query failed, answering SERVFAIL", "error", rerr)
				return h.buildSERVFAIL(queryWire), nil
			}
			resp = sanitizeResponse(resp, cfg.filterAAAA, filterLAN)
			if isCacheableResponse(resp) {
				h.cache.Set(qname, qtype, resp, 0)
			}
			return resp, nil
		}
	})
	if err != nil || result == nil {
		return nil
	}

	// Share the result and fix the DNS transaction ID for the current caller
	resp := result.([]byte)
	resp = sanitizeResponse(resp, cfg.filterAAAA, !isPrivateIP(targetIP))
	if h.isTetheringPortalActive() && !cfg.filterAAAA && qtype == dns.TypeAAAA && len(resp) > 0 {
		parsed := new(dns.Msg)
		if err := parsed.Unpack(resp); err == nil {
			hasAAAA := false
			for _, ans := range parsed.Answer {
				if ans.Header().Rrtype == dns.TypeAAAA {
					hasAAAA = true
					break
				}
			}
			if !hasAAAA {
				if synth := h.synthesizeDNS64(ctx, msg, qname, targetIP, targetPort, engine, proxyAllowed); len(synth) > 0 {
					resp = synth
					targetCache.Set(qname, qtype, resp, 0)
				}
			}
		}
	}
	if len(resp) >= 2 && (resp[0] != queryWire[0] || resp[1] != queryWire[1]) {
		respCopy := make([]byte, len(resp))
		copy(respCopy, resp)
		respCopy[0], respCopy[1] = queryWire[0], queryWire[1]
		return respCopy
	}
	return resp
}

// synthesizeDNS64 resolves the IPv4 (A) record for qname and synthesizes a standard RFC 6052
// NAT64 well-known prefix (64:ff9b::/96) AAAA response for tethered clients when portal is active.
func (h *Handler) synthesizeDNS64(ctx context.Context, msg *dns.Msg, qname, targetIP string, targetPort int, engine *rules.Engine, allowProxy bool) []byte {
	aMsg := new(dns.Msg)
	aMsg.SetQuestion(dns.Fqdn(qname), dns.TypeA)
	aWire, err := aMsg.Pack()
	if err != nil {
		return nil
	}
	aResp := h.HandleDNS(ctx, aWire, targetIP, targetPort, engine, allowProxy)
	if len(aResp) == 0 {
		return nil
	}
	aParsed := new(dns.Msg)
	if err := aParsed.Unpack(aResp); err != nil {
		return nil
	}
	var synth []dns.RR
	for _, rr := range aParsed.Answer {
		if aRec, ok := rr.(*dns.A); ok && aRec.A != nil {
			if v4 := aRec.A.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsPrivate() {
				v6 := make(net.IP, 16)
				v6[0] = 0x00
				v6[1] = 0x64
				v6[2] = 0xff
				v6[3] = 0x9b
				copy(v6[12:], v4)
				synth = append(synth, &dns.AAAA{
					Hdr: dns.RR_Header{
						Name:   msg.Question[0].Name,
						Rrtype: dns.TypeAAAA,
						Class:  dns.ClassINET,
						Ttl:    aRec.Hdr.Ttl,
					},
					AAAA: v6,
				})
			}
		}
	}
	if len(synth) == 0 {
		return nil
	}
	respMsg := new(dns.Msg)
	respMsg.SetReply(msg)
	respMsg.Authoritative = aParsed.Authoritative
	respMsg.Answer = synth
	wire, err := respMsg.Pack()
	if err != nil {
		return nil
	}
	return wire
}

// QueryUDPVerifyID sends a UDP query directly to the DNS server and only returns when the
// response's transaction ID matches the query, preventing forged or mismatched-ID responses
// from being taken as the result of this query.
func (h *Handler) QueryUDPVerifyID(ctx context.Context, queryWire []byte, host string, port int) ([]byte, error) {
	resp, err := h.queryUDP(ctx, queryWire, host, port)
	if err != nil {
		return nil, err
	}
	if len(resp) < 2 || resp[0] != queryWire[0] || resp[1] != queryWire[1] {
		return nil, fmt.Errorf("DNS transaction ID mismatch")
	}
	return resp, nil
}

func (h *Handler) queryViaProxyVerifyID(ctx context.Context, queryWire []byte, dnsHost string, dnsPort int, timeout time.Duration) ([]byte, error) {
	resp, err := h.queryViaProxy(ctx, queryWire, dnsHost, dnsPort, timeout)
	if err != nil {
		return nil, err
	}
	if len(resp) < 2 || resp[0] != queryWire[0] || resp[1] != queryWire[1] {
		return nil, fmt.Errorf("DNS transaction ID mismatch")
	}
	return resp, nil
}

// queryForeignDNSWithRetry queries a foreign DNS server through the proxy.
// It first attempts UDP query via proxy. If UDP fails or times out (e.g. proxy
// lacks UDP support like CDN/WebSocket nodes), it falls back to TCP via proxy.
// The total time across attempts is bounded by cfg.queryTimeout.
func (h *Handler) queryForeignDNSWithRetry(ctx context.Context, queryWire []byte, host string, port int) ([]byte, error) {
	cfg := h.cfg.Load()
	budgetCtx, cancel := context.WithTimeout(ctx, cfg.queryTimeout)
	defer cancel()

	// 1. Try UDP via proxy (fast probe: bounded by up to 800ms)
	udpTimeout := 800 * time.Millisecond
	if udpTimeout > cfg.queryTimeout/3 {
		udpTimeout = cfg.queryTimeout / 3
	}
	if udpTimeout < 400*time.Millisecond && cfg.queryTimeout >= 400*time.Millisecond {
		udpTimeout = 400 * time.Millisecond
	}

	attemptCtx, attemptCancel := context.WithTimeout(budgetCtx, udpTimeout)
	resp, lastErr := h.queryViaProxyVerifyID(attemptCtx, queryWire, host, port, udpTimeout)
	attemptCancel()
	if lastErr == nil {
		return resp, nil
	}

	// If caller context or budget was canceled (e.g. domestic DNS hedge won the race), stop immediately.
	if budgetCtx.Err() != nil {
		return nil, budgetCtx.Err()
	}

	// 2. Fallback to TCP via proxy if UDP failed or timed out (e.g. WebSocket / CDN nodes without UDP support)
	if h.upstreamMgr != nil && ctx.Err() == nil {
		tcpTimeout := 4000 * time.Millisecond
		if d, ok := budgetCtx.Deadline(); ok {
			remaining := time.Until(d)
			if remaining > 0 && remaining < tcpTimeout {
				tcpTimeout = remaining
			}
		}
		if tcpTimeout > 300*time.Millisecond {
			tcpCtx, tcpCancel := context.WithTimeout(ctx, tcpTimeout)
			if resp, tcpErr := h.queryViaProxyTCP(tcpCtx, queryWire, host, port, tcpTimeout); tcpErr == nil {
				tcpCancel()
				return resp, nil
			} else {
				lastErr = tcpErr
			}
			tcpCancel()
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("DNS query failed")
	}
	return nil, lastErr
}

func (h *Handler) queryViaProxyTCP(ctx context.Context, queryWire []byte, dnsHost string, dnsPort int, timeout time.Duration) ([]byte, error) {
	if h.upstreamMgr == nil {
		return nil, fmt.Errorf("no upstream manager")
	}
	ll := trace.Log(ctx)
	ll.Debug("querying DNS via proxy TCP fallback", "dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort))

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, _ := h.upstreamMgr.Connect(dialCtx, dnsHost, dnsPort, "", nil)
	if conn == nil {
		return nil, fmt.Errorf("proxy TCP connect failed")
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := make([]byte, 2+len(queryWire))
	binary.BigEndian.PutUint16(req[:2], uint16(len(queryWire)))
	copy(req[2:], queryWire)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write TCP DNS: %w", err)
	}

	var respLen uint16
	if err := binary.Read(conn, binary.BigEndian, &respLen); err != nil {
		return nil, fmt.Errorf("read TCP DNS len: %w", err)
	}

	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("read TCP DNS payload: %w", err)
	}

	if len(resp) < 2 || resp[0] != queryWire[0] || resp[1] != queryWire[1] {
		return nil, fmt.Errorf("DNS transaction ID mismatch")
	}
	return resp, nil
}

func (h *Handler) queryUDP(ctx context.Context, queryWire []byte, host string, port int) ([]byte, error) {
	cfg := h.cfg.Load()
	d := net.Dialer{Timeout: cfg.queryTimeout, Control: fwmark.Control}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(cfg.queryTimeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(queryWire); err != nil {
		return nil, err
	}

	pktPtr := relay.PacketPool.Get().(*[]byte)
	buf := *pktPtr
	n, err := conn.Read(buf)
	if err != nil {
		relay.PacketPool.Put(pktPtr)
		return nil, err
	}
	resp := make([]byte, n)
	copy(resp, buf[:n])
	relay.PacketPool.Put(pktPtr)
	return resp, nil
}

func (h *Handler) queryViaProxy(ctx context.Context, queryWire []byte, dnsHost string, dnsPort int, timeout time.Duration) ([]byte, error) {
	ll := trace.Log(ctx)
	ll.Debug("querying DNS via proxy", "dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort),
		"queryLen", len(queryWire))

	udpConn, err := h.upstreamMgr.AcquireDNSUDP(ctx, dnsHost, dnsPort)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			ll.Debug("foreign DNS UDP query canceled", "dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort))
		} else {
			ll.Warn("UDP ASSOCIATE failed for DNS", "dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort), "error", err)
		}
		return nil, fmt.Errorf("UDP ASSOCIATE failed: %w", err)
	}

	success := false
	defer func() {
		if success {
			h.upstreamMgr.ReleaseDNSUDP(udpConn)
		} else {
			h.upstreamMgr.DiscardDNSUDP(udpConn)
		}
	}()

	ll.Debug("UDP ASSOCIATE established for DNS",
		"dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort),
		"localAddr", udpConn.LocalAddr())

	atyp, addr := encodeSOCKS5Addr(dnsHost)
	header := make([]byte, 4)
	binary.BigEndian.PutUint16(header[0:2], 0)
	header[2] = 0
	header[3] = atyp
	header = append(header, addr...)
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(dnsPort))
	header = append(header, portBuf...)

	packet := append(header, queryWire...)
	ll.Debug("sending DNS query through proxy UDP",
		"dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort),
		"totalPacketLen", len(packet), "headerLen", len(header), "payloadLen", len(queryWire))

	deadline := time.Now().Add(timeout)
	udpConn.SetDeadline(deadline)
	writeStart := time.Now()
	if _, err := udpConn.Write(packet); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			ll.Debug("write DNS query to proxy UDP canceled")
		} else {
			ll.Warn("failed to write DNS query to proxy UDP", "error", err)
		}
		if h.upstreamMgr != nil {
			h.upstreamMgr.ReportDNSUDPError(udpConn, err)
		}
		return nil, err
	}
	ll.Debug("DNS query written to proxy UDP", "writeLatency", time.Since(writeStart))

	pktPtr := relay.PacketPool.Get().(*[]byte)
	buf := *pktPtr
	readStart := time.Now()
	n, err := udpConn.Read(buf)
	readLatency := time.Since(readStart)
	relay.PacketPool.Put(pktPtr)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			ll.Debug("DNS proxy read canceled", "dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort))
		} else {
			ll.Warn("DNS proxy read error",
				"dns", fmt.Sprintf("%s:%d", dnsHost, dnsPort),
				"error", err,
				"timeout", timeout,
				"readWait", readLatency)
		}
		if h.upstreamMgr != nil {
			h.upstreamMgr.ReportDNSUDPError(udpConn, err)
		}
		return nil, fmt.Errorf("DNS proxy read error: %w", err)
	}
	if h.upstreamMgr != nil {
		h.upstreamMgr.ReportDNSUDPSuccess(udpConn, readLatency)
	}
	ll.Debug("DNS response received from proxy",
		"responseLen", n, "readLatency", readLatency)

	data := make([]byte, n)
	copy(data, buf[:n])
	if len(data) < 4 {
		ll.Error("UDP response too short from proxy", "len", len(data))
		return nil, fmt.Errorf("UDP response too short")
	}
	respAtyp := data[3]
	ll.Debug("proxy UDP response header",
		"atyp", respAtyp, "totalLen", len(data))
	var payloadOffset int
	switch respAtyp {
	case 0x01:
		payloadOffset = 4 + 4 + 2
		ll.Debug("proxy response IPv4", "ip", net.IP(data[4:8]).String(),
			"port", binary.BigEndian.Uint16(data[8:10]))
	case 0x03:
		if len(data) < 5 {
			return nil, fmt.Errorf("UDP response too short for domain")
		}
		domainLen := int(data[4])
		payloadOffset = 4 + 1 + domainLen + 2
		domain := string(data[5 : 5+domainLen])
		ll.Debug("proxy response domain", "domain", domain,
			"port", binary.BigEndian.Uint16(data[5+domainLen:5+domainLen+2]))
	case 0x04:
		payloadOffset = 4 + 16 + 2
		ll.Debug("proxy response IPv6", "ip", net.IP(data[4:20]).String(),
			"port", binary.BigEndian.Uint16(data[20:22]))
	default:
		ll.Warn("unknown response address type", "atyp", respAtyp)
		payloadOffset = 4
	}
	if payloadOffset >= len(data) {
		return nil, fmt.Errorf("UDP response payload offset out of range: offset=%d len=%d", payloadOffset, len(data))
	}
	dnsPayload := data[payloadOffset:]
	ll.Debug("DNS payload extracted from proxy response", "payloadLen", len(dnsPayload))

	success = true
	return dnsPayload, nil
}

// isDNSClean 判定响应是否"干净"(无污染/无公网 IP 绕过国内)。在 DNS 查询流内被调时必须
// 传绑了 flow 的 logger(调用方 handleQuery 的 fll / 216 行),否则污染判定日志会掉号;
// 无 ctx 场景(公开 IsDNSClean / 测试)传 slog.Default 与原行为一致。
func (h *Handler) isDNSClean(ll *slog.Logger, wire []byte) bool {
	if h.chnroute.IsEmpty() {
		ll.Debug("ChnRoute not loaded, skipping DNS pollution check")
		return true
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return false
	}
	for _, rr := range msg.Answer {
		switch rr.Header().Rrtype {
		case dns.TypeA, dns.TypeAAAA:
			ip := extractIPAddr(rr)
			if ip != nil && !h.chnroute.Contains(ip) {
				ll.Debug("polluted DNS response found foreign IP", "ip", ip)
				return false
			}
		}
	}
	return true
}

// extractIPAddr returns the address carried by an A/AAAA record, or nil for any
// other record type. It hands back the net.IP itself rather than a formatted
// string: every caller (chnroute containment / LAN filtering) wants the address,
// so going through String() and back costs a pointless allocation per answer
// record on every DNS response.
// It reads the record's field directly, so the returned slice aliases the parsed
// message and must not be mutated.
func extractIPAddr(rr dns.RR) net.IP {
	switch r := rr.(type) {
	case *dns.A:
		return r.A
	case *dns.AAAA:
		return r.AAAA
	}
	return nil
}

// staticRecordTTL is the TTL for answers synthesized from static records.
const staticRecordTTL = 60

// buildStaticResponse builds an authoritative answer for a static-record hit. The
// record type follows the query type: TypeA → A records (IPv4 entries), TypeAAAA →
// AAAA records (IPv6 entries), TypeANY → both families, and any other type yields
// an empty NOERROR answer (NODATA) so the client can fall back to another query.
func buildStaticResponse(msg *dns.Msg, ips []net.IP, filterAAAA bool) ([]byte, bool) {
	qtype := msg.Question[0].Qtype
	resp := msg.SetReply(msg)
	resp.Authoritative = true
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && (qtype == dns.TypeA || qtype == dns.TypeANY) {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: staticRecordTTL},
				A:   v4,
			})
		} else if v4 == nil && !filterAAAA && (qtype == dns.TypeAAAA || qtype == dns.TypeANY) {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: staticRecordTTL},
				AAAA: ip,
			})
		}
	}
	wire, err := resp.Pack()
	if err != nil {
		return nil, false
	}
	return wire, true
}

// SetStaticRecords replaces the static-record lookup table atomically. The caller
// must build a fresh map per update (never mutate one in place) so concurrent
// readers always see a complete snapshot.
func (h *Handler) SetStaticRecords(m map[string][]net.IP) {
	h.staticRecords.Store(&m)
}

// StaticRecordAnswer serves a static-record answer for the given raw DNS query,
// returning (wire, true) on a hit. The UDP relay path calls this first so static
// records are honored ahead of its own blocked-domain/cache shortcut.
func (h *Handler) StaticRecordAnswer(queryWire []byte) ([]byte, bool) {
	m := h.staticRecords.Load()
	if m == nil || len(*m) == 0 {
		return nil, false
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(queryWire); err != nil {
		return nil, false
	}
	if len(msg.Question) == 0 {
		return nil, false
	}
	filterAAAA := h.FilterAAAA()
	if filterAAAA && msg.Question[0].Qtype == dns.TypeAAAA {
		return buildNODATAResponse(msg), true
	}
	qname := strings.ToLower(strings.TrimSuffix(msg.Question[0].Name, "."))
	ips, ok := (*m)[qname]
	if !ok || len(ips) == 0 {
		return nil, false
	}
	return buildStaticResponse(msg, ips, filterAAAA)
}

func buildNODATAResponse(msg *dns.Msg) []byte {
	resp := new(dns.Msg)
	resp.SetReply(msg)
	resp.Answer = nil
	resp.Ns = nil
	resp.Extra = nil
	resp.Rcode = dns.RcodeSuccess
	resp.Authoritative = false
	resp.RecursionAvailable = true
	wire, err := resp.Pack()
	if err != nil {
		return nil
	}
	return wire
}

// isCacheableResponse reports whether an upstream DNS response is safe to
// cache. Only successful (NOERROR) answers are cached: SERVFAIL, REFUSED,
// FORMERR and NXDOMAIN must not be pinned for the configured cache TTL (which
// can be 24h), otherwise one transient upstream failure poisons the cache.
func isCacheableResponse(wire []byte) bool {
	if len(wire) < 12 {
		return false
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return false
	}
	return msg.Rcode == dns.RcodeSuccess
}

// dnsRcode returns the response code of a wire-format DNS message for logging,
// or -1 when the header is too short to carry one.
func dnsRcode(wire []byte) int {
	if len(wire) < 4 {
		return -1
	}
	return int(wire[3] & 0x0f)
}

// sanitizeResponse strips AAAA records (when filterAAAA is enabled) and unrequested Bogon/LAN
// addresses (RFC 1122 0.0.0.0/8, RFC 1918 private, loopback, etc.) from public DNS answers.
// When all answers are stripped, it returns a standard empty NODATA (NOERROR, 0 answer) response.
func sanitizeResponse(wire []byte, filterAAAA bool, filterLAN bool) []byte {
	if len(wire) == 0 || (!filterAAAA && !filterLAN) {
		return wire
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return wire
	}
	if len(msg.Answer) == 0 {
		return wire
	}

	needsFilter := false
	for _, rr := range msg.Answer {
		if filterAAAA && rr.Header().Rrtype == dns.TypeAAAA {
			needsFilter = true
			break
		}
		if filterLAN && (rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA) {
			if ip := extractIPAddr(rr); ip != nil && netutil.IsLANIP(ip) {
				needsFilter = true
				break
			}
		}
	}
	if !needsFilter {
		return wire
	}

	filtered := make([]dns.RR, 0, len(msg.Answer))
	for _, rr := range msg.Answer {
		if filterAAAA && rr.Header().Rrtype == dns.TypeAAAA {
			continue
		}
		if filterLAN && (rr.Header().Rrtype == dns.TypeA || rr.Header().Rrtype == dns.TypeAAAA) {
			if ip := extractIPAddr(rr); ip != nil && netutil.IsLANIP(ip) {
				continue
			}
		}
		filtered = append(filtered, rr)
	}

	if len(filtered) == 0 {
		return buildNODATAResponse(msg)
	}

	msg.Answer = filtered
	newWire, err := msg.Pack()
	if err != nil {
		return wire
	}
	return newWire
}

// buildSERVFAIL packs a ServerFailure response for the given query, so a failed
// foreign-DNS lookup surfaces as a real DNS error the client can act on (e.g.
// fall back to its own secondary resolver) instead of a silent timeout. On an
// unpack/pack failure it returns the original wire unchanged.
func (h *Handler) buildSERVFAIL(queryWire []byte) []byte {
	msg := new(dns.Msg)
	if err := msg.Unpack(queryWire); err != nil {
		return queryWire
	}
	resp := msg.SetReply(msg)
	resp.Rcode = dns.RcodeServerFailure
	wire, err := resp.Pack()
	if err != nil {
		return queryWire
	}
	return wire
}

func (h *Handler) buildFakeResponse(queryWire []byte) []byte {
	cfg := h.cfg.Load()
	msg := new(dns.Msg)
	if err := msg.Unpack(queryWire); err != nil {
		return queryWire
	}
	resp := msg.SetReply(msg)
	for _, q := range msg.Question {
		switch q.Qtype {
		case dns.TypeAAAA:
			rr := &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				AAAA: net.ParseIP(cfg.blockedIP6),
			}
			resp.Answer = append(resp.Answer, rr)
		default:
			rr := &dns.A{
				Hdr: dns.RR_Header{
					Name:   q.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    60,
				},
				A: net.ParseIP(cfg.blockedIP),
			}
			resp.Answer = append(resp.Answer, rr)
		}
	}
	wire, err := resp.Pack()
	if err != nil {
		return queryWire
	}
	return wire
}

// isDNSCleanAndPrefer parses the domestic DNS response only once: it first performs the
// pollution check, and if not polluted and IP preference is enabled, filters further.
// Returns (output wire, whether the preference cache was hit, whether it is clean).
func (h *Handler) isDNSCleanAndPrefer(ctx context.Context, wire []byte, qname string) (out []byte, preferCached, clean bool) {
	ll := trace.Log(ctx)
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return wire, false, false
	}

	if h.chnroute.IsEmpty() {
		ll.Debug("ChnRoute not loaded, skipping DNS pollution check")
	} else {
		for _, rr := range msg.Answer {
			switch rr.Header().Rrtype {
			case dns.TypeA, dns.TypeAAAA:
				ip := extractIPAddr(rr)
				if ip != nil && !h.chnroute.Contains(ip) {
					ll.Debug("polluted DNS response found foreign IP", "ip", ip)
					return wire, false, false
				}
			}
		}
	}

	cfg := h.cfg.Load()
	if cfg.preference == nil || !cfg.preference.enabled {
		return wire, false, true
	}

	preferred, cached := h.filterIPPreference(ctx, cfg.preference, msg, wire, qname)
	return preferred, cached, true
}

// filterIPPreference selects the fastest IP from the parsed response and repacks it (called when IP preference is enabled).
func (h *Handler) filterIPPreference(ctx context.Context, pref *Preference, msg *dns.Msg, origWire []byte, qname string) ([]byte, bool) {
	// 探测回链经 Preference 自带 ctx(不带 flow 的独立探测/测试路径退回全局日志)。
	ll := trace.Log(ctx)
	var aIPs []string
	var aaaaIPs []string
	var otherAnswers []dns.RR

	for _, rr := range msg.Answer {
		switch r := rr.(type) {
		case *dns.A:
			aIPs = append(aIPs, r.A.String())
		case *dns.AAAA:
			aaaaIPs = append(aaaaIPs, r.AAAA.String())
		default:
			otherAnswers = append(otherAnswers, rr)
		}
	}

	bestA := ""
	if len(aIPs) > 1 {
		bestA = pref.PreferIPs(ctx, aIPs)
	} else if len(aIPs) == 1 {
		bestA = aIPs[0]
	}

	bestAAAA := ""
	if len(aaaaIPs) > 1 {
		bestAAAA = pref.PreferIPs(ctx, aaaaIPs)
	} else if len(aaaaIPs) == 1 {
		bestAAAA = aaaaIPs[0]
	}

	hasABest := bestA != ""
	hasAAAABest := bestAAAA != ""

	if hasABest || hasAAAABest {

		var newAnswers []dns.RR
		for _, rr := range msg.Answer {
			switch r := rr.(type) {
			case *dns.A:
				if r.A.String() == bestA {
					newAnswers = append(newAnswers, rr)
				}
			case *dns.AAAA:
				if r.AAAA.String() == bestAAAA {
					newAnswers = append(newAnswers, rr)
				}
			default:
				newAnswers = append(newAnswers, rr)
			}
		}
		msg.Answer = newAnswers

		wire, err := msg.Pack()
		if err != nil {
			return origWire, false
		}
		ll.Debug("DNS response filtered by IP preference",
			"qname", qname, "bestA", bestA, "bestAAAA", bestAAAA)
		return wire, true
	}

	if len(aIPs)+len(aaaaIPs) > 0 {
		ll.Warn("DNS IP preference probes all failed, returning original uncached",
			"qname", qname, "aCount", len(aIPs), "aaaaCount", len(aaaaIPs))
	}
	return origWire, false
}

// applyIPPreference selects the fastest IP and returns a repacked response; returns the original
// unchanged when preference is disabled. The hot path reuses the shared logic via
// isDNSCleanAndPrefer (avoiding a second Unpack); this is kept for tests / standalone calls.
func (h *Handler) applyIPPreference(ctx context.Context, responseWire []byte, qname string) ([]byte, bool) {
	cfg := h.cfg.Load()
	if cfg.preference == nil || !cfg.preference.enabled {
		return responseWire, false
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(responseWire); err != nil {
		return responseWire, false
	}
	return h.filterIPPreference(ctx, cfg.preference, msg, responseWire, qname)
}

func (h *Handler) BuildFakeResponse(queryWire []byte) []byte {
	return h.buildFakeResponse(queryWire)
}

func (h *Handler) Close() {
	if h.cache != nil {
		h.cache.Close()
	}
	if h.directCache != nil {
		h.directCache.Close()
	}
}

func (h *Handler) CacheGet(qname string, qtype uint16) []byte {
	return h.cache.Get(qname, qtype)
}

func (h *Handler) CacheSet(qname string, qtype uint16, wire []byte, ttl time.Duration) {
	h.cache.Set(qname, qtype, wire, ttl)
}

func (h *Handler) CacheLen() int {
	return h.cache.Len()
}

func (h *Handler) CacheClear() {
	if h.cache != nil {
		h.cache.Clear()
	}
	if h.directCache != nil {
		h.directCache.Clear()
	}
}

func (h *Handler) CacheRemove(qname string, qtype uint16) {
	h.cache.Remove(qname, qtype)
}

func (h *Handler) CacheEntries() []CacheEntryInfo {
	return h.cache.Entries()
}

func (h *Handler) DumpCache() []SavedDNSEntry {
	if h == nil || h.cache == nil {
		return nil
	}
	return h.cache.DumpEntries()
}

func (h *Handler) ImportCache(entries []SavedDNSEntry) {
	if h == nil || h.cache == nil || len(entries) == 0 {
		return
	}
	h.cache.ImportEntries(entries)
}

func (h *Handler) QueryUDP(ctx context.Context, queryWire []byte, host string, port int) ([]byte, error) {
	return h.queryUDP(ctx, queryWire, host, port)
}

func (h *Handler) IsDNSClean(wire []byte) bool {
	return h.isDNSClean(slog.Default(), wire)
}

func encodeSOCKS5Addr(host string) (byte, []byte) {
	ip := net.ParseIP(host)
	if ip == nil {
		domain := []byte(host)
		buf := make([]byte, 1+len(domain))
		buf[0] = byte(len(domain))
		copy(buf[1:], domain)
		return 0x03, buf
	}
	if ip4 := ip.To4(); ip4 != nil {
		return 0x01, ip4
	}
	return 0x04, ip.To16()
}
