package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"smartproxy/internal/chnroute"
)

// startFixedRcodeDNSServer answers every query with the given rcode.
func startFixedRcodeDNSServer(t *testing.T, rcode int, queries *atomic.Int32) *net.UDPAddr {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen DNS server: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			queries.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Rcode = rcode
			wire, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = srv.WriteToUDP(wire, addr)
		}
	}()
	return srv.LocalAddr().(*net.UDPAddr)
}

// Upstream error responses (SERVFAIL/REFUSED/NXDOMAIN) must never be pinned in
// the DNS cache for the cache TTL: with dns.cache.ttl=86400 one transient
// failure would poison the name for a day. Only NOERROR is cacheable.
func TestHandleDNS_DoesNotCacheErrorResponses(t *testing.T) {
	cases := []struct {
		name      string
		rcode     int
		cacheable bool
	}{
		{"SERVFAIL", dns.RcodeServerFailure, false},
		{"REFUSED", dns.RcodeRefused, false},
		{"NXDOMAIN", dns.RcodeNameError, false},
		{"NOERROR", dns.RcodeSuccess, true},
	}

	for _, allowProxy := range []bool{false, true} {
		for _, tc := range cases {
			name := tc.name
			if allowProxy {
				name += "_privatePath"
			} else {
				name += "_directPath"
			}
			t.Run(name, func(t *testing.T) {
				var queries atomic.Int32
				srvAddr := startFixedRcodeDNSServer(t, tc.rcode, &queries)

				cn := chnroute.New()
				h := NewHandler(100, 86400, "", "", cn, nil, 1, "0.0.0.0", "::", false, PreferNone, nil, true)
				defer h.Close()

				query := buildTestDNSQuery("rcode-cache-test.example", dns.TypeA)
				for i := 0; i < 2; i++ {
					resp := h.HandleDNS(context.Background(), query, "127.0.0.1", srvAddr.Port, nil, allowProxy)
					if resp == nil {
						t.Fatalf("query %d: nil response", i)
					}
					msg := new(dns.Msg)
					if err := msg.Unpack(resp); err != nil {
						t.Fatalf("query %d: unpack: %v", i, err)
					}
					if msg.Rcode != tc.rcode {
						t.Fatalf("query %d: rcode=%d want %d", i, msg.Rcode, tc.rcode)
					}
				}

				wantQueries := int32(2)
				if tc.cacheable {
					wantQueries = 1
				}
				if got := queries.Load(); got != wantQueries {
					t.Fatalf("upstream queried %d times, want %d", got, wantQueries)
				}

				respCache := h.cache
				if !allowProxy {
					respCache = h.directCache
				}
				cached := respCache.Get("rcode-cache-test.example", dns.TypeA)
				if tc.cacheable && cached == nil {
					t.Fatal("NOERROR response was not cached")
				}
				if !tc.cacheable && cached != nil {
					t.Fatalf("rcode %d response was cached despite being non-cacheable", tc.rcode)
				}
			})
		}
	}
}
