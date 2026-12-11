package admin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"

	"smartproxy/internal/adblock"
	"smartproxy/internal/chnroute"
	"smartproxy/internal/config"
	"smartproxy/internal/dns"
	"smartproxy/internal/logbuf"
	"smartproxy/internal/route"
	"smartproxy/internal/subscription"
	"smartproxy/internal/upstream"
)

func tempSocket(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "admin.sock")
}
func newTestServer(t *testing.T) *Server {
	t.Helper()
	ct := chnroute.New()
	ct.InsertBatch([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("2001:db8::/32"),
	})
	mgr := newTestManager(t)
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		ct, mgr, 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(ct, mgr, false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New(tempSocket(t), rt, mgr, dh, ct)
	return s
}
func newTestManager(t *testing.T) *upstream.Manager {
	t.Helper()
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	deadAddr := deadLn.Addr().String()
	deadLn.Close()

	cfg := upstream.UpstreamConfig{
		Strategy: "failover",
		Proxies: []upstream.ProxyEntry{
			{Alias: "ss-local", URL: "socks5://" + deadAddr},
		},
	}
	m, err := upstream.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	return m
}
func httpGet(sock, path string) (*http.Response, error) {
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
		Timeout: 5 * time.Second,
	}
	return c.Get("http://unix" + path)
}
func httpPost(sock, path string) (*http.Response, error) {
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
		Timeout: 5 * time.Second,
	}
	return c.Post("http://unix"+path, "application/json", nil)
}
func startServer(t *testing.T, s *Server) {
	t.Helper()
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)
	// Wait for socket to appear
	for i := 0; i < 20; i++ {
		if _, err := os.Stat(s.sockPath); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("socket did not appear")
}
func TestAdmin_Stats(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpGet(s.sockPath, "/stats")
	if err != nil {
		t.Fatalf("GET /stats failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var data StatsResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		t.Fatalf("json decode failed: %v", err)
	}
	if data.TCP.ActiveConns != 0 {
		t.Error("expected 0 tcp connections")
	}
	if data.Process.Goroutines <= 0 {
		t.Error("expected goroutines > 0")
	}
	if data.Process.CPUPercent < 0 {
		t.Error("expected cpu_percent >= 0")
	}
	if data.Process.Uptime == "" {
		t.Error("expected non-empty uptime")
	}
}
func TestAdmin_Route(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpGet(s.sockPath, "/route")
	if err != nil {
		t.Fatalf("GET /route failed: %v", err)
	}
	defer resp.Body.Close()
	var data map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&data)
	if data["v4"].(float64) != 2 {
		t.Errorf("expected 2 v4 entries, got %v", data["v4"])
	}
	if data["v6"].(float64) != 1 {
		t.Errorf("expected 1 v6 entries, got %v", data["v6"])
	}
	if data["loaded"].(bool) != true {
		t.Error("expected loaded=true")
	}
}
func TestAdmin_Health(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpGet(s.sockPath, "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	defer resp.Body.Close()
	var data map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&data)
	proxies, ok := data["proxies"].([]interface{})
	if !ok || len(proxies) == 0 {
		t.Fatal("expected non-empty proxies array")
	}
	first := proxies[0].(map[string]interface{})
	if first["alias"] != "ss-local" {
		t.Errorf("expected alias ss-local, got %v", first["alias"])
	}
	if first["strategy"] != nil {
		t.Error("strategy should not be inside proxy")
	}
	strat, _ := data["strategy"].(string)
	if strat != "failover" {
		t.Errorf("expected strategy failover, got %s", strat)
	}
	if data["allow_ipv4"] != true {
		t.Errorf("expected allow_ipv4=true, got %v", data["allow_ipv4"])
	}
	if data["allow_ipv6"] != true {
		t.Errorf("expected allow_ipv6=true, got %v", data["allow_ipv6"])
	}
}
func TestAdmin_Blacklist(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpGet(s.sockPath, "/blacklist")
	if err != nil {
		t.Fatalf("GET /blacklist failed: %v", err)
	}
	defer resp.Body.Close()
	var entries []BlacklistEntry
	json.NewDecoder(resp.Body).Decode(&entries)
	if len(entries) != 0 {
		t.Errorf("expected empty blacklist, got %d items", len(entries))
	}
}
func TestAdmin_Cache(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpGet(s.sockPath, "/cache")
	if err != nil {
		t.Fatalf("GET /cache failed: %v", err)
	}
	defer resp.Body.Close()
	var data map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&data)
	if data["entries"].(float64) != 0 {
		t.Errorf("expected 0 cache entries, got %v", data["entries"])
	}
}
func TestAdmin_CacheFlush(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/cache/flush")
	if err != nil {
		t.Fatalf("POST /cache/flush failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}
func TestAdmin_CachePinStaticRecord(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	// Seed a cache entry so the pin endpoint has something to supersede.
	m := new(mdns.Msg)
	m.SetQuestion("example.com.", mdns.TypeA)
	m.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.2.3.4"),
	}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		chnroute.New(), newTestManager(t), 3, "0.0.0.0", "::", false, "", nil, true)
	dh.CacheSet("example.com", mdns.TypeA, wire, time.Minute)
	rt := route.New(chnroute.New(), newTestManager(t), false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New(tempSocket(t), rt, newTestManager(t), dh, chnroute.New())
	s.SetConfigSrc(func() *config.Config { return cfg })
	s.SetConfigPath(cfgPath)
	s.SetReloadConfig(func() {}) // availability check only; real reload is fsnotify-owned
	startServer(t, s)

	post := func(qname string, qtype uint16, ip interface{}) (*http.Response, error) {
		c := &http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", s.sockPath)
		}}, Timeout: 5 * time.Second}
		body, _ := json.Marshal(map[string]interface{}{"qname": qname, "qtype": qtype, "ip": ip})
		return c.Post("http://unix/cache", "application/json", bytes.NewReader(body))
	}

	// Valid A pin → config written + cache entry removed.
	resp, err := post("example.com", mdns.TypeA, "5.6.7.8")
	if err != nil {
		t.Fatalf("POST /cache failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}
	resp.Body.Close()
	if dh.CacheLen() != 0 {
		t.Errorf("expected cache entry removed, still %d entries", dh.CacheLen())
	}
	disk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("config not written: %v", err)
	}
	var got config.Config
	if err := json.Unmarshal(disk, &got); err != nil {
		t.Fatalf("written config invalid: %v", err)
	}
	if len(got.DNS.StaticRecords) != 1 || got.DNS.StaticRecords[0].Host != "example.com" ||
		len(got.DNS.StaticRecords[0].IP) != 1 || got.DNS.StaticRecords[0].IP[0] != "5.6.7.8" {
		t.Fatalf("static record not written correctly: %+v", got.DNS.StaticRecords)
	}

	// Family mismatch → 400, config untouched.
	if err := os.WriteFile(cfgPath, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	resp, err = post("example.com", mdns.TypeA, "::1")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("A record with IPv6 should be 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Unsupported type → 400.
	resp, err = post("example.com", mdns.TypeTXT, "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("TXT pin should be 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Multiple IPs → all written; response echoes the array.
	if err := os.WriteFile(cfgPath, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	resp, err = post("example.com", mdns.TypeA, []string{"9.9.9.9", "8.8.4.4"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("expected 200 for multi-IP pin, got %d: %s", resp.StatusCode, body)
	}
	var multiResp struct {
		Host string   `json:"host"`
		IP   []string `json:"ip"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&multiResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if multiResp.Host != "example.com" || len(multiResp.IP) != 2 ||
		multiResp.IP[0] != "9.9.9.9" || multiResp.IP[1] != "8.8.4.4" {
		t.Errorf("response did not echo both IPs: %+v", multiResp)
	}
	disk, err = os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("config not written: %v", err)
	}
	var got2 config.Config
	if err := json.Unmarshal(disk, &got2); err != nil {
		t.Fatalf("written config invalid: %v", err)
	}
	if len(got2.DNS.StaticRecords) != 1 || len(got2.DNS.StaticRecords[0].IP) != 2 {
		t.Fatalf("multi-IP static record not written correctly: %+v", got2.DNS.StaticRecords)
	}
	// Mixed family in one A pin → 400, nothing written.
	resp, err = post("example.com", mdns.TypeA, []string{"1.2.3.4", "::1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("A pin mixing IPv6 should be 400, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestAdmin_DNSStatic(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.DNS.StaticRecords = []config.StaticRecord{{Host: "smartproxy.lan", IP: config.IPList{"192.168.1.1"}}}
	if err := os.WriteFile(cfgPath, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		chnroute.New(), newTestManager(t), 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(chnroute.New(), newTestManager(t), false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New(tempSocket(t), rt, newTestManager(t), dh, chnroute.New())
	s.SetConfigSrc(func() *config.Config { return cfg })
	s.SetConfigPath(cfgPath)
	s.SetReloadConfig(func() {})
	// In production the config file watcher reloads configSrc after each write;
	// simulate that here so subsequent mutations build on the persisted state.
	reload := func() {
		b, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var c config.Config
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		cfg = &c
	}
	startServer(t, s)

	do := func(method, path string, body []byte) (*http.Response, []byte) {
		t.Helper()
		c := &http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", s.sockPath)
		}}, Timeout: 5 * time.Second}
		var req *http.Request
		var err error
		if body != nil {
			req, err = http.NewRequest(method, "http://unix"+path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req, err = http.NewRequest(method, "http://unix"+path, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// GET returns the seed record.
	resp, b := do("GET", "/dns/static", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET: expected 200, got %d: %s", resp.StatusCode, b)
	}
	var list []config.StaticRecord
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("GET: bad json: %v", err)
	}
	if len(list) != 1 || list[0].Host != "smartproxy.lan" || list[0].IP[0] != "192.168.1.1" {
		t.Fatalf("GET: unexpected list %+v", list)
	}

	// POST adds a second family to the same host.
	body := []byte(`{"host":"SmartProxy.LAN.","ip":["::1"]}`)
	resp, b = do("POST", "/dns/static", body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST: expected 200, got %d: %s", resp.StatusCode, b)
	}
	var upd struct {
		Records []config.StaticRecord `json:"records"`
	}
	if err := json.Unmarshal(b, &upd); err != nil {
		t.Fatalf("POST: bad json: %v", err)
	}
	if len(upd.Records) != 1 || len(upd.Records[0].IP) != 2 {
		t.Fatalf("POST: expected merged v4+v6, got %+v", upd.Records)
	}
	disk, _ := os.ReadFile(cfgPath)
	var onDisk config.Config
	if err := json.Unmarshal(disk, &onDisk); err != nil {
		t.Fatalf("config on disk invalid: %v", err)
	}
	if len(onDisk.DNS.StaticRecords) != 1 || len(onDisk.DNS.StaticRecords[0].IP) != 2 {
		t.Fatalf("config not persisted: %+v", onDisk.DNS.StaticRecords)
	}
	reload()

	// DELETE a single IP → v6 left.
	resp, b = do("DELETE", "/dns/static?host=smartproxy.lan&ip=192.168.1.1", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE ip: expected 200, got %d: %s", resp.StatusCode, b)
	}
	if err := json.Unmarshal(b, &upd); err != nil {
		t.Fatalf("DELETE ip: bad json: %v", err)
	}
	if len(upd.Records) != 1 || len(upd.Records[0].IP) != 1 || upd.Records[0].IP[0] != "::1" {
		t.Fatalf("DELETE ip: expected ::1 left, got %+v", upd.Records)
	}
	reload()

	// DELETE whole host → empty list.
	resp, b = do("DELETE", "/dns/static?host=smartproxy.lan", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE host: expected 200, got %d: %s", resp.StatusCode, b)
	}
	if err := json.Unmarshal(b, &upd); err != nil {
		t.Fatalf("DELETE host: bad json: %v", err)
	}
	if len(upd.Records) != 0 {
		t.Fatalf("DELETE host: expected empty, got %+v", upd.Records)
	}

	// Bad IP → 400, empty host → 400.
	resp, _ = do("POST", "/dns/static", []byte(`{"host":"x.lan","ip":"not-an-ip"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST bad ip: expected 400, got %d", resp.StatusCode)
	}
	resp, _ = do("POST", "/dns/static", []byte(`{"host":"  ","ip":"1.2.3.4"}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST empty host: expected 400, got %d", resp.StatusCode)
	}
}

func TestAdmin_DNSStaticEdit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.DNS.StaticRecords = []config.StaticRecord{{Host: "smartproxy.lan", IP: config.IPList{"192.168.1.1", "::1"}}}
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		chnroute.New(), newTestManager(t), 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(chnroute.New(), newTestManager(t), false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New(tempSocket(t), rt, newTestManager(t), dh, chnroute.New())
	s.SetConfigSrc(func() *config.Config { return cfg })
	s.SetConfigPath(cfgPath)
	s.SetReloadConfig(func() {})
	reload := func() {
		b, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var c config.Config
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		cfg = &c
	}
	startServer(t, s)
	do := func(method, path string, body []byte) (*http.Response, []byte) {
		t.Helper()
		c := &http.Client{Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", s.sockPath)
		}}, Timeout: 5 * time.Second}
		req, err := http.NewRequest(method, "http://unix"+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	// Edit: replace the address list wholesale (drops ::1, sets new v4).
	resp, b := do("PUT", "/dns/static", []byte(`{"old_host":"smartproxy.lan","host":"smartproxy.lan","ip":["5.6.7.8"]}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: expected 200, got %d: %s", resp.StatusCode, b)
	}
	var upd struct {
		Records []config.StaticRecord `json:"records"`
	}
	if err := json.Unmarshal(b, &upd); err != nil {
		t.Fatalf("PUT: bad json: %v", err)
	}
	if len(upd.Records) != 1 || len(upd.Records[0].IP) != 1 || upd.Records[0].IP[0] != "5.6.7.8" {
		t.Fatalf("PUT: expected single 5.6.7.8, got %+v", upd.Records)
	}
	reload()

	// Edit rename: old host removed, new host carries the list.
	resp, b = do("PUT", "/dns/static", []byte(`{"old_host":"smartproxy.lan","host":"panel.lan","ip":["127.0.0.1","::1"]}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rename: expected 200, got %d: %s", resp.StatusCode, b)
	}
	if err := json.Unmarshal(b, &upd); err != nil {
		t.Fatalf("PUT rename: bad json: %v", err)
	}
	if len(upd.Records) != 1 || upd.Records[0].Host != "panel.lan" ||
		len(upd.Records[0].IP) != 2 || upd.Records[0].IP[1] != "::1" {
		t.Fatalf("PUT rename: unexpected %+v", upd.Records)
	}
	disk, _ := os.ReadFile(cfgPath)
	var onDisk config.Config
	if err := json.Unmarshal(disk, &onDisk); err != nil {
		t.Fatalf("config on disk invalid: %v", err)
	}
	if len(onDisk.DNS.StaticRecords) != 1 || onDisk.DNS.StaticRecords[0].Host != "panel.lan" {
		t.Fatalf("config not persisted: %+v", onDisk.DNS.StaticRecords)
	}

	// Missing old_host / empty host / bad ip → 400.
	resp, _ = do("PUT", "/dns/static", []byte(`{"host":"x.lan","ip":["1.2.3.4"]}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT missing old_host: expected 400, got %d", resp.StatusCode)
	}
	resp, _ = do("PUT", "/dns/static", []byte(`{"old_host":"panel.lan","host":"  ","ip":["1.2.3.4"]}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT empty host: expected 400, got %d", resp.StatusCode)
	}
	resp, _ = do("PUT", "/dns/static", []byte(`{"old_host":"panel.lan","host":"x.lan","ip":["oops"]}`))
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT bad ip: expected 400, got %d", resp.StatusCode)
	}
}

func TestAdmin_HealthProxyToggle(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	// Disable
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&action=disable")
	if err != nil {
		t.Fatalf("POST /health/proxy disable failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	// Verify disabled
	resp2, _ := httpGet(s.sockPath, "/health")
	var data map[string]interface{}
	json.NewDecoder(resp2.Body).Decode(&data)
	resp2.Body.Close()
	proxies := data["proxies"].([]interface{})
	first := proxies[0].(map[string]interface{})
	health := first["health"].(map[string]interface{})
	if health["available"].(bool) != false {
		t.Error("expected proxy to be unavailable after disable")
	}
	// Re-enable
	resp3, _ := httpPost(s.sockPath, "/health/proxy?alias=ss-local&action=enable")
	resp3.Body.Close()
}
func TestAdmin_HealthResetAuto(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	// Method guard: GET is not allowed.
	if resp, err := httpGet(s.sockPath, "/health/reset-auto"); err != nil {
		t.Fatalf("GET /health/reset-auto failed: %v", err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 for GET, got %d", resp.StatusCode)
		}
	}

	// All circuits are fresh/closed in the test server, so nothing is auto-open → reset:0.
	resp, err := httpPost(s.sockPath, "/health/reset-auto")
	if err != nil {
		t.Fatalf("POST /health/reset-auto failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	var data map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if data["status"] != "ok" {
		t.Errorf("expected status ok, got %v", data["status"])
	}
	if n, ok := data["reset"].(float64); !ok || n != 0 {
		t.Errorf("expected reset=0 with no auto-opened circuits, got %v", data["reset"])
	}
}
func TestAdmin_HealthProxyBadAlias(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=nonexistent&action=disable")
	if err != nil {
		t.Fatalf("POST /health/proxy failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for bad alias, got %d", resp.StatusCode)
	}
}
func TestAdmin_HealthProxyBadAction(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&action=bad")
	if err != nil {
		t.Fatalf("POST /health/proxy failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for bad action, got %d", resp.StatusCode)
	}
}
func TestAdmin_HealthProxyCircuitTCP(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit=tcp&action=disable")
	if err != nil {
		t.Fatalf("POST disable tcp failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	resp2, _ := httpGet(s.sockPath, "/health")
	var data map[string]interface{}
	json.NewDecoder(resp2.Body).Decode(&data)
	resp2.Body.Close()
	first := data["proxies"].([]interface{})[0].(map[string]interface{})
	health := first["health"].(map[string]interface{})
	udpHealth := first["udp_health"].(map[string]interface{})
	if health["available"].(bool) != false {
		t.Error("expected tcp unavailable after circuit=tcp disable")
	}
	if !health["manual"].(bool) {
		t.Error("expected tcp marked manual")
	}
	if udpHealth["available"].(bool) != true {
		t.Error("expected udp still available after circuit=tcp disable")
	}
	if udpHealth["manual"].(bool) != false {
		t.Error("expected udp not marked manual")
	}
}
func TestAdmin_HealthProxyReleaseToAuto(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit=both&action=disable")
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit=both&action=auto")
	if err != nil {
		t.Fatalf("POST auto failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for action=auto, got %d", resp.StatusCode)
	}
	resp2, _ := httpGet(s.sockPath, "/health")
	var data map[string]interface{}
	json.NewDecoder(resp2.Body).Decode(&data)
	resp2.Body.Close()
	first := data["proxies"].([]interface{})[0].(map[string]interface{})
	health := first["health"].(map[string]interface{})
	if health["manual"].(bool) {
		t.Error("expected manual flag cleared after release to auto")
	}
	// Zero trust: this node was never tested, so releasing the pin must leave the circuit
	// unavailable until a probe (or an explicit on-demand test) proves it works.
	if health["available"].(bool) {
		t.Error("an untested node must not become available just from release to auto")
	}
}
func TestAdmin_HealthProxyBadCircuit(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit=foo&action=disable")
	if err != nil {
		t.Fatalf("POST /health/proxy failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for bad circuit, got %d", resp.StatusCode)
	}
}

func TestAdmin_HealthProxyFourCircuits(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	for _, circ := range []string{"v4_tcp", "v4_udp", "v6_tcp", "v6_udp"} {
		resp, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit="+circ+"&action=disable")
		if err != nil {
			t.Fatalf("POST disable %s failed: %v", circ, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for circuit=%s disable, got %d", circ, resp.StatusCode)
		}

		respAuto, err := httpPost(s.sockPath, "/health/proxy?alias=ss-local&circuit="+circ+"&action=auto")
		if err != nil {
			t.Fatalf("POST auto %s failed: %v", circ, err)
		}
		respAuto.Body.Close()
		if respAuto.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for circuit=%s auto, got %d", circ, respAuto.StatusCode)
		}
	}
}

func TestAdmin_ConfigReloadAvailable(t *testing.T) {
	s := newTestServer(t)
	reloaded := false
	s.SetReloadConfig(func() { reloaded = true })
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/config/reload")
	if err != nil {
		t.Fatalf("POST /config/reload failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
	if !reloaded {
		t.Error("reload function was not called")
	}
}
func TestAdmin_ConfigReloadUnavailable(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/config/reload")
	if err != nil {
		t.Fatalf("POST /config/reload failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", resp.StatusCode)
	}
}
func TestAdmin_StatsMethodNotAllowed(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/stats")
	if err != nil {
		t.Fatalf("POST /stats failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", resp.StatusCode)
	}
}
func TestAdmin_RouteMethodNotAllowed(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)
	resp, err := httpPost(s.sockPath, "/route")
	if err != nil {
		t.Fatalf("POST /route failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", resp.StatusCode)
	}
}
func TestAdmin_TCPPort(t *testing.T) {
	s := newTestServer(t)
	s.SetTCPPort(19999)
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)

	// wait for TCP listener to be ready
	var dialOK bool
	for i := 0; i < 30; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:19999", 200*time.Millisecond)
		if err == nil {
			conn.Close()
			dialOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !dialOK {
		t.Fatal("TCP port 19999 not listening after 1.5s")
	}

	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:19999/stats")
	if err != nil {
		t.Fatalf("TCP GET /stats failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 via TCP, got %d", resp.StatusCode)
	}
}

func TestAdmin_TCPOnlyNoSocket(t *testing.T) {
	// Only admin_port is set and admin_socket is empty: only a TCP listener should be started, no unix socket is created
	ct := chnroute.New()
	ct.InsertBatch([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	mgr := newTestManager(t)
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		ct, mgr, 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(ct, mgr, false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New("", rt, mgr, dh, ct)
	s.SetTCPPort(19998)
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)

	var dialOK bool
	for i := 0; i < 30; i++ {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:19998", 200*time.Millisecond)
		if err == nil {
			conn.Close()
			dialOK = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !dialOK {
		t.Fatal("TCP port 19998 not listening after 1.5s")
	}

	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:19998/dashboard")
	if err != nil {
		t.Fatalf("TCP GET /dashboard failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 via TCP, got %d", resp.StatusCode)
	}

	if s.sockPath != "" {
		if _, err := os.Stat(s.sockPath); err == nil {
			t.Errorf("unix socket should not be created, found %s", s.sockPath)
		}
	}
}

func TestAdmin_SetTCPHost_SpecificHost(t *testing.T) {
	ct := chnroute.New()
	mgr := newTestManager(t)
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		ct, mgr, 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(ct, mgr, false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New("", rt, mgr, dh, ct)
	s.SetTCPHost("127.0.0.1")
	s.SetTCPPort(19997)
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:19997", 1*time.Second)
	if err != nil {
		t.Fatalf("Dial 127.0.0.1:19997 failed: %v", err)
	}
	conn.Close()
}

func TestAdmin_SetTCPHost_MultiHosts(t *testing.T) {
	ct := chnroute.New()
	mgr := newTestManager(t)
	dh := dns.NewHandler(1000, 300, "1.1.1.1:53", "[2606:4700:4700::1111]:53",
		ct, mgr, 3, "0.0.0.0", "::", false, "", nil, true)
	rt := route.New(ct, mgr, false, 3*time.Second, []int{80, 443}, 300*time.Second)
	s := New("", rt, mgr, dh, ct)
	s.SetTCPHost("127.0.0.1, ::1")
	s.SetTCPPort(19996)
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)

	conn, err := net.DialTimeout("tcp", "127.0.0.1:19996", 1*time.Second)
	if err != nil {
		t.Fatalf("Dial 127.0.0.1:19996 failed: %v", err)
	}
	conn.Close()
}

func TestAdmin_TCPPortDisabledByDefault(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	resp, err := httpGet(s.sockPath, "/stats")
	if err != nil {
		t.Fatalf("GET /stats failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}

func TestAdmin_Logs(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	// Inject a log entry
	if s.logBuf != nil {
		s.logBuf.Add(logbuf.LogEntry{
			Level:   "INFO",
			Message: "test admin log entry",
		})
		s.logBuf.Add(logbuf.LogEntry{
			Level:   "ERROR",
			Message: "test admin error entry",
		})
	}

	resp, err := httpGet(s.sockPath, "/logs")
	if err != nil {
		t.Fatalf("GET /logs failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var logs []logbuf.LogEntry
	if err := json.NewDecoder(resp.Body).Decode(&logs); err != nil {
		t.Fatalf("decode logs failed: %v", err)
	}
	if len(logs) < 2 {
		t.Fatalf("expected at least 2 log entries, got %d", len(logs))
	}

	// Test level filtering
	respFiltered, err := httpGet(s.sockPath, "/logs?level=ERROR")
	if err != nil {
		t.Fatalf("GET /logs?level=ERROR failed: %v", err)
	}
	defer respFiltered.Body.Close()

	var filteredLogs []logbuf.LogEntry
	if err := json.NewDecoder(respFiltered.Body).Decode(&filteredLogs); err != nil {
		t.Fatalf("decode filtered logs failed: %v", err)
	}
	for _, l := range filteredLogs {
		if l.Level != "ERROR" {
			t.Errorf("expected level ERROR, got %s", l.Level)
		}
	}
}

func httpPutBody(sock, path, body string) (*http.Response, error) {
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
		Timeout: 5 * time.Second,
	}
	req, err := http.NewRequest(http.MethodPut, "http://unix"+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// TestAdmin_ChnrouteUpload_ParseAndWrite verifies the "parse and write directly" semantics of PUT /chnroute:
// valid content → 200 and written to disk; no valid CIDR prefix → 400 and not written to disk.
func TestAdmin_ChnrouteUpload_ParseAndWrite(t *testing.T) {
	dir := t.TempDir()
	chnPath := filepath.Join(dir, "chnroute.txt")
	if err := os.WriteFile(chnPath, []byte("10.0.0.0/8\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{}
	cfg.Routing.ChnrouteFile = chnPath

	s := newTestServer(t)
	s.SetConfigSrc(func() *config.Config { return cfg })
	startServer(t, s)

	// Valid content → 200 + written to disk
	valid := "1.1.1.0/24\n8.8.4.4\n# comment\n"
	resp, err := httpPutBody(s.sockPath, "/chnroute", valid)
	if err != nil {
		t.Fatalf("PUT /chnroute failed: %v", err)
	}
	body1, _ := readAllAndClose(resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid upload, got %d (body=%s)", resp.StatusCode, body1)
	}
	got, err := os.ReadFile(chnPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != valid {
		t.Errorf("file content = %q, want %q", got, valid)
	}

	// Invalid content (no valid CIDR) → 400 + not written to disk
	invalid := "not-a-cidr\n\n# only comments\n"
	resp2, err := httpPutBody(s.sockPath, "/chnroute", invalid)
	if err != nil {
		t.Fatalf("PUT /chnroute (invalid) failed: %v", err)
	}
	body2, _ := readAllAndClose(resp2)
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid upload, got %d (body=%s)", resp2.StatusCode, body2)
	}
	got2, err := os.ReadFile(chnPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got2) != valid {
		t.Errorf("file must be unchanged after rejected upload, got %q", got2)
	}
}

func readAllAndClose(resp *http.Response) (string, error) {
	defer resp.Body.Close()
	b, err := ioReadAll(resp.Body)
	return string(b), err
}

func ioReadAll(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}

func TestAdmin_FilesList(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}

	resp, err := httpGet(s.sockPath, "/files?path="+url.QueryEscape(dir))
	if err != nil {
		t.Fatalf("GET /files failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var fl FileListResponse
	if err := json.NewDecoder(resp.Body).Decode(&fl); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if fl.Path != dir {
		t.Errorf("path: got %q want %q", fl.Path, dir)
	}
	if fl.Parent == "" {
		t.Error("expected non-empty parent for a temp dir")
	}
	foundFile, foundDir := false, false
	for _, e := range fl.Entries {
		if e.Name == "a.txt" && !e.IsDir {
			foundFile = true
		}
		if e.Name == "sub" && e.IsDir {
			foundDir = true
		}
	}
	if !foundFile || !foundDir {
		t.Errorf("missing entries, file=%v dir=%v, got %+v", foundFile, foundDir, fl.Entries)
	}
}

func TestAdmin_FilesListNoPath(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	// When path is empty, list from the working directory
	resp, err := httpGet(s.sockPath, "/files")
	if err != nil {
		t.Fatalf("GET /files failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var fl FileListResponse
	if err := json.NewDecoder(resp.Body).Decode(&fl); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if fl.Path == "" {
		t.Error("expected cwd path")
	}
}

func TestAdmin_FilesNotFound(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	resp, err := httpGet(s.sockPath, "/files?path="+url.QueryEscape(filepath.Join(t.TempDir(), "nope")))
	if err != nil {
		t.Fatalf("GET /files failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestAdmin_FilesValidate(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	dir := t.TempDir()
	validChn := filepath.Join(dir, "chn.txt")
	if err := os.WriteFile(validChn, []byte("1.0.0.0/8\n2.2.2.0/24\n"), 0644); err != nil {
		t.Fatal(err)
	}
	badChn := filepath.Join(dir, "badchn.txt")
	if err := os.WriteFile(badChn, []byte("this is not a cidr\nstill not\n"), 0644); err != nil {
		t.Fatal(err)
	}
	validACL := filepath.Join(dir, "acl.txt")
	if err := os.WriteFile(validACL, []byte("allow port 22\nproxy domain *.example.com direct\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		typ, path string
		wantOK    bool
	}{
		{"chnroute", validChn, true},
		{"chnroute", badChn, false}, // No valid CIDR → empty Trie → rejected
		{"chnroute", filepath.Join(dir, "missing.txt"), false},
		{"acl", validACL, true},
		{"acl", filepath.Join(dir, "missing.txt"), false},
	}
	for _, c := range cases {
		resp, err := httpGet(s.sockPath, "/files/validate?type="+c.typ+"&path="+url.QueryEscape(c.path))
		if err != nil {
			t.Fatalf("validate type=%s path=%s: %v", c.typ, c.path, err)
		}
		var out map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		got, _ := out["ok"].(bool)
		if got != c.wantOK {
			t.Errorf("validate type=%s path=%s: ok=%v want %v (err=%v)", c.typ, c.path, got, c.wantOK, out["error"])
		}
	}
}

// TestAdmin_TCPHTTPSRedirectAndServe: with TLS enabled, a plaintext HTTP request on
// the TCP port must be 301-redirected to the https:// URL (same host:port, original
// path), and a real TLS request must be served through the mux.
func TestAdmin_TCPHTTPSRedirectAndServe(t *testing.T) {
	// Reserve a free port (Start treats port 0 as "disabled"), then release it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	s := newTestServer(t)
	s.SetTCPPort(port)
	s.SetTLS("", "", true)
	if err := s.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(s.Stop)

	base := fmt.Sprintf("127.0.0.1:%d", port)

	// Wait until the listener is accepting.
	ready := false
	for i := 0; i < 30; i++ {
		conn, err := net.DialTimeout("tcp", base, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("TCP listener not ready")
	}

	// Plaintext HTTP → 301 to https on the same host:port.
	plain := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := plain.Get("http://" + base + "/stats")
	if err != nil {
		t.Fatalf("plaintext GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("expected 301 for plaintext HTTP, got %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "https://"+base+"/stats" {
		t.Fatalf("Location = %q, want %q", loc, "https://"+base+"/stats")
	}

	// HTTPS with the auto-generated self-signed cert → 200 through the mux.
	secure := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp2, err := secure.Get("https://" + base + "/stats")
	if err != nil {
		t.Fatalf("TLS GET failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via HTTPS, got %d", resp2.StatusCode)
	}
}

// TestBuildTLSConfig_AutoGenerated: no cert files and no config path → an in-memory
// self-signed certificate with a sane validity window.
func TestBuildTLSConfig_AutoGenerated(t *testing.T) {
	s := &Server{}
	cfg, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("buildTLSConfig auto: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(cfg.Certificates))
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	if !leaf.NotBefore.Before(time.Now()) || !leaf.NotAfter.After(time.Now()) {
		t.Fatal("generated cert not currently valid")
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > 400*24*time.Hour {
		t.Errorf("cert validity %v exceeds 397 days", leaf.NotAfter.Sub(leaf.NotBefore))
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		t.Error("generated cert has no SANs")
	}
}

// TestAdminCertDownload: GET /admin.crt serves the public certificate as a PEM download and
// never the private key. The download is the stable CA trust anchor (no per-config SANs); the
// configured admin_cert_sans belongs on the leaf actually served over TLS.
func TestAdminCertDownload(t *testing.T) {
	s := &Server{}
	s.SetTLS("", "", true, "192.168.1.1")
	cfg, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("buildTLSConfig: %v", err)
	}
	if len(s.certPEM) == 0 {
		t.Fatal("certPEM not captured at buildTLSConfig")
	}

	rec := httptest.NewRecorder()
	s.handleAdminCert(rec, httptest.NewRequest(http.MethodGet, "/admin.crt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-x509-ca-cert" {
		t.Errorf("Content-Type = %q, want application/x-x509-ca-cert", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "admin.crt") {
		t.Errorf("Content-Disposition = %q, want attachment filename admin.crt", cd)
	}
	// Verify HEAD request succeeds with empty body and proper headers.
	recHead := httptest.NewRecorder()
	s.handleAdminCert(recHead, httptest.NewRequest(http.MethodHead, "/admin.crt", nil))
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Errorf("HEAD body len = %d, want 0", recHead.Body.Len())
	}
	if ct := recHead.Header().Get("Content-Type"); ct != "application/x-x509-ca-cert" {
		t.Errorf("HEAD Content-Type = %q, want application/x-x509-ca-cert", ct)
	}
	body := rec.Body.Bytes()
	if !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("body missing PEM certificate")
	}
	if bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Error("body must never contain the private key")
	}
	block, _ := pem.Decode(body)
	if block == nil {
		t.Fatal("body is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse downloaded cert: %v", err)
	}
	if !cert.IsCA {
		t.Error("downloaded cert must be the CA (the trust anchor), not the leaf")
	}
	for _, ip := range cert.IPAddresses {
		if ip.String() == "192.168.1.1" {
			t.Error("downloaded CA must not carry the config SAN — that belongs on the leaf")
		}
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse served leaf: %v", err)
	}
	if !hasIP(leaf.IPAddresses, net.ParseIP("192.168.1.1")) {
		t.Error("served leaf missing the configured admin_cert_sans IP")
	}
}

// TestAdminCertDownload_NoTLS: with HTTPS off (buildTLSConfig never ran) the download is a
// 404 with a hint, not a panic.
func TestAdminCertDownload_NoTLS(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.handleAdminCert(rec, httptest.NewRequest(http.MethodGet, "/admin.crt", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

// TestAdminCertDownload_BypassesAuth: the CA cert is a public trust anchor (only the
// public cert, never the key), so GET /admin.crt must return 200 without Basic Auth even
// when admin_auth is enabled. Reproduces the Android failure mode: clicking the download
// link hands the request to the system DownloadManager, a separate app that does not carry
// the browser's cached Authorization header — behind auth it silently got a 401. Other
// endpoints stay protected.
func TestAdminCertDownload_BypassesAuth(t *testing.T) {
	s := newTestServer(t)
	s.SetTLS("", "", true)
	s.SetAdminAuth(&config.AdminAuthConf{Enabled: true, Username: "admin", Password: "secret"})
	// Grab a free port, then release it for the server to bind (auth enabled → binds all
	// interfaces; loopback connect still works).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	s.SetTCPPort(port)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(s.Stop)

	c := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   5 * time.Second,
	}
	base := fmt.Sprintf("https://127.0.0.1:%d", port)

	// No credentials at all: the CA download must still succeed.
	resp, err := c.Get(base + "/admin.crt")
	if err != nil {
		t.Fatalf("GET /admin.crt: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/admin.crt without auth: status %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Fatal("download body missing PEM certificate")
	}
	if bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Fatal("download must never contain the private key")
	}

	// A protected endpoint without credentials must stay 401.
	resp2, err := c.Get(base + "/version")
	if err != nil {
		t.Fatalf("GET /version: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/version without auth: status %d, want 401", resp2.StatusCode)
	}
}

// TestBuildTLSConfig_ExplicitFiles: configured cert/key PEM paths are loaded.
func TestBuildTLSConfig_ExplicitFiles(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if _, err := genSelfSigned(certPath, keyPath); err != nil {
		t.Fatalf("genSelfSigned: %v", err)
	}
	s := &Server{certFile: certPath, keyFile: keyPath}
	cfg, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("buildTLSConfig with files: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(cfg.Certificates))
	}
}

// TestBuildTLSConfig_PersistsNextToConfig: with a config path but no explicit files,
// the self-signed pair is written next to the config file and reused on rebuild.
func TestBuildTLSConfig_PersistsNextToConfig(t *testing.T) {
	dir := t.TempDir()
	s := &Server{configPath: filepath.Join(dir, "config.json")}
	cfg, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("first buildTLSConfig: %v", err)
	}
	certPath, keyPath := filepath.Join(dir, "admin.crt"), filepath.Join(dir, "admin.key")
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("admin.crt not written next to config: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("admin.key not written next to config: %v", err)
	}
	first := cfg.Certificates[0].Certificate[0]
	cfg2, err := s.buildTLSConfig()
	if err != nil {
		t.Fatalf("second buildTLSConfig: %v", err)
	}
	second := cfg2.Certificates[0].Certificate[0]
	if !bytes.Equal(first, second) {
		t.Error("rebuilt config did not reuse the persisted certificate")
	}
}

// TestGenSelfSigned_ExtraSANs: extraSANs are written into the generated cert as
// DNSName (hostnames) and IPAddress (IP literals) entries, and wildcard-ish bind
// addresses ("::", "0.0.0.0", "*") are dropped as invalid SANs.
func TestGenSelfSigned_ExtraSANs(t *testing.T) {
	cert, err := genSelfSigned("", "", "192.168.1.1", "panel.example.com")
	if err != nil {
		t.Fatalf("genSelfSigned: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse generated cert: %v", err)
	}
	if !slices.Contains(leaf.DNSNames, "panel.example.com") {
		t.Errorf("expected DNSName panel.example.com, got %v", leaf.DNSNames)
	}
	if !hasSANIP(leaf.IPAddresses, "192.168.1.1") {
		t.Errorf("expected IP SAN 192.168.1.1, got %v", leaf.IPAddresses)
	}
	// The cert must be a CA (IsCA + CertSign) so Android's installer accepts it
	// as a CA certificate without demanding the private key.
	if !leaf.IsCA {
		t.Error("generated cert must have IsCA set")
	}
	if leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("generated cert must include KeyUsageCertSign")
	}

	cert, err = genSelfSigned("", "", "::", "0.0.0.0", "*")
	if err != nil {
		t.Fatalf("genSelfSigned wildcards: %v", err)
	}
	leaf, err = x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse wildcard cert: %v", err)
	}
	if len(leaf.DNSNames) != 1 || len(leaf.IPAddresses) != 2 {
		t.Errorf("expected only built-in SANs after dropping wildcards, got dns=%v ip=%v", leaf.DNSNames, leaf.IPAddresses)
	}
}

// TestCertCoversSANs: a persisted cert is only reused while it covers the requested
// extra SANs; an added admin_cert_sans entry must force regeneration.
func TestCertCoversSANs(t *testing.T) {
	base, err := genSelfSigned("", "")
	if err != nil {
		t.Fatalf("genSelfSigned base: %v", err)
	}
	if !certCoversSANs(base, nil) {
		t.Error("built-in cert should cover the default (no extra) SANs")
	}
	if certCoversSANs(base, []string{"192.168.1.1"}) {
		t.Error("built-in cert must not cover an unlisted LAN IP")
	}
	with, err := genSelfSigned("", "", "192.168.1.1")
	if err != nil {
		t.Fatalf("genSelfSigned extra: %v", err)
	}
	if !certCoversSANs(with, []string{"192.168.1.1"}) {
		t.Error("cert with the extra SAN should cover it")
	}
}

func hasSANIP(ips []net.IP, want string) bool {
	for _, ip := range ips {
		if ip.String() == want {
			return true
		}
	}
	return false
}

func TestAuthConfEffective(t *testing.T) {
	cases := []struct {
		name string
		auth *config.AdminAuthConf
		want bool
	}{
		{"nil", nil, false},
		{"disabled", &config.AdminAuthConf{Enabled: false, Username: "admin", Password: "x"}, false},
		{"empty username", &config.AdminAuthConf{Enabled: true, Username: "", Password: "x"}, false},
		{"empty password", &config.AdminAuthConf{Enabled: true, Username: "admin", Password: ""}, false},
		{"valid", &config.AdminAuthConf{Enabled: true, Username: "admin", Password: "x"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := authConfEffective(c.auth); got != c.want {
				t.Fatalf("authConfEffective() = %v, want %v", got, c.want)
			}
		})
	}
}

// A hot-reload must not be able to turn a LAN-exposed listener into an open panel:
// blanking the password / disabling auth on an exposed bind is refused (old credentials
// kept), while the same downgrade on a loopback bind is allowed.
func TestSetAdminAuthFailClosedOnExposedListener(t *testing.T) {
	s := &Server{}
	good := &config.AdminAuthConf{Enabled: true, Username: "admin", Password: "secret"}
	s.tcpExposed = true
	s.SetAdminAuth(good)

	s.SetAdminAuth(&config.AdminAuthConf{Enabled: true, Username: "admin", Password: ""})
	if !authConfEffective(s.AdminAuth()) {
		t.Fatal("downgrade to empty password applied on exposed listener; want old credentials kept")
	}
	s.SetAdminAuth(&config.AdminAuthConf{Enabled: false, Username: "", Password: ""})
	if !authConfEffective(s.AdminAuth()) {
		t.Fatal("disabling auth on exposed listener applied; want old credentials kept")
	}

	s.tcpExposed = false
	s.SetAdminAuth(&config.AdminAuthConf{Enabled: false, Username: "", Password: ""})
	if authConfEffective(s.AdminAuth()) {
		t.Fatal("disabling auth on loopback bind should be allowed")
	}
}

func TestAdmin_CSRFOriginCheck(t *testing.T) {
	s := &Server{}
	reached := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })
	h := s.csrfMiddleware(next)

	cases := []struct {
		name   string
		method string
		origin string
		host   string
		want   bool // true = request reaches handler (200), false = 403
	}{
		{"GET cross-origin allowed (read-only)", http.MethodGet, "https://evil.com", "smartproxy.lan:9090", true},
		{"POST same-origin allowed", http.MethodPost, "https://smartproxy.lan:9090", "smartproxy.lan:9090", true},
		{"PUT loopback same-origin allowed", http.MethodPut, "https://127.0.0.1:9090", "127.0.0.1:9090", true},
		{"POST cross-origin blocked", http.MethodPost, "https://evil.com", "smartproxy.lan:9090", false},
		{"PUT cross-origin blocked", http.MethodPut, "https://evil.com", "127.0.0.1:9090", false},
		{"DELETE cross-origin blocked", http.MethodDelete, "http://evil.com:9090", "smartproxy.lan:9090", false},
		{"POST no origin (curl/native) allowed", http.MethodPost, "", "smartproxy.lan:9090", true},
		{"POST origin host case-insensitive match", http.MethodPost, "https://SmartProxy.LAN:9090", "smartproxy.lan:9090", true},
		{"POST origin wrong port blocked", http.MethodPost, "https://smartproxy.lan:8080", "smartproxy.lan:9090", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reached = false
			req := httptest.NewRequest(c.method, "https://"+c.host+"/config", nil)
			req.Host = c.host
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if c.want {
				if rec.Code != http.StatusOK || !reached {
					t.Fatalf("expected request to reach handler (200), got code=%d reached=%v", rec.Code, reached)
				}
			} else {
				if rec.Code != http.StatusForbidden || reached {
					t.Fatalf("expected 403 without reaching handler, got code=%d reached=%v", rec.Code, reached)
				}
			}
		})
	}
}

func TestAdmin_SameAuthority(t *testing.T) {
	cases := []struct {
		origin, host string
		want         bool
	}{
		{"smartproxy.lan:9090", "smartproxy.lan:9090", true},
		{"SmartProxy.LAN:9090", "smartproxy.lan:9090", true},
		{"127.0.0.1:9090", "127.0.0.1:9090", true},
		{"evil.com", "smartproxy.lan:9090", false},
		{"smartproxy.lan:8080", "smartproxy.lan:9090", false},
		{"[::1]:9090", "[::1]:9090", true},
	}
	for _, c := range cases {
		if got := sameAuthority(c.origin, c.host); got != c.want {
			t.Errorf("sameAuthority(%q,%q)=%v want %v", c.origin, c.host, got, c.want)
		}
	}
}

func TestAdmin_ProxyTest(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	// 1. Missing alias
	resp, err := httpPost(s.sockPath, "/proxy/test?protocol=tcp")
	if err != nil {
		t.Fatalf("POST /proxy/test failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for missing alias, got %d", resp.StatusCode)
	}

	// 2. Missing protocol
	resp, err = httpPost(s.sockPath, "/proxy/test?alias=ss-local")
	if err != nil {
		t.Fatalf("POST /proxy/test failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for missing protocol, got %d", resp.StatusCode)
	}

	// 3. Bad protocol
	resp, err = httpPost(s.sockPath, "/proxy/test?alias=ss-local&protocol=xyz")
	if err != nil {
		t.Fatalf("POST /proxy/test failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for bad protocol, got %d", resp.StatusCode)
	}

	// 4. Bad alias (404)
	resp, err = httpPost(s.sockPath, "/proxy/test?alias=nonexistent&protocol=tcp")
	if err != nil {
		t.Fatalf("POST /proxy/test failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 for bad alias, got %d", resp.StatusCode)
	}

	// 5. Offline node test (timeout 1s) returns 200 with available=false
	resp, err = httpPost(s.sockPath, "/proxy/test?alias=ss-local&protocol=tcp&timeout=1")
	if err != nil {
		t.Fatalf("POST /proxy/test failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for test result, got %d", resp.StatusCode)
	}
	var res map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatalf("decode json failed: %v", err)
	}
	if res["available"] != false {
		t.Errorf("expected available=false for offline node, got %v", res["available"])
	}
	if res["error"] == nil || res["error"] == "" {
		t.Error("expected error message in result")
	}

	// 6. Offline node ping test returns 200 with available=false
	respPing, err := httpPost(s.sockPath, "/proxy/test?alias=ss-local&protocol=ping&timeout=1")
	if err != nil {
		t.Fatalf("POST /proxy/test?protocol=ping failed: %v", err)
	}
	defer respPing.Body.Close()
	if respPing.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for ping test result, got %d", respPing.StatusCode)
	}
	var resPing map[string]interface{}
	if err := json.NewDecoder(respPing.Body).Decode(&resPing); err != nil {
		t.Fatalf("decode json failed: %v", err)
	}
	if resPing["available"] != false {
		t.Errorf("expected available=false for offline ping, got %v", resPing["available"])
	}

	// 7. Offline node tcping test returns 200 with available=false
	respTCPing, err := httpPost(s.sockPath, "/proxy/test?alias=ss-local&protocol=tcping&timeout=1")
	if err != nil {
		t.Fatalf("POST /proxy/test?protocol=tcping failed: %v", err)
	}
	defer respTCPing.Body.Close()
	if respTCPing.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for tcping test result, got %d", respTCPing.StatusCode)
	}
	var resTCPing map[string]interface{}
	if err := json.NewDecoder(respTCPing.Body).Decode(&resTCPing); err != nil {
		t.Fatalf("decode json failed: %v", err)
	}
	if resTCPing["available"] != false {
		t.Errorf("expected available=false for offline tcping, got %v", resTCPing["available"])
	}

	// 8. Test 4-circuit protocols: v4_tcp, v4_udp, v6_tcp, v6_udp
	for _, proto := range []string{"v4_tcp", "v4_udp", "v6_tcp", "v6_udp"} {
		respProto, err := httpPost(s.sockPath, "/proxy/test?alias=ss-local&protocol="+proto+"&timeout=1")
		if err != nil {
			t.Fatalf("POST /proxy/test?protocol=%s failed: %v", proto, err)
		}
		defer respProto.Body.Close()
		if respProto.StatusCode != http.StatusOK {
			t.Errorf("expected 200 for %s test result, got %d", proto, respProto.StatusCode)
		}
		var resProto map[string]interface{}
		if err := json.NewDecoder(respProto.Body).Decode(&resProto); err != nil {
			t.Fatalf("decode json failed for %s: %v", proto, err)
		}
		if resProto["protocol"] != proto {
			t.Errorf("expected protocol=%s, got %v", proto, resProto["protocol"])
		}
		if _, ok := resProto["v4"]; !ok {
			t.Errorf("expected 'v4' in test response for %s", proto)
		}
		if _, ok := resProto["v6"]; !ok {
			t.Errorf("expected 'v6' in test response for %s", proto)
		}
	}
}

func TestAdmin_FlagIcons(t *testing.T) {
	s := newTestServer(t)
	startServer(t, s)

	// 1. Fetch flag-icons.css
	resp, err := httpGet(s.sockPath, "/flag-icons.css")
	if err != nil {
		t.Fatalf("GET /flag-icons.css failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for /flag-icons.css, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), ".fi-hk") {
		t.Errorf("flag-icons.css missing .fi-hk")
	}

	// 2. Fetch an SVG flag
	respSvg, err := httpGet(s.sockPath, "/flags/4x3/hk.svg")
	if err != nil {
		t.Fatalf("GET /flags/4x3/hk.svg failed: %v", err)
	}
	defer respSvg.Body.Close()
	if respSvg.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for /flags/4x3/hk.svg, got %d", respSvg.StatusCode)
	}
	svgBody, _ := io.ReadAll(respSvg.Body)
	if !strings.Contains(string(svgBody), "<svg") {
		t.Errorf("expected svg content for hk.svg")
	}
}

func TestAdminServer_HTTP3(t *testing.T) {
	s := newTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	s.SetTCPPort(port)
	s.SetTLS("", "", true)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(s.Stop)

	// 1. Verify HTTP/2 and Alt-Svc header in standard TCP HTTPS response
	tcpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	base := fmt.Sprintf("https://127.0.0.1:%d", port)
	resp, err := tcpClient.Get(base + "/admin.crt")
	if err != nil {
		t.Fatalf("TCP HTTPS GET /admin.crt: %v", err)
	}
	defer resp.Body.Close()
	if resp.Proto != "HTTP/2.0" {
		t.Errorf("expected HTTP/2.0 over TCP TLS, got %q", resp.Proto)
	}
	altSvc := resp.Header.Get("Alt-Svc")
	expectedAltSvc := fmt.Sprintf("h3=\":%d\"", port)
	if !strings.Contains(altSvc, expectedAltSvc) {
		t.Errorf("Alt-Svc header %q missing %q", altSvc, expectedAltSvc)
	}
	if p := resp.Header.Get("X-Client-Proto"); p != "HTTP/2.0" {
		t.Errorf("expected X-Client-Proto=HTTP/2.0 on TCP HTTPS, got %q", p)
	}

	// 2. Perform real HTTP/3 request over UDP
	h3Client := &http.Client{
		Transport: &http3.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	h3Resp, err := h3Client.Get(base + "/admin.crt")
	if err != nil {
		t.Fatalf("HTTP/3 GET /admin.crt: %v", err)
	}
	defer h3Resp.Body.Close()
	if h3Resp.StatusCode != http.StatusOK {
		t.Errorf("HTTP/3 status %d, want 200", h3Resp.StatusCode)
	}
	if p := h3Resp.Header.Get("X-Client-Proto"); p != "HTTP/3.0" {
		t.Errorf("expected X-Client-Proto=HTTP/3.0 on HTTP/3 response, got %q", p)
	}
	body, _ := io.ReadAll(h3Resp.Body)
	if !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("HTTP/3 download body missing PEM certificate")
	}
}

func TestAdmin_Subscriptions(t *testing.T) {
	s := newTestServer(t)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	initialCfg := config.DefaultConfig()
	data, _ := json.Marshal(initialCfg)
	_ = os.WriteFile(cfgPath, data, 0o600)

	s.SetConfigPath(cfgPath)
	s.SetConfigSrc(func() *config.Config {
		c, _ := config.Load(cfgPath)
		return c
	})
	s.SetReloadConfig(func() {})

	mockStatusCalled := false
	s.SetSubscriptionsStatus(func() []subscription.ItemState {
		mockStatusCalled = true
		return []subscription.ItemState{
			{
				Name:      "Sub1",
				URL:       "https://example.com/sub",
				NodeCount: 5,
				Enabled:   true,
			},
		}
	})

	mockRefreshCalled := false
	s.SetRefreshSubscription(func(ctx context.Context, name string) (int, error) {
		mockRefreshCalled = true
		return 5, nil
	})

	startServer(t, s)

	// 1. Health check includes subscriptions
	resp, err := httpGet(s.sockPath, "/health")
	if err != nil {
		t.Fatalf("GET /health failed: %v", err)
	}
	defer resp.Body.Close()
	var healthData map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&healthData); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if !mockStatusCalled {
		t.Errorf("expected getSubscriptionsStatus to be called")
	}
	if subs, ok := healthData["subscriptions"].([]any); !ok || len(subs) != 1 {
		t.Errorf("expected 1 subscription in /health, got %+v", healthData["subscriptions"])
	}
	liveData := s.gatherLiveData()
	if liveHealth, ok := liveData["health"].(map[string]interface{}); !ok {
		t.Fatalf("expected health map in gatherLiveData, got %+v", liveData["health"])
	} else if liveSubs, ok := liveHealth["subscriptions"].([]subscription.ItemState); !ok || len(liveSubs) != 1 {
		t.Errorf("expected 1 subscription in gatherLiveData health, got %+v", liveHealth["subscriptions"])
	}

	// 2. POST /subscriptions/refresh
	refreshResp, err := httpPost(s.sockPath, "/subscriptions/refresh?name=Sub1")
	if err != nil {
		t.Fatalf("POST /subscriptions/refresh failed: %v", err)
	}
	defer refreshResp.Body.Close()
	if !mockRefreshCalled {
		t.Errorf("expected refreshSubscription callback to be called")
	}

	// 3. POST /subscriptions/save
	saveBody := `{"name":"NewSub","url":"https://example.com/sip008.json","update_interval":"6h","enabled":true}`
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", s.sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
	saveResp, err := client.Post("http://unix/subscriptions/save", "application/json", strings.NewReader(saveBody))
	if err != nil {
		t.Fatalf("POST /subscriptions/save failed: %v", err)
	}
	defer saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		t.Errorf("expected save status 200, got %d", saveResp.StatusCode)
	}

	// Verify saved to disk
	savedCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("failed to reload saved config: %v", err)
	}
	if len(savedCfg.Upstream.Subscriptions) != 1 || savedCfg.Upstream.Subscriptions[0].Name != "NewSub" {
		t.Errorf("unexpected saved subscriptions: %+v", savedCfg.Upstream.Subscriptions)
	}

	// 4. POST /subscriptions/toggle?name=NewSub&enable=false
	toggleResp, err := client.Post("http://unix/subscriptions/toggle?name=NewSub&enable=false", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /subscriptions/toggle failed: %v", err)
	}
	defer toggleResp.Body.Close()
	savedCfg, _ = config.Load(cfgPath)
	if savedCfg.Upstream.Subscriptions[0].Enabled != false {
		t.Errorf("expected subscription to be disabled")
	}

	// 5. POST /subscriptions/delete?name=NewSub
	delResp, err := client.Post("http://unix/subscriptions/delete?name=NewSub", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /subscriptions/delete failed: %v", err)
	}
	defer delResp.Body.Close()
	savedCfg, _ = config.Load(cfgPath)
	if len(savedCfg.Upstream.Subscriptions) != 0 {
		t.Errorf("expected 0 subscriptions after delete, got %d", len(savedCfg.Upstream.Subscriptions))
	}
}

func TestAdmin_ProxiesCleanDead(t *testing.T) {
	s := newTestServer(t)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	initialCfg := config.DefaultConfig()
	initialCfg.Upstream.Proxies = []config.ProxyEntry{
		{Alias: "custom-dead", URL: "socks5://1.1.1.1:1080"},
		{Alias: "custom-alive", URL: "socks5://2.2.2.2:1080"},
	}
	data, _ := json.Marshal(initialCfg)
	_ = os.WriteFile(cfgPath, data, 0o600)

	s.SetConfigPath(cfgPath)
	s.SetConfigSrc(func() *config.Config {
		c, _ := config.Load(cfgPath)
		return c
	})
	s.SetReloadConfig(func() {})

	subCleaned := 0
	s.SetRemoveSubscriptionNodes(func(aliases []string) int {
		subCleaned = len(aliases)
		return len(aliases)
	})

	startServer(t, s)

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", s.sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// 1. Clean with explicit aliases (1 custom, 1 sub)
	reqBody := `{"aliases":["custom-dead","sub-dead"]}`
	resp, err := client.Post("http://unix/proxies/clean-dead", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /proxies/clean-dead failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var res map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if res["count"].(float64) < 2 {
		t.Errorf("expected at least 2 deleted, got %+v", res)
	}

	// Verify custom-dead removed from config
	savedCfg, _ := config.Load(cfgPath)
	if len(savedCfg.Upstream.Proxies) != 1 || savedCfg.Upstream.Proxies[0].Alias != "custom-alive" {
		t.Errorf("expected only custom-alive remaining, got %+v", savedCfg.Upstream.Proxies)
	}
	if subCleaned != 2 {
		t.Errorf("expected subCleaned=2, got %d", subCleaned)
	}
}

func TestAdmin_APIPcol(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/pcol", nil)
	s.handleAPIIPConline(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadGateway && rec.Code != http.StatusInternalServerError {
		t.Errorf("unexpected status code: %d", rec.Code)
	}
}

func TestTLSDispatch_PlaintextAssetsAndHostPreservation(t *testing.T) {
	s := &Server{
		tcpPort:      9090,
		tlsExtraSANs: []string{"smartproxy.lan", "192.168.43.1"},
	}
	s.certPEM = []byte("TEST_CERT_PEM")
	called := false
	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})
	dispatch := s.tlsDispatch(dummyHandler)

	// 1. Plaintext GET /admin.crt should pass through directly to handler without redirect
	called = false
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin.crt", nil)
	dispatch.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusOK {
		t.Errorf("expected /admin.crt to pass through over plaintext, called=%v, code=%d", called, rec.Code)
	}

	// 2. Plaintext GET /portal and POST /api/portal/login should pass through directly without HTTPS redirect
	for _, path := range []string{"/portal", "/api/portal/status"} {
		called = false
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, path, nil)
		dispatch.ServeHTTP(rec, req)
		if !called || rec.Code != http.StatusOK {
			t.Errorf("expected %s to pass through over plaintext HTTP, called=%v, code=%d", path, called, rec.Code)
		}
	}
	called = false
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/portal/login", nil)
	dispatch.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusOK {
		t.Errorf("expected /api/portal/login to pass through over plaintext HTTP, called=%v, code=%d", called, rec.Code)
	}

	// 3. Plaintext GET /dashboard with Host smartproxy.lan:9090 should redirect to https://smartproxy.lan:9090/dashboard
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Host = "smartproxy.lan:9090"
	dispatch.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if loc != "https://smartproxy.lan:9090/dashboard" {
		t.Errorf("expected redirect to https://smartproxy.lan:9090/dashboard, got %q", loc)
	}
}

func TestAdmin_AdblockAPI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.DefaultConfig()
	cfg.DNS.Adblock.Enabled = true
	cfg.DNS.Adblock.CacheFile = "adblock_cache.txt"

	mgr := adblock.NewManager(dir, cfg.DNS.Adblock, nil, nil)
	s := newTestServer(t)
	s.SetAdblockManager(mgr)
	s.SetConfigSrc(func() *config.Config { return cfg })
	s.SetConfigPath(cfgPath)
	s.SetReloadConfig(func() {})
	startServer(t, s)

	client := &http.Client{
		Transport: &http.Transport{DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", s.sockPath)
		}},
		Timeout: 5 * time.Second,
	}

	// 1. GET /adblock
	resp, err := client.Get("http://unix/adblock")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var st struct {
		Enabled bool `json:"enabled"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if !st.Enabled {
		t.Fatal("expected adblock to be enabled")
	}

	// 2. POST /adblock/save
	saveBody := `{"name":"test-sub","url":"https://example.com/hosts.txt","enabled":true,"update_interval":"24h"}`
	resp, err = client.Post("http://unix/adblock/save", "application/json", strings.NewReader(saveBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("save failed: %s", b)
	}
	resp.Body.Close()

	// 3. POST /adblock/whitelist
	badWlBody := `{"action":"add","domain":"localhost"}`
	resp, err = client.Post("http://unix/adblock/whitelist", "application/json", strings.NewReader(badWlBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on single label domain, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	wlBody := `{"action":"add","domain":"safe.com"}`
	resp, err = client.Post("http://unix/adblock/whitelist", "application/json", strings.NewReader(wlBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("whitelist failed: %s", b)
	}
	var wlResp struct {
		Status    string   `json:"status"`
		Whitelist []string `json:"whitelist"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&wlResp)
	resp.Body.Close()
	if len(wlResp.Whitelist) != 1 || wlResp.Whitelist[0] != "safe.com" {
		t.Fatalf("expected whitelist [safe.com], got %v", wlResp.Whitelist)
	}

	// 4. POST /adblock/toggle
	toggleBody := `{"enabled":false}`
	resp, err = client.Post("http://unix/adblock/toggle", "application/json", strings.NewReader(toggleBody))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("toggle failed: %s", b)
	}
	resp.Body.Close()

	// 5. POST /adblock/delete
	resp, err = client.Post("http://unix/adblock/delete?name=test-sub", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("delete failed: %s", b)
	}
	resp.Body.Close()
}

func TestServer_DoubleStopNoPanic(t *testing.T) {
	s := &Server{stopCh: make(chan struct{})}
	s.Stop()
	// Second Stop call must not panic
	s.Stop()
}
