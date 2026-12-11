package config

import (
	"encoding/json"
	"os"
)

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.LogLevel == "" {
		c.LogLevel = "INFO"
	}
	if c.Listen.Host == "" {
		c.Listen.Host = "::"
	}
	// NOTE: listen.port is intentionally NOT defaulted here. DefaultConfig() already
	// sets 1080, so an absent "port" keeps 1080 after Unmarshal; an explicit
	// "port": 0 must survive as "socks5 disabled" (Android fd-mode default).
	// Filling 0→1080 here would defeat that.
	if c.Upstream.Default != "" && c.Upstream.Strategy == "" {
		c.Upstream.Strategy = c.Upstream.Default
	}
	if c.Upstream.Strategy == "" {
		c.Upstream.Strategy = "failover"
	}
	c.Upstream.Default = ""
	if c.TUN.Stack == "" {
		c.TUN.Stack = "gvisor"
	}
	if c.Routing.ChnrouteFile == "" {
		c.Routing.ChnrouteFile = "chnroute.txt"
	}
	if c.Routing.ACLFile == "" {
		c.Routing.ACLFile = "acl.txt"
	}
	if c.DNS.Cache.Size == 0 {
		c.DNS.Cache.Size = 10000
	}
	if c.DNS.Cache.TTL == 0 {
		c.DNS.Cache.TTL = 300
	}
	if c.DNS.QueryTimeout == 0 {
		c.DNS.QueryTimeout = 3
	}
	if c.DNS.Adblock.CacheFile == "" {
		c.DNS.Adblock.CacheFile = "adblock_cache.txt"
	}
	for i := range c.DNS.Adblock.Lists {
		if c.DNS.Adblock.Lists[i].UpdateInterval == "" {
			c.DNS.Adblock.Lists[i].UpdateInterval = "24h"
		}
	}
	if c.SmartProxy.Timeout == 0 && c.SmartProxy.TimeoutMs == 0 {
		c.SmartProxy.Timeout = 2
	}
	if c.SmartProxy.BlacklistTTL == 0 {
		c.SmartProxy.BlacklistTTL = 300
	}
	if len(c.SmartProxy.Ports) == 0 {
		c.SmartProxy.Ports = []int{80, 443}
	}
	if q := &c.SmartProxy.Quic; q.Enabled {
		if len(q.Ports) == 0 {
			q.Ports = []int{443, 8443, 853}
		}
		if q.MaxBuffered == 0 {
			q.MaxBuffered = 2048
		}
		if q.HoldMs == 0 {
			q.HoldMs = 8
		}
		if q.TimeoutMs == 0 {
			q.TimeoutMs = 1000
		}
	}
	if c.Listen.UDPAssociateIdleTimeout == 0 {
		c.Listen.UDPAssociateIdleTimeout = 60
	}
	if c.Listen.AdminRefreshInterval <= 0 {
		c.Listen.AdminRefreshInterval = 3
	}
	if hc := &c.Upstream.HealthCheck; hc.Enabled {
		// health.go compares with >=, so an explicit 0 threshold would trip a circuit
		// on its very first failure (and a negative cool-down disables back-off).
		// Normalize impossible values back to the documented defaults.
		if hc.FailuresThreshold <= 0 {
			hc.FailuresThreshold = 2
		}
		if hc.SuccessesThreshold <= 0 {
			hc.SuccessesThreshold = 1
		}
		if hc.OpenCoolDown < 0 {
			hc.OpenCoolDown = 30
		}
	}
}
