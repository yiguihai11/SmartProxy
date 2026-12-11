package upstream

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"time"

	"smartproxy/internal/trace"
)

type poolEntry struct {
	conn      net.Conn
	createdAt time.Time
}

// tcpProbeConn is an optional liveness-probe interface that pooled connections may
// implement. SOCKS5 UDP ASSOCIATE connections use it to probe the TCP control channel;
// ss UDP / raw UDP have no control channel, so they are treated as healthy (TTL
// eviction as a fallback).
type tcpProbeConn interface {
	ProbeTCP() error
}

type UDPAssociatePool struct {
	mu      sync.Mutex
	conns   []*poolEntry
	maxSize int
	// closed marks the pool as retired. Manager.Reload swaps in a fresh pool while
	// in-flight DNS queries may still call Release on this one; without the flag a
	// released connection would be appended to a pool nobody will ever Close again.
	closed bool
}

func NewUDPAssociatePool(maxSize int) *UDPAssociatePool {
	if maxSize <= 0 {
		maxSize = 4
	}
	return &UDPAssociatePool{
		maxSize: maxSize,
	}
}

func (p *UDPAssociatePool) Acquire(
	ctx context.Context,
	host string, port int,
	provider func(context.Context, string, int) (net.Conn, error),
) (net.Conn, error) {

	// 池命中/新建是 UDP 会话建立的一段(ctx 由拨号调用方带 flow),池管理日志跟上。
	ll := trace.Log(ctx)
	for i := 0; i < 10; i++ {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return provider(ctx, host, port)
		}
		if n := len(p.conns); n > 0 {
			entry := p.conns[n-1]
			p.conns = p.conns[:n-1]
			p.mu.Unlock()

			// TTL eviction: a connection older than 15s has likely been closed by the proxy side
			if time.Since(entry.createdAt) > 15*time.Second {
				ll.Debug("udp pool: TTL expired, discarding",
					"age", time.Since(entry.createdAt))
				entry.conn.Close()
				continue
			}

			// Liveness probe (SOCKS5: 5ms TCP control-channel probe; others: no-op)
			alive := true
			if probe, ok := entry.conn.(tcpProbeConn); ok {
				if err := probe.ProbeTCP(); err != nil {
					alive = false
					ll.Debug("udp pool: probe failed, discarding",
						"error", err)
					entry.conn.Close()
					continue
				}
			}
			if alive {
				ll.Debug("udp pool: acquired from pool",
					"createdAt", entry.createdAt.Format(time.RFC3339))
				return entry.conn, nil
			}
		}
		p.mu.Unlock()

		ll.Debug("udp pool: pool empty, creating new connection")
		conn, err := provider(ctx, host, port)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}

	ll.Warn("udp pool: too many stale connections, creating new anyway")
	return provider(ctx, host, port)
}

func (p *UDPAssociatePool) Release(conn net.Conn) {
	if conn == nil {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		conn.Close()
		return
	}

	if len(p.conns) < p.maxSize {
		p.conns = append(p.conns, &poolEntry{
			conn:      conn,
			createdAt: time.Now(),
		})
		slog.Debug("udp pool: returned to pool", "poolSize", len(p.conns))
	} else {
		slog.Debug("udp pool: pool full, closing connection")
		conn.Close()
	}
}

func (p *UDPAssociatePool) Discard(conn net.Conn) {
	if conn == nil {
		return
	}
	slog.Debug("udp pool: discarding connection")
	conn.Close()
}

func (p *UDPAssociatePool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return
	}
	p.closed = true
	for _, entry := range p.conns {
		entry.conn.Close()
	}
	p.conns = nil
	slog.Debug("udp pool: closed")
}

func (p *UDPAssociatePool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}
