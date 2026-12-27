package engine

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"smartproxy/internal/config"
)

// deadlineProbeConn serves just enough SOCKS5 input to finish the greeting
// handshake, then records the deadline active when the request read starts.
type deadlineProbeConn struct {
	mu              sync.Mutex
	deadline        time.Time
	greeting        []byte
	requestDeadline time.Time
	requestRead     chan struct{}
}

func (c *deadlineProbeConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.greeting) > 0 {
		n := copy(p, c.greeting)
		c.greeting = c.greeting[n:]
		return n, nil
	}
	if c.requestDeadline.IsZero() {
		c.requestDeadline = c.deadline
		close(c.requestRead)
	}
	return 0, io.EOF
}

func (c *deadlineProbeConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *deadlineProbeConn) Close() error                { return nil }
func (c *deadlineProbeConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1080}
}
func (c *deadlineProbeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
}
func (c *deadlineProbeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *deadlineProbeConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *deadlineProbeConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

func TestHandleClient_RequestReadKeepsDeadline(t *testing.T) {
	eng := &Engine{}
	eng.Config.Store(&config.Config{})

	conn := &deadlineProbeConn{
		greeting:    []byte{0x05, 0x01, 0x00}, // VER=5, NMETHODS=1, NO AUTH
		requestRead: make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		eng.handleClient(context.Background(), conn)
		close(done)
	}()

	select {
	case <-conn.requestRead:
	case <-time.After(2 * time.Second):
		t.Fatal("handleClient did not try to read SOCKS5 request")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleClient did not return after request EOF")
	}

	conn.mu.Lock()
	dl := conn.requestDeadline
	conn.mu.Unlock()
	if dl.IsZero() {
		t.Fatal("deadline was cleared before ReceiveRequest; idle handshake-only clients would pin clientSem forever")
	}
}
