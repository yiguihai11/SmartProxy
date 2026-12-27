package engine

import (
	"bytes"
	"net"
	"testing"
	"time"

	"smartproxy/internal/udp"
)

// A SOCKS5 UDP ASSOCIATE lives only as long as its TCP control connection
// (RFC 1928). Closing that TCP connection must tear down the UDP relay and its
// upstream session immediately, even with an active session keeping the idle
// timer refreshed, and even when UDPAssociateIdleTimeout was left at 0.
func TestEngineUDPAssociate_ControlCloseTearsDownSession(t *testing.T) {
	eng := newTestEngine(t)
	echo := startUDPEcho(t)
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port

	baseline := udp.ActiveSessions.Load()
	ctrl, udpConn := socks5UDPAssociate(t, eng.listener.Addr().String())
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("hello control watch")
	frame := append([]byte{0, 0, 0}, socks5Addr("127.0.0.1", echoPort)...)
	frame = append(frame, payload...)
	if _, err := udpConn.Write(frame); err != nil {
		t.Fatalf("write udp frame: %v", err)
	}

	buf := make([]byte, 65535)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("read udp reply: %v", err)
	}
	got, err := stripUDPHeader(buf[:n])
	if err != nil {
		t.Fatalf("strip header: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("UDP echo mismatch: got %q want %q", got, payload)
	}

	// The reply proves a session was registered; wait for the global counter to
	// reflect it before closing the control connection.
	deadline := time.Now().Add(2 * time.Second)
	for udp.ActiveSessions.Load() <= baseline && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if udp.ActiveSessions.Load() <= baseline {
		t.Fatalf("UDP session was not registered (baseline=%d)", baseline)
	}

	// Close only the TCP control connection; keep the UDP socket open. The
	// engine must notice EOF on the control connection itself.
	if err := ctrl.Close(); err != nil {
		t.Fatalf("close control connection: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if udp.ActiveSessions.Load() <= baseline {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("UDP session still active %s after control TCP close (baseline=%d cur=%d)",
		5*time.Second, baseline, udp.ActiveSessions.Load())
}
