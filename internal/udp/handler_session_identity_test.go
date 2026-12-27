package udp

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"testing"
	"time"
)

// A caller can miss getSession, then enter singleflight after the previous
// flight returned and was forgotten. The callback must re-check the session map
// and reuse the existing session instead of dialing a duplicate and overwriting
// the map entry (which orphans the old relay/session).
func TestHandleGenericUDP_ReusesExistingSession(t *testing.T) {
	h := &Handler{stopCh: make(chan struct{}), allowProxy: false}
	h.initShards()

	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41000}
	const targetIP = "127.0.0.1"
	const targetPort = 5300
	key := sessionKeyFor(clientAddr, targetIP, targetPort)

	pipeA, pipeB := net.Pipe()
	defer pipeA.Close()
	defer pipeB.Close()

	existing := &udpSession{
		flowID:     1,
		log:        slog.With("flow", 1),
		timeout:    time.Minute,
		clientAddr: clientAddr,
		key:        key,
	}
	existing.snap.Store(&udpOutbound{conn: pipeA, framed: false})
	h.setSession(key, existing)

	gotPayload := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 64)
		n, err := pipeB.Read(buf)
		if err != nil {
			gotPayload <- nil
			return
		}
		gotPayload <- append([]byte(nil), buf[:n]...)
	}()

	payload := []byte("reuse-me")
	fullData := append([]byte{0, 0, 0}, socks5UDPHeaderForTest(targetIP, targetPort)...)
	fullData = append(fullData, payload...)
	h.handleGenericUDP(context.Background(), payload, fullData, clientAddr, targetIP, targetPort, "")

	select {
	case got := <-gotPayload:
		if !bytes.Equal(got, payload) {
			t.Fatalf("existing session got payload %q, want %q", got, payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet was not forwarded through the existing session")
	}

	cur, ok := h.getSession(key)
	if !ok {
		t.Fatal("session disappeared from map")
	}
	if cur != existing {
		t.Fatal("singleflight callback overwrote the existing session instead of reusing it")
	}
}

func socks5UDPHeaderForTest(ip string, port int) []byte {
	v4 := net.ParseIP(ip).To4()
	return append([]byte{0x01, v4[0], v4[1], v4[2], v4[3], byte(port >> 8), byte(port)})
}

// A stale pipeDownstream/dropSession defer must only delete the session it
// belongs to; it must never remove a newer session that reused the same key.
func TestSessionMap_IdentityProtectedDelete(t *testing.T) {
	h := &Handler{stopCh: make(chan struct{})}
	h.initShards()

	clientAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42000}
	key := sessionKeyFor(clientAddr, "203.0.113.9", 443)

	oldSess := &udpSession{flowID: 10, log: slog.With("flow", 10), clientAddr: clientAddr, key: key}
	newSess := &udpSession{flowID: 11, log: slog.With("flow", 11), clientAddr: clientAddr, key: key}

	if cur := h.setSession(key, oldSess); cur != nil {
		t.Fatalf("unexpected existing session on first insert: %v", cur)
	}
	// Occupied slot must not be overwritten; the existing session is returned.
	if cur := h.setSession(key, newSess); cur != oldSess {
		t.Fatalf("setSession on occupied key returned %p, want existing %p", cur, oldSess)
	}
	if cur, ok := h.getSession(key); !ok || cur != oldSess {
		t.Fatal("setSession overwrote an occupied session slot")
	}

	// Stale identity trying to delete: must not touch the current entry.
	h.deleteSession(key, newSess)
	if cur, ok := h.getSession(key); !ok || cur != oldSess {
		t.Fatal("stale deleteSession removed a different session")
	}

	h.deleteSession(key, oldSess)
	if h.hasSession(key) {
		t.Fatal("matching deleteSession did not remove the session")
	}
}
