package tun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKillBySrcIP_UDP_IPv4AndIPv6(t *testing.T) {
	acl := filepath.Join(t.TempDir(), "acl.txt")
	require.NoError(t, os.WriteFile(acl, []byte(""), 0o644))
	h := newKillHandler(t, acl)

	sessV4 := &tunUdpSession{closeCh: make(chan struct{}), ip: "9.9.9.9"}
	sessV6 := &tunUdpSession{closeCh: make(chan struct{}), ip: "2001:db8:9999::2"}
	sessV6Other := &tunUdpSession{closeCh: make(chan struct{}), ip: "2001:db8:9999::2"}

	h.udpSessions.Store("192.0.2.10:12345->[9.9.9.9]:443", sessV4)
	h.udpSessions.Store("[2001:db8::1]:54321->[2001:db8:9999::2]:53", sessV6)
	h.udpSessions.Store("[2001:db8::2]:54321->[2001:db8:9999::2]:53", sessV6Other)

	require.Equal(t, 1, h.KillBySrcIP("192.0.2.10"))
	select {
	case <-sessV4.closeCh:
	default:
		t.Fatal("IPv4 UDP session should be killed")
	}

	require.Equal(t, 1, h.KillBySrcIP("2001:db8::1"))
	select {
	case <-sessV6.closeCh:
	default:
		t.Fatal("IPv6 UDP session should be killed")
	}
	select {
	case <-sessV6Other.closeCh:
		t.Fatal("IPv6 UDP session from another source should stay open")
	default:
	}
}
