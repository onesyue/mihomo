package socks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	authStore "github.com/metacubex/mihomo/listener/auth"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/stretchr/testify/require"
)

type fakeInboundPacket struct {
	data []byte
	addr net.Addr
	put  func()
}

type fakeEnhancePacketConn struct {
	localAddr net.Addr
	ch        chan fakeInboundPacket
	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeEnhancePacketConn() *fakeEnhancePacketConn {
	return &fakeEnhancePacketConn{
		localAddr: &net.UDPAddr{IP: net.IPv4zero, Port: 17890},
		ch:        make(chan fakeInboundPacket, 16),
		closed:    make(chan struct{}),
	}
}

func (c *fakeEnhancePacketConn) WaitReadFrom() ([]byte, func(), net.Addr, error) {
	select {
	case <-c.closed:
		return nil, nil, nil, net.ErrClosed
	case pkt := <-c.ch:
		return pkt.data, pkt.put, pkt.addr, nil
	}
}

func (c *fakeEnhancePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	data, put, addr, err := c.WaitReadFrom()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, data)
	if put != nil {
		put()
	}
	return n, addr, nil
}

func (c *fakeEnhancePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

func (c *fakeEnhancePacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *fakeEnhancePacketConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *fakeEnhancePacketConn) SetDeadline(_ time.Time) error      { return nil }
func (c *fakeEnhancePacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *fakeEnhancePacketConn) SetWriteDeadline(_ time.Time) error { return nil }

type fakeListenConfig struct {
	pc net.PacketConn
}

func (f fakeListenConfig) Listen(_ context.Context, _, _ string) (net.Listener, error) {
	return nil, errors.New("unexpected TCP listen")
}

func (f fakeListenConfig) ListenPacket(_ context.Context, _, _ string) (net.PacketConn, error) {
	return f.pc, nil
}

type recordedTunnel struct {
	packets chan C.UDPPacket
}

func newRecordedTunnel() *recordedTunnel {
	return &recordedTunnel{packets: make(chan C.UDPPacket, 16)}
}

func (t *recordedTunnel) HandleTCPConn(conn net.Conn, _ *C.Metadata) {
	_ = conn.Close()
}

func (t *recordedTunnel) HandleUDPPacket(pkt C.UDPPacket, _ *C.Metadata) {
	t.packets <- pkt
}

func (t *recordedTunnel) NatTable() C.NatTable { return nil }

func saveInboundGlobals(t *testing.T) {
	t.Helper()
	origAllowed := inbound.AllowedIPs()
	origDisallowed := inbound.DisAllowedIPs()
	origSkipAuth := inbound.SkipAuthPrefixes()
	origAuth := authStore.Default.Authenticator()
	t.Cleanup(func() {
		inbound.SetAllowedIPs(origAllowed)
		inbound.SetDisAllowedIPs(origDisallowed)
		inbound.SetSkipAuthPrefixes(origSkipAuth)
		authStore.Default.SetAuthenticator(origAuth)
	})
}

func buildSocks5UDPPacket(t *testing.T, payload []byte) []byte {
	t.Helper()
	target := socks5.ParseAddr("8.8.8.8:53")
	require.NotNil(t, target)
	pkt, err := socks5.EncodeUDPPacket(target, payload)
	require.NoError(t, err)
	return pkt
}

func TestUDPListenerIPFilterAndBufferRelease(t *testing.T) {
	saveInboundGlobals(t)
	inbound.SetAllowedIPs([]netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("192.168.1.10/32"),
	})
	inbound.SetDisAllowedIPs(nil)
	inbound.SetSkipAuthPrefixes(nil)
	authStore.Default.SetAuthenticator(nil)

	pc := newFakeEnhancePacketConn()
	tun := newRecordedTunnel()
	ul, err := NewUDPWithConfig(LC.AuthServer{Enable: true, Listen: "0.0.0.0:17890", AuthStore: authStore.Default}, fakeListenConfig{pc: pc}, tun)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ul.Close() })

	// 1) Non-whitelisted LAN IP must be dropped silently and release buffer immediately.
	var droppedReleases atomic.Int32
	droppedDone := make(chan struct{})
	pc.ch <- fakeInboundPacket{
		data: buildSocks5UDPPacket(t, []byte("untrusted-lan")),
		addr: &net.UDPAddr{IP: net.ParseIP("192.168.1.99"), Port: 54321},
		put: func() {
			if droppedReleases.Add(1) == 1 {
				close(droppedDone)
			}
		},
	}

	select {
	case <-droppedDone:
	case <-time.After(2 * time.Second):
		t.Fatal("expected dropped packet buffer to be released")
	}
	require.Equal(t, int32(1), droppedReleases.Load())
	require.Empty(t, tun.packets, "disallowed LAN UDP packet must not reach tunnel.HandleUDPPacket")

	// 2) Whitelisted LAN IP and IPv4/IPv6 loopback must be forwarded without buffer leaks.
	for _, src := range []*net.UDPAddr{
		{IP: net.ParseIP("192.168.1.10"), Port: 54322},
		{IP: net.ParseIP("127.0.0.1"), Port: 54323},
		{IP: net.IPv6loopback, Port: 54324},
	} {
		var released atomic.Int32
		pc.ch <- fakeInboundPacket{
			data: buildSocks5UDPPacket(t, []byte("trusted")),
			addr: src,
			put:  func() { released.Add(1) },
		}

		select {
		case got := <-tun.packets:
			require.Equal(t, []byte("trusted"), got.Data())
			got.Drop()
			require.Equal(t, int32(1), released.Load(), "forwarded packet Drop() must release buffer once")
		case <-time.After(2 * time.Second):
			t.Fatalf("expected packet from %s to be forwarded", src)
		}
	}
}

func TestUDPListenerBlocksUnauthenticatedExternalWhenAuthConfigured(t *testing.T) {
	saveInboundGlobals(t)
	inbound.SetAllowedIPs([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	})
	inbound.SetDisAllowedIPs(nil)
	inbound.SetSkipAuthPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.8/32"),
	})
	authStore.Default.SetAuthenticator(auth.NewAuthenticator([]auth.AuthUser{
		{User: "alice", Pass: "secret"},
	}))

	pc := newFakeEnhancePacketConn()
	tun := newRecordedTunnel()
	ul, err := NewUDPWithConfig(LC.AuthServer{Enable: true, Listen: "0.0.0.0:17890", AuthStore: authStore.Default}, fakeListenConfig{pc: pc}, tun)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ul.Close() })

	// Unauthenticated external IP not in skip-auth-prefixes is dropped and buffer released.
	var unauthReleases atomic.Int32
	unauthDone := make(chan struct{})
	pc.ch <- fakeInboundPacket{
		data: buildSocks5UDPPacket(t, []byte("open-proxy-attempt")),
		addr: &net.UDPAddr{IP: net.ParseIP("192.168.1.50"), Port: 40001},
		put: func() {
			if unauthReleases.Add(1) == 1 {
				close(unauthDone)
			}
		},
	}
	select {
	case <-unauthDone:
	case <-time.After(2 * time.Second):
		t.Fatal("expected unauthenticated external UDP packet buffer to be released")
	}
	require.Equal(t, int32(1), unauthReleases.Load())
	require.Empty(t, tun.packets, "unauthenticated external UDP packet must be blocked when authenticator is set")

	// Loopback (127.0.0.1 and ::1) and skip-auth-prefixes IPs remain functional.
	for _, src := range []*net.UDPAddr{
		{IP: net.ParseIP("127.0.0.1"), Port: 40002},
		{IP: net.IPv6loopback, Port: 40003},
		{IP: net.ParseIP("10.0.0.8"), Port: 40004},
	} {
		var released atomic.Int32
		pc.ch <- fakeInboundPacket{
			data: buildSocks5UDPPacket(t, []byte("allowed")),
			addr: src,
			put:  func() { released.Add(1) },
		}
		select {
		case got := <-tun.packets:
			require.Equal(t, []byte("allowed"), got.Data())
			got.Drop()
			require.Equal(t, int32(1), released.Load())
		case <-time.After(2 * time.Second):
			t.Fatalf("expected packet from %s to be forwarded", src)
		}
	}
}
