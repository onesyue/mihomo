package tunnel_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/stretchr/testify/require"
)

type needHandshakeBannerConn struct {
	net.Conn
	needHandshake atomic.Bool
}

func (c *needHandshakeBannerConn) NeedHandshake() bool {
	return c.needHandshake.Load()
}

func (c *needHandshakeBannerConn) Write(p []byte) (int, error) {
	c.needHandshake.Store(false)
	if len(p) == 0 {
		return 0, nil
	}
	return c.Conn.Write(p)
}

type serverFirstTestOutbound struct {
	*outbound.Base
	targetAddr string
}

func (o *serverFirstTestOutbound) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", o.targetAddr)
	if err != nil {
		return nil, err
	}
	wrapped := &needHandshakeBannerConn{Conn: raw}
	wrapped.needHandshake.Store(true)
	return outbound.NewConn(wrapped, o), nil
}

func TestHandleTCPConnEliminates200msPeekStallOnNeedHandshakeServerFirstFlow(t *testing.T) {
	// Server-speaks-first listener (e.g. SSH-2.0 banner before client sends any byte).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	const banner = "SSH-2.0-YueServerFirst\r\n"
	go func() {
		for {
			srv, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte(banner))
				_, _ = io.Copy(c, c)
			}(srv)
		}
	}()

	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origMode := tunnel.Mode()
	origStatus := tunnel.Status()
	t.Cleanup(func() {
		tunnel.UpdateProxies(origProxies, origProviders)
		tunnel.SetMode(origMode)
		switch origStatus {
		case tunnel.Running:
			tunnel.OnRunning()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnSuspend()
		}
	})

	out := &serverFirstTestOutbound{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "hy2-need-hs", Type: C.Hysteria2}),
		targetAddr: ln.Addr().String(),
	}
	proxy := adapter.NewProxy(out)
	tunnel.UpdateProxies(map[string]C.Proxy{"GLOBAL": proxy, "DIRECT": proxy, "hy2-need-hs": proxy}, map[string]P.ProxyProvider{})
	tunnel.SetMode(tunnel.Global)
	tunnel.OnRunning()

	clientSide, tunnelSide := net.Pipe()
	defer clientSide.Close()

	done := make(chan struct{})
	meta := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.SOCKS5,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 54321,
		Host:    "ssh.yue.test",
		DstPort: 22,
	}

	started := time.Now()
	go func() {
		defer close(done)
		tunnel.Tunnel.HandleTCPConn(tunnelSide, meta)
	}()

	// Client sends ZERO bytes and immediately reads the server's banner.
	// With the old 200ms peekMutex SetReadDeadline stall removed, the banner must
	// arrive well under 80ms instead of blocking >= 200ms.
	require.NoError(t, clientSide.SetReadDeadline(time.Now().Add(time.Second)))
	got := make([]byte, len(banner))
	_, err = io.ReadFull(clientSide, got)
	require.NoError(t, err)
	elapsed := time.Since(started)

	require.Equal(t, banner, string(got))
	require.Less(t, elapsed, 100*time.Millisecond, "NeedHandshake flow must not stall 200ms waiting for client first byte")

	_ = clientSide.Close()
	<-done
}
