package outbound

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

func TestHY2UnconfirmedDeadPathBudgetClamping(t *testing.T) {
	require.Equal(t, 15*time.Second, hy2DeadPathTimeout)
	require.Equal(t, 5*time.Second, hy2UnconfirmedDeadPathBudget(15*time.Second, 2500*time.Millisecond))
	require.Equal(t, 5*time.Second, hy2UnconfirmedDeadPathBudget(15*time.Second, 1500*time.Millisecond))
	require.Equal(t, 7200*time.Millisecond, hy2UnconfirmedDeadPathBudget(15*time.Second, 3600*time.Millisecond))
	require.Equal(t, 15*time.Second, hy2UnconfirmedDeadPathBudget(15*time.Second, 9*time.Second))
	require.Equal(t, 180*time.Millisecond, hy2UnconfirmedDeadPathBudget(180*time.Millisecond, 2500*time.Millisecond))
	require.Zero(t, hy2UnconfirmedDeadPathBudget(0, 2500*time.Millisecond))
}

func TestHY2WarmUnconfirmedStreamFailsFastIn5sUnderBlackholeWhileSlowOriginSurvives(t *testing.T) {
	require.Equal(t, 15*time.Second, hy2DeadPathTimeout)

	var slowTargetDelay atomic.Int64 // nanoseconds
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [64]byte
				n, rerr := conn.Read(buf[:])
				if rerr != nil {
					return
				}
				if d := time.Duration(slowTargetDelay.Load()); d > 0 {
					time.Sleep(d)
				}
				_, _ = conn.Write(buf[:n])
			}(c)
		}
	}()
	echoAddr := netip.MustParseAddrPort(echoLn.Addr().String())

	cert := generateSelfSignedTLS(t)
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer srvUDP.Close()

	svc, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context:   context.Background(),
		Logger:    log.SingLogger,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		QUICConfig: &quic.Config{
			InitialPacketSize:       1350,
			DisablePathMTUDiscovery: true,
			MaxIdleTimeout:          60 * time.Second,
		},
		UDPTimeout: 30 * time.Second,
		Handler:    localEchoHY2Handler{},
		UdpMTU:     defaultHY2UDPMTU,
	})
	require.NoError(t, err)
	svc.UpdateUsers([]string{"u1"}, []string{"pass-secret"})
	require.NoError(t, svc.Start(srvUDP))
	defer svc.Close()

	relay := newSwitchableUDPRelay(t, srvUDP.LocalAddr().(*net.UDPAddr))
	relayAP := relay.AddrPort()

	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-fast-unconfirmed-deadpath",
		Server:         relayAP.Addr().String(),
		Port:           int(relayAP.Port()),
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	meta := &C.Metadata{NetWork: C.TCP, DstIP: echoAddr.Addr(), DstPort: echoAddr.Port()}

	// 1) Warm up the shared QUIC 1-RTT connection.
	warmConn, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	_, err = warmConn.Write([]byte("warm"))
	require.NoError(t, err)
	var warmBuf [4]byte
	_, err = io.ReadFull(warmConn, warmBuf[:])
	require.NoError(t, err)
	require.Equal(t, "warm", string(warmBuf[:]))
	_ = warmConn.Close()

	qc1 := out.activeQuicConn.Load()
	require.NotNil(t, qc1)

	// 2) Live HY2 path with a slow origin (5.5s > 5.0s unconfirmed budget):
	//    because QUIC ACKs / HY2 TCPResponse frames arrive from the HY2 server,
	//    ConnectionStats().PacketsReceived advances and the stream MUST NOT be evicted at 5s!
	slowTargetDelay.Store(int64(5500 * time.Millisecond))
	slowConn, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	_, err = slowConn.Write([]byte("slow-origin"))
	require.NoError(t, err)
	slowReply := make([]byte, len("slow-origin"))
	_, err = io.ReadFull(slowConn, slowReply)
	require.NoError(t, err, "live HY2 tunnel with slow origin must keep full 15s budget once server frames arrive")
	require.Equal(t, "slow-origin", string(slowReply))
	_ = slowConn.Close()
	require.Same(t, qc1, out.activeQuicConn.Load())
	slowTargetDelay.Store(0)

	// 3) Silent UDP blackhole on warm QUIC session (zero server packets arrive even after
	//    2.5s reactive port-hop): unconfirmed stream MUST fail fast in ~5s (not 15s!).
	relay.dropAll.Store(true)
	deadConn, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)

	var cbFired atomic.Bool
	var cbErr atomic.Value
	wrapped := callback.NewHandshakeCallBackConn(deadConn, func(err error) {
		if err != nil {
			cbErr.Store(err)
		}
		cbFired.Store(true)
	})

	start := time.Now()
	_, err = wrapped.Write([]byte("blackholed-warm-stream"))
	require.NoError(t, err)
	var one [1]byte
	_, err = wrapped.Read(one[:])
	elapsed := time.Since(start)
	_ = wrapped.Close()

	require.Error(t, err)
	require.GreaterOrEqual(t, elapsed, 4800*time.Millisecond, "must allow reactive port-hop budget (>=5s) before eviction")
	require.Less(t, elapsed, 7500*time.Millisecond, "must fail fast in ~5s-6s rather than waiting full 15s hy2DeadPathTimeout")
	require.Error(t, qc1.Context().Err(), "dead warm quic.Conn must be evicted")
	require.True(t, cbFired.Load())
	require.NotNil(t, cbErr.Load(), "firstReadCallBackConn must receive non-nil error to trigger group failover")
}
