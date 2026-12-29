package outbound

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	snet "github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

type tcpAndUDPEchoHY2Handler struct{}

func (tcpAndUDPEchoHY2Handler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	defer conn.Close()
	target, err := net.DialTimeout("tcp", metadata.Destination.String(), 2*time.Second)
	if err != nil {
		return err
	}
	defer target.Close()
	return bufio.CopyConn(ctx, conn, target)
}

func (tcpAndUDPEchoHY2Handler) NewPacketConnection(ctx context.Context, conn snet.PacketConn, _ M.Metadata) error {
	defer conn.Close()
	rwOpts := snet.ReadWaitOptions{}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		buff := rwOpts.NewPacketBuffer()
		dest, err := conn.ReadPacket(buff)
		if err != nil {
			buff.Release()
			return err
		}
		rwOpts.PostReturn(buff)
		if err := conn.WritePacket(buff, dest); err != nil {
			return err
		}
	}
}

func startLocalTCPAndUDPEchoHY2Env(t *testing.T) (srvAddr netip.AddrPort, tcpEchoAddr netip.AddrPort) {
	t.Helper()

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpEchoAddr = netip.MustParseAddrPort(echoLn.Addr().String())

	cert := generateSelfSignedTLS(t)
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srvUDP.Close() })

	svc, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context:   context.Background(),
		Logger:    log.SingLogger,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		QUICConfig: &quic.Config{
			InitialPacketSize:       1350,
			DisablePathMTUDiscovery: true,
			MaxIdleTimeout:          120 * time.Second,
		},
		UDPTimeout: 30 * time.Second,
		Handler:    tcpAndUDPEchoHY2Handler{},
		UdpMTU:     defaultHY2UDPMTU,
	})
	require.NoError(t, err)
	svc.UpdateUsers([]string{"u1"}, []string{"idle-scavenge-pass"})
	require.NoError(t, svc.Start(srvUDP))
	t.Cleanup(func() { _ = svc.Close() })

	return srvUDP.LocalAddr().(*net.UDPAddr).AddrPort(), tcpEchoAddr
}

func hasArmedIdleTimer(h *Hysteria2) bool {
	h.idleTimerMu.Lock()
	defer h.idleTimerMu.Unlock()
	return h.idleTimer != nil
}

func TestHY2IdleSessionScavengeLifecycleActiveRetentionAndAutoRedial(t *testing.T) {
	srvAP, echoAP := startLocalTCPAndUDPEchoHY2Env(t)

	rawOut, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-idle-scavenge-test",
		Server:         srvAP.Addr().String(),
		Port:           int(srvAP.Port()),
		Password:       "idle-scavenge-pass",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	require.Equal(t, 90*time.Second, rawOut.idleSessionTimeout)
	// Verify 0 Hz before any connection is opened.
	require.False(t, hasArmedIdleTimer(rawOut), "idle timer must be 0 Hz before first dial")

	// Shorten instance idle timeout so real time.AfterFunc transitions can be tested deterministically.
	rawOut.idleSessionTimeout = 80 * time.Millisecond
	wrapped := NewAutoCloseProxyAdapter(rawOut)
	defer wrapped.Close()

	tcpMeta := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAP.Addr(),
		DstPort: echoAP.Port(),
	}
	udpMeta := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   echoAP.Addr(),
		DstPort: echoAP.Port(),
	}

	// 1) Active TCP stream (activeConns == 1) MUST NOT be scavenged even across 3x idleSessionTimeout.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn1, err := wrapped.DialContext(ctx, tcpMeta)
	require.NoError(t, err)
	require.Equal(t, int32(1), rawOut.activeConns.Load())

	_, err = conn1.Write([]byte("ping-before-hold"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	n, err := conn1.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "ping-before-hold", string(buf[:n]))

	qc1 := rawOut.activeQuicConn.Load()
	require.NotNil(t, qc1)
	require.NoError(t, qc1.Context().Err())

	time.Sleep(240 * time.Millisecond) // 3 * idleSessionTimeout while stream is still open!
	require.Same(t, qc1, rawOut.activeQuicConn.Load(), "QUIC session must NEVER be scavenged while activeConns > 0")
	require.NoError(t, qc1.Context().Err())

	_, err = conn1.Write([]byte("ping-after-hold"))
	require.NoError(t, err)
	n, err = conn1.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "ping-after-hold", string(buf[:n]))

	// 2) Closing the last active TCP stream drops activeConns -> 0, arms the AfterFunc
	//    scavenger, closes qc1 after idleSessionTimeout, and returns to 0 Hz (idleTimer == nil).
	require.NoError(t, conn1.Close())
	require.NoError(t, conn1.Close(), "duplicate Close() must be idempotent and never underflow activeConns")
	require.Equal(t, int32(0), rawOut.activeConns.Load())

	require.Eventually(t, func() bool {
		return rawOut.activeQuicConn.Load() == nil && qc1.Context().Err() != nil && !hasArmedIdleTimer(rawOut)
	}, 2*time.Second, 10*time.Millisecond, "idle QUIC session must be scavenged and return to 0 Hz after idleSessionTimeout")

	// 3) Next TCP DialContext transparently auto-redials a brand-new QUIC session (qc2 != qc1).
	conn2, err := wrapped.DialContext(ctx, tcpMeta)
	require.NoError(t, err)
	_, err = conn2.Write([]byte("redial-after-scavenge"))
	require.NoError(t, err)
	n, err = conn2.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "redial-after-scavenge", string(buf[:n]))

	qc2 := rawOut.activeQuicConn.Load()
	require.NotNil(t, qc2)
	require.NotSame(t, qc1, qc2)
	require.NoError(t, conn2.Close())

	// 4) Active UDP PacketConn (activeConns == 1) also keeps qc2 alive across >2.5x idleSessionTimeout,
	//    and closing the UDP PacketConn scavenges qc2 cleanly; subsequent UDP ListenPacketContext auto-redials qc3!
	pc1, err := wrapped.ListenPacketContext(ctx, udpMeta)
	require.NoError(t, err)
	require.Equal(t, int32(1), rawOut.activeConns.Load())
	_, err = pc1.WriteTo([]byte("udp-keep-open"), net.UDPAddrFromAddrPort(echoAP))
	require.NoError(t, err)
	require.NoError(t, pc1.SetReadDeadline(time.Now().Add(2*time.Second)))
	un, _, err := pc1.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "udp-keep-open", string(buf[:un]))

	time.Sleep(220 * time.Millisecond)
	require.Same(t, qc2, rawOut.activeQuicConn.Load(), "active UDP PacketConn must prevent idle scavenging")
	require.NoError(t, pc1.Close())
	require.NoError(t, pc1.Close(), "duplicate PacketConn Close() must be idempotent")
	require.Equal(t, int32(0), rawOut.activeConns.Load())

	require.Eventually(t, func() bool {
		return rawOut.activeQuicConn.Load() == nil && qc2.Context().Err() != nil && !hasArmedIdleTimer(rawOut)
	}, 2*time.Second, 10*time.Millisecond)

	// 5) PreWarmTransport with 0 subsequent streams also scavenges after idleSessionTimeout,
	//    and CloneForReachProbe remains compatible and leak-free.
	require.NoError(t, wrapped.(C.TransportPrewarmer).PreWarmTransport(ctx))
	qcWarm := rawOut.activeQuicConn.Load()
	require.NotNil(t, qcWarm)
	require.Equal(t, int32(0), rawOut.activeConns.Load())
	require.Eventually(t, func() bool {
		return rawOut.activeQuicConn.Load() == nil && qcWarm.Context().Err() != nil && !hasArmedIdleTimer(rawOut)
	}, 2*time.Second, 10*time.Millisecond)

	clone, err := CloneForReachProbe(rawOut, srvAP.Addr())
	require.NoError(t, err)
	require.NoError(t, clone.Close())
}

func TestHY2IdleSessionScavengeConcurrentBoundaryRace(t *testing.T) {
	srvAP, echoAP := startLocalTCPAndUDPEchoHY2Env(t)

	rawOut, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-idle-scavenge-race",
		Server:         srvAP.Addr().String(),
		Port:           int(srvAP.Port()),
		Password:       "idle-scavenge-pass",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	// Aggressive 4ms idle timeout to force scavengeIdleTransport to collide
	// repeatedly with concurrent DialContext / ListenPacketContext / Close calls!
	rawOut.idleSessionTimeout = 4 * time.Millisecond
	wrapped := NewAutoCloseProxyAdapter(rawOut)
	defer wrapped.Close()

	tcpMeta := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAP.Addr(),
		DstPort: echoAP.Port(),
	}
	udpMeta := &C.Metadata{
		NetWork: C.UDP,
		DstIP:   echoAP.Addr(),
		DstPort: echoAP.Port(),
	}

	const goroutines = 12
	const rounds = 8
	var failures atomic.Int32
	var firstErr atomic.Pointer[error]
	recordErr := func(err error) {
		if err == nil {
			return
		}
		failures.Add(1)
		firstErr.CompareAndSwap(nil, &err)
	}

	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			buf := make([]byte, 64)
			for r := range rounds {
				if r%3 == 0 {
					time.Sleep(time.Duration(worker%5) * time.Millisecond)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				if (worker+r)%4 == 0 {
					pc, dialErr := wrapped.ListenPacketContext(ctx, udpMeta)
					if dialErr != nil {
						cancel()
						recordErr(fmt.Errorf("udp dial: %w", dialErr))
						continue
					}
					msg := fmt.Sprintf("u-%d-%d", worker, r)
					if _, wErr := pc.WriteTo([]byte(msg), net.UDPAddrFromAddrPort(echoAP)); wErr != nil {
						_ = pc.Close()
						cancel()
						recordErr(fmt.Errorf("udp write: %w", wErr))
						continue
					}
					_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, _, rErr := pc.ReadFrom(buf)
					_ = pc.Close()
					cancel()
					if rErr != nil || string(buf[:n]) != msg {
						recordErr(fmt.Errorf("udp read err=%v got=%q want=%q", rErr, string(buf[:max(0, n)]), msg))
					}
					continue
				}

				conn, dialErr := wrapped.DialContext(ctx, tcpMeta)
				if dialErr != nil {
					cancel()
					recordErr(fmt.Errorf("tcp dial: %w", dialErr))
					continue
				}
				msg := fmt.Sprintf("t-%d-%d", worker, r)
				if _, wErr := conn.Write([]byte(msg)); wErr != nil {
					_ = conn.Close()
					cancel()
					recordErr(fmt.Errorf("tcp write: %w", wErr))
					continue
				}
				n, rErr := conn.Read(buf)
				_ = conn.Close()
				cancel()
				if rErr != nil || string(buf[:n]) != msg {
					recordErr(fmt.Errorf("tcp read err=%v got=%q want=%q", rErr, string(buf[:max(0, n)]), msg))
				}
			}
		}(g)
	}
	wg.Wait()

	if errPtr := firstErr.Load(); errPtr != nil {
		t.Fatalf("concurrent dial/scavenge race saw %d failures; first: %v", failures.Load(), *errPtr)
	}
	require.Zero(t, rawOut.activeConns.Load())
	require.Eventually(t, func() bool {
		return rawOut.activeQuicConn.Load() == nil && !hasArmedIdleTimer(rawOut)
	}, 2*time.Second, 5*time.Millisecond)
}
