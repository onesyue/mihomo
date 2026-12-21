package outbound

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

type multiPortDNATRelay struct {
	fronts  []*net.UDPConn
	ports   []uint16
	blocked []atomic.Bool
	rxCount []atomic.Int64
	dest    *net.UDPAddr

	mu      sync.Mutex
	clients map[string]*dnatClientSession
	wg      sync.WaitGroup
}

type dnatClientSession struct {
	back         *net.UDPConn
	clientAddr   net.UDPAddr
	lastFrontIdx atomic.Int32
}

func newMultiPortDNATRelay(t *testing.T, dest *net.UDPAddr, count int) *multiPortDNATRelay {
	t.Helper()
	r := &multiPortDNATRelay{
		fronts:  make([]*net.UDPConn, count),
		ports:   make([]uint16, count),
		blocked: make([]atomic.Bool, count),
		rxCount: make([]atomic.Int64, count),
		dest:    dest,
		clients: make(map[string]*dnatClientSession),
	}
	for i := range count {
		front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		require.NoError(t, err)
		r.fronts[i] = front
		r.ports[i] = uint16(front.LocalAddr().(*net.UDPAddr).Port)
		r.wg.Add(1)
		go r.frontLoop(i, front)
	}
	t.Cleanup(func() {
		for _, front := range r.fronts {
			_ = front.Close()
		}
		r.mu.Lock()
		for _, sess := range r.clients {
			_ = sess.back.Close()
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return r
}

func (r *multiPortDNATRelay) PortsSpec() string {
	out := ""
	for i, p := range r.ports {
		if i > 0 {
			out += ","
		}
		out += fmt.Sprintf("%d", p)
	}
	return out
}

func (r *multiPortDNATRelay) SetPortBlocked(port int, blocked bool) {
	for i, p := range r.ports {
		if int(p) == port {
			r.blocked[i].Store(blocked)
		}
	}
}

func (r *multiPortDNATRelay) PortRxPackets(port int) int64 {
	for i, p := range r.ports {
		if int(p) == port {
			return r.rxCount[i].Load()
		}
	}
	return 0
}

func (r *multiPortDNATRelay) frontLoop(idx int, front *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.blocked[idx].Load() {
			continue
		}
		r.rxCount[idx].Add(1)
		key := src.String()

		r.mu.Lock()
		sess, ok := r.clients[key]
		if !ok {
			back, dialErr := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, r.dest)
			if dialErr != nil {
				r.mu.Unlock()
				continue
			}
			sess = &dnatClientSession{
				back:       back,
				clientAddr: *src,
			}
			sess.lastFrontIdx.Store(int32(idx))
			r.clients[key] = sess
			r.wg.Add(1)
			go func(s *dnatClientSession) {
				defer r.wg.Done()
				rbuf := make([]byte, 65535)
				for {
					rn, rerr := s.back.Read(rbuf)
					if rerr != nil {
						return
					}
					fIdx := int(s.lastFrontIdx.Load())
					if r.blocked[fIdx].Load() {
						continue
					}
					_, _ = r.fronts[fIdx].WriteToUDP(rbuf[:rn], &s.clientAddr)
				}
			}(sess)
		} else {
			sess.lastFrontIdx.Store(int32(idx))
		}
		r.mu.Unlock()

		_, _ = sess.back.Write(buf[:n])
	}
}

func TestPickDifferentHY2PortAndDeduplication(t *testing.T) {
	_, ok := pickDifferentHY2Port(nil, 443)
	require.False(t, ok)
	_, ok = pickDifferentHY2Port([]uint16{443}, 443)
	require.False(t, ok)
	_, ok = pickDifferentHY2Port([]uint16{443, 443}, 443)
	require.False(t, ok)

	ports := []uint16{20001, 20002, 20003}
	counts := map[uint16]int{}
	for range 300 {
		got, ok := pickDifferentHY2Port(ports, 20002)
		require.True(t, ok)
		require.NotEqual(t, uint16(20002), got, "reactive hop must strictly avoid currentUDPAddr.Port")
		counts[got]++
	}
	require.Greater(t, counts[20001], 80)
	require.Greater(t, counts[20003], 80)

	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-ports-dedup",
		Server:         "127.0.0.1",
		Port:           443,
		Ports:          "20001-20003,20002-20004",
		Password:       "pw",
		SkipCertVerify: true,
	})
	require.NoError(t, err)
	defer out.Close()
	require.Equal(t, []uint16{20001, 20002, 20003, 20004}, out.serverPorts)
}

func TestHY2ReactivePortHoppingZeroDropAt2500msWithoutClosingQUICOrLeakingGoroutines(t *testing.T) {
	// Assert exact production thresholds remain intact: 2.5s hop, 1.5s cooldown < 15s dead-path eviction.
	require.Equal(t, 2500*time.Millisecond, hy2ReactiveHopThreshold)
	require.Equal(t, 1500*time.Millisecond, hy2ReactiveHopCooldown)
	require.Equal(t, 15*time.Second, hy2DeadPathTimeout)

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
				_, _ = io.Copy(conn, conn)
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

	relay := newMultiPortDNATRelay(t, srvUDP.LocalAddr().(*net.UDPAddr), 3)
	baselineGoroutines := runtime.NumGoroutine()

	// Configure HopInterval=60s so sing-quic's blind periodic hopLoop CANNOT fire
	// during this test; ONLY mihomo's 2.5s reactive port-hopper can rescue the session!
	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-reactive-zerodrop",
		Server:         "127.0.0.1",
		Port:           int(relay.ports[0]),
		Ports:          relay.PortsSpec(),
		HopInterval:    "60",
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.Close() })

	meta := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAddr.Addr(),
		DstPort: echoAddr.Port(),
	}

	// 1) Open multiplexed Stream A and establish baseline traffic on the initial port.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	streamA, err := out.DialContext(ctx, meta)
	require.NoError(t, err)
	defer streamA.Close()

	const warmMsg = "stream-a-before-port-blackhole"
	_, err = streamA.Write([]byte(warmMsg))
	require.NoError(t, err)
	warmReply := make([]byte, len(warmMsg))
	_, err = io.ReadFull(streamA, warmReply)
	require.NoError(t, err)
	require.Equal(t, warmMsg, string(warmReply))

	qcBefore := out.activeQuicConn.Load()
	require.NotNil(t, qcBefore)
	initialPort := qcBefore.RemoteAddr().(*net.UDPAddr).Port
	require.Contains(t, relay.ports, uint16(initialPort))

	// 2) Blackhole ONLY initialPort mid-session while Stream A is open AND a new Stream B dials.
	relay.SetPortBlocked(initialPort, true)

	streamB, err := out.DialContext(ctx, meta)
	require.NoError(t, err)
	defer streamB.Close()

	start := time.Now()
	const msgA = "mid-session-stream-a-zero-drop!"
	const msgB = "new-stream-b-zero-drop-hopped!"

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, werr := streamA.Write([]byte(msgA)); werr != nil {
			errCh <- werr
			return
		}
		buf := make([]byte, len(msgA))
		if _, rerr := io.ReadFull(streamA, buf); rerr != nil {
			errCh <- rerr
			return
		}
		if string(buf) != msgA {
			errCh <- fmt.Errorf("streamA mismatch: %q", string(buf))
		}
	}()
	go func() {
		defer wg.Done()
		if _, werr := streamB.Write([]byte(msgB)); werr != nil {
			errCh <- werr
			return
		}
		buf := make([]byte, len(msgB))
		if _, rerr := io.ReadFull(streamB, buf); rerr != nil {
			errCh <- rerr
			return
		}
		if string(buf) != msgB {
			errCh <- fmt.Errorf("streamB mismatch: %q", string(buf))
		}
	}()
	wg.Wait()
	close(errCh)
	for streamErr := range errCh {
		require.NoError(t, streamErr)
	}
	elapsed := time.Since(start)

	// Must hop reactively around 2.5s + PTO (strictly >= 2.4s and well below 15s dead-path eviction / 60s hopLoop).
	require.GreaterOrEqual(t, elapsed, 2400*time.Millisecond)
	require.Less(t, elapsed, 11*time.Second)

	qcAfter := out.activeQuicConn.Load()
	require.Same(t, qcBefore, qcAfter, "QUIC connection must survive in place with zero stream drops")
	require.NoError(t, qcAfter.Context().Err())
	hoppedPort := qcAfter.RemoteAddr().(*net.UDPAddr).Port
	require.NotEqual(t, initialPort, hoppedPort, "SetRemoteAddr must switch away from blackholed port")
	require.Contains(t, relay.ports, uint16(hoppedPort))
	require.Greater(t, relay.PortRxPackets(hoppedPort), int64(0), "packets must flow over the new port")

	// 3) Close streams and outbound, verifying background watcher exits on qc.Context().Done() with zero leaks.
	_ = streamA.Close()
	_ = streamB.Close()
	require.NoError(t, out.Close())
	require.Error(t, qcBefore.Context().Err())

	require.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= baselineGoroutines+2
	}, 2*time.Second, 20*time.Millisecond, "reactive port-hop watcher must exit cleanly without leaking goroutines")
}

func TestHY2PreDialAndConcurrentReactiveHopCooldown(t *testing.T) {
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
				_, _ = io.Copy(conn, conn)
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
			MaxIdleTimeout:          30 * time.Second,
		},
		UDPTimeout: 30 * time.Second,
		Handler:    localEchoHY2Handler{},
		UdpMTU:     defaultHY2UDPMTU,
	})
	require.NoError(t, err)
	svc.UpdateUsers([]string{"u1"}, []string{"pass-secret"})
	require.NoError(t, svc.Start(srvUDP))
	defer svc.Close()

	relay := newMultiPortDNATRelay(t, srvUDP.LocalAddr().(*net.UDPAddr), 4)
	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-predial-cooldown",
		Server:         "127.0.0.1",
		Port:           int(relay.ports[0]),
		Ports:          relay.PortsSpec(),
		HopInterval:    "60",
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	out.reactiveHopThreshold = 80 * time.Millisecond
	out.reactiveHopCooldown = 250 * time.Millisecond
	defer out.Close()

	meta := &C.Metadata{NetWork: C.TCP, DstIP: echoAddr.Addr(), DstPort: echoAddr.Port()}
	warm, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	_, err = warm.Write([]byte("ok"))
	require.NoError(t, err)
	var two [2]byte
	_, err = io.ReadFull(warm, two[:])
	require.NoError(t, err)

	qc := out.activeQuicConn.Load()
	require.NotNil(t, qc)
	p0 := qc.RemoteAddr().(*net.UDPAddr).Port

	// Block p0 and send bytes on warm stream so UnansweredAckElicitingDuration starts ticking.
	relay.SetPortBlocked(p0, true)
	_, err = warm.Write([]byte("trigger-unanswered"))
	require.NoError(t, err)
	time.Sleep(110 * time.Millisecond)

	// Hammer maybeReactivePortHop concurrently from 16 goroutines: CAS cooldown guarantees
	// AT MOST ONE hop fires within the 250ms cooldown window (unless watcher already hopped once).
	var hops atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out.maybeReactivePortHop(qc) {
				hops.Add(1)
			}
		}()
	}
	wg.Wait()
	require.LessOrEqual(t, hops.Load(), int32(1), "cooldown CAS must prevent concurrent port-hop thrashing")
	require.NotEqual(t, p0, qc.RemoteAddr().(*net.UDPAddr).Port)
	_ = warm.Close()
}

func TestHY2DeadPathEvictionPropagatesHandshakeCallbackFailure(t *testing.T) {
	origDead := hy2DeadPathTimeout
	hy2DeadPathTimeout = 100 * time.Millisecond
	t.Cleanup(func() { hy2DeadPathTimeout = origDead })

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
				_, _ = io.Copy(conn, conn)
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
		Name:           "hy2-evict-cb-test",
		Server:         relayAP.Addr().String(),
		Port:           int(relayAP.Port()),
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	meta := &C.Metadata{NetWork: C.TCP, DstIP: echoAddr.Addr(), DstPort: echoAddr.Port()}
	warm, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	_, err = warm.Write([]byte("w"))
	require.NoError(t, err)
	var one [1]byte
	_, err = warm.Read(one[:])
	require.NoError(t, err)
	_ = warm.Close()

	// Blackhole all UDP packets and rely purely on hy2HandshakeStreamConn's AfterFunc
	// evictQUICConn (zero SetReadDeadline on the stream!) to propagate failure to callback.
	relay.dropAll.Store(true)
	conn, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	require.True(t, N.NeedHandshake(conn))
	require.True(t, N.NeedFirstReadHandshake(conn))

	var cbCalls atomic.Int32
	var cbErr atomic.Value
	wrapped := callback.NewHandshakeCallBackConn(conn, func(err error) {
		if err != nil {
			cbErr.Store(err)
		}
		cbCalls.Add(1)
	})

	_, err = wrapped.Write([]byte("buffered-into-dead-path"))
	require.NoError(t, err)
	require.Zero(t, cbCalls.Load(), "local Write must not fire handshake callback on HY2 stream")

	_, err = wrapped.Read(one[:])
	require.Error(t, err, "evictQUICConn must unblock Read with a non-nil error")
	_ = wrapped.Close()

	require.Equal(t, int32(1), cbCalls.Load())
	storedErr, ok := cbErr.Load().(error)
	require.True(t, ok && storedErr != nil, "evictQUICConn failure must propagate non-nil error to handshake callback")
}
