package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	snet "github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestNormalizeHY2UDPMTU(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want int
	}{
		{in: 0, want: defaultHY2UDPMTU},
		{in: -10, want: defaultHY2UDPMTU},
		{in: 1, want: minHY2UDPMTU},
		{in: 265, want: minHY2UDPMTU},
		{in: 512, want: 512},
		{in: 1000, want: 1000},
		{in: 1197, want: 1197},
		{in: 1350, want: 1350},
		{in: 1397, want: 1397},
		{in: 1400, want: maxHY2UDPMTU},
		{in: 1500, want: maxHY2UDPMTU},
		{in: 9000, want: maxHY2UDPMTU},
	} {
		require.Equal(t, tc.want, normalizeHY2UDPMTU(tc.in), "input=%d", tc.in)
	}
}

func TestHY2QuicConfigDisablesPMTUDAndFitsRelay1450MTU(t *testing.T) {
	const (
		relayMaxMTU        = 1450
		safeWireCeiling    = 1440
		maxOuterObfsHeader = 32 // Salamander 8 B / Gecko + future framing headroom
		ipv6UDPHeader      = 48 // 40 B IPv6 + 8 B UDP
	)

	for _, tc := range []struct {
		name string
		obfs string
	}{
		{name: "plain", obfs: ""},
		{name: "salamander", obfs: "salamander"},
		{name: "gecko", obfs: "gecko"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := Hysteria2Option{
				Name:           "hy2-mtu-" + tc.name,
				Server:         "127.0.0.1",
				Port:           443,
				Password:       "pass-secret",
				SkipCertVerify: true,
			}
			if tc.obfs != "" {
				opt.Obfs = tc.obfs
				opt.ObfsPassword = "obfs-secret"
			}
			out, err := NewHysteria2(opt)
			require.NoError(t, err)
			defer out.Close()

			require.NotNil(t, out.quicConfig)
			require.True(t, out.quicConfig.DisablePathMTUDiscovery, "NewHysteria2 must keep DisablePathMTUDiscovery=true after sing-quic NewClient")
			require.Equal(t, uint16(1350), out.quicConfig.InitialPacketSize)
			worstCaseWire := int(out.quicConfig.InitialPacketSize) + maxOuterObfsHeader + ipv6UDPHeader
			require.LessOrEqual(t, worstCaseWire, safeWireCeiling)
			require.Less(t, worstCaseWire, relayMaxMTU)
		})
	}

	// End-to-end verification: stream 256 KiB over Salamander and ensure no
	// client->server UDP datagram ever probes past 1350 + 8B Salamander salt.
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
		Context:            context.Background(),
		Logger:             log.SingLogger,
		SalamanderPassword: "obfs-secret",
		TLSConfig:          &tls.Config{Certificates: []tls.Certificate{cert}},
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

	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	back, err := net.DialUDP("udp4", nil, srvUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	var maxClientUDP atomic.Int64
	var clientAddr atomic.Pointer[net.UDPAddr]
	var relayWG sync.WaitGroup
	relayWG.Add(2)
	go func() {
		defer relayWG.Done()
		buf := make([]byte, 65535)
		for {
			n, src, rerr := front.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			for {
				cur := maxClientUDP.Load()
				if int64(n) <= cur || maxClientUDP.CompareAndSwap(cur, int64(n)) {
					break
				}
			}
			addrCopy := *src
			clientAddr.Store(&addrCopy)
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		defer relayWG.Done()
		buf := make([]byte, 65535)
		for {
			n, rerr := back.Read(buf)
			if rerr != nil {
				return
			}
			if dst := clientAddr.Load(); dst != nil {
				_, _ = front.WriteToUDP(buf[:n], dst)
			}
		}
	}()
	defer func() {
		_ = front.Close()
		_ = back.Close()
		relayWG.Wait()
	}()

	relayAP := front.LocalAddr().(*net.UDPAddr).AddrPort()
	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-wire-mtu-test",
		Server:         relayAP.Addr().String(),
		Port:           int(relayAP.Port()),
		Password:       "pass-secret",
		Obfs:           "salamander",
		ObfsPassword:   "obfs-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAddr.Addr(),
		DstPort: echoAddr.Port(),
	})
	require.NoError(t, err)
	defer conn.Close()

	payload := bytes.Repeat([]byte("hy2-no-frag-1450!"), 16384) // ~278 KiB across >200 QUIC packets
	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		errCh <- werr
	}()
	echoed := make([]byte, len(payload))
	_, err = io.ReadFull(conn, echoed)
	require.NoError(t, err)
	require.NoError(t, <-errCh)
	require.Equal(t, payload, echoed)

	observedMaxUDP := int(maxClientUDP.Load())
	require.Equal(t, int(hy2QuicInitialPacketSize)+salamanderSaltLen, observedMaxUDP, "client QUIC datagrams must stay clamped at 1350 + 8B Salamander without PMTUD probing to 1452")
	require.Less(t, observedMaxUDP+ipv6UDPHeader, relayMaxMTU)
}

type staticPacketDialer struct {
	pc net.PacketConn
}

func (d staticPacketDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return d.pc, nil
}

func TestHY2PacketDialerAndSalamanderSocketCapabilities(t *testing.T) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpConn.Close()

	// Shrink buffers first so we deterministically observe ConfigurePacketConnBuffers raising them.
	require.NoError(t, udpConn.SetReadBuffer(64*1024))
	require.NoError(t, udpConn.SetWriteBuffer(64*1024))
	rawBefore, err := udpConn.SyscallConn()
	require.NoError(t, err)
	rcvBefore, sndBefore := inspectSocketBufSizes(t, rawBefore)

	dialer := newHY2PacketDialer(staticPacketDialer{pc: udpConn})
	tunedPC, err := dialer.ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("127.0.0.1:443"))
	require.NoError(t, err)

	wrapped := wrapSalamanderPacketConn(tunedPC, []byte("test-salamander-psk"))
	_, isOOB := wrapped.(quic.OOBCapablePacketConn)
	require.False(t, isOOB, "Salamander wrapper must not enable UDP GSO/OOB")

	udpCtrl, ok := wrapped.(udpSocketControlConn)
	require.True(t, ok, "Salamander wrapper over *net.UDPConn must expose SetReadBuffer/SetWriteBuffer/SyscallConn")
	rawAfter, err := udpCtrl.SyscallConn()
	require.NoError(t, err)
	rcvAfter, sndAfter := inspectSocketBufSizes(t, rawAfter)
	require.Greater(t, rcvAfter, rcvBefore, "SO_RCVBUF should be increased above 64 KiB baseline")
	require.Greater(t, sndAfter, sndBefore, "SO_SNDBUF should be increased above 64 KiB baseline")

	// Also verify unwrapHY2RawPacketConn reaches *net.UDPConn inside sing-quic's GeckoPacketConn.
	geckoWrapped := hysteria2.NewGeckoConn(udpConn, []byte("gecko-psk"), 512, 1200)
	require.Same(t, udpConn, unwrapHY2RawPacketConn(geckoWrapped))
}

func TestSalamanderWireCompatibilityWithSingQuic(t *testing.T) {
	aUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer aUDP.Close()

	bUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer bUDP.Close()

	psk := []byte("shared-salamander-secret-2026")
	fastConn := wrapSalamanderPacketConn(aUDP, psk)
	refConn := hysteria2.NewSalamanderConn(bUDP, psk)

	for _, sz := range []int{1, 31, 32, 33, 512, 1452} {
		payload := make([]byte, sz)
		_, err := rand.Read(payload)
		require.NoError(t, err)

		// 1) fastConn -> sing-quic NewSalamanderConn
		n, err := fastConn.WriteTo(payload, bUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		recvBuf := make([]byte, 2048)
		rn, _, err := refConn.ReadFrom(recvBuf)
		require.NoError(t, err)
		require.Equal(t, payload, recvBuf[:rn], "fast->ref mismatch at size %d", sz)

		// 2) sing-quic NewSalamanderConn -> fastConn (even when caller supplies exact 1452B buffer!)
		n, err = refConn.WriteTo(payload, aUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		exactBuf := make([]byte, 1452)
		rn, _, err = fastConn.ReadFrom(exactBuf)
		require.NoError(t, err)
		require.Equal(t, payload, exactBuf[:rn], "ref->fast mismatch at size %d", sz)
	}
}

type switchableUDPRelay struct {
	front     *net.UDPConn
	dest      *net.UDPAddr
	dropAll   atomic.Bool
	mu        sync.Mutex
	clientMap map[string]*net.UDPConn
	wg        sync.WaitGroup
}

func newSwitchableUDPRelay(t *testing.T, dest *net.UDPAddr) *switchableUDPRelay {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	r := &switchableUDPRelay{
		front:     front,
		dest:      dest,
		clientMap: make(map[string]*net.UDPConn),
	}
	r.wg.Add(1)
	go r.frontLoop()
	t.Cleanup(func() {
		_ = front.Close()
		r.mu.Lock()
		for _, back := range r.clientMap {
			_ = back.Close()
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return r
}

func (r *switchableUDPRelay) AddrPort() netip.AddrPort {
	return r.front.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (r *switchableUDPRelay) frontLoop() {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.dropAll.Load() {
			continue
		}
		key := src.String()
		r.mu.Lock()
		back, ok := r.clientMap[key]
		if !ok {
			var dialErr error
			back, dialErr = net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, r.dest)
			if dialErr != nil {
				r.mu.Unlock()
				continue
			}
			r.clientMap[key] = back
			clientAddr := *src
			r.wg.Add(1)
			go func(b *net.UDPConn, cAddr net.UDPAddr) {
				defer r.wg.Done()
				rbuf := make([]byte, 65535)
				for {
					rn, rerr := b.Read(rbuf)
					if rerr != nil {
						return
					}
					if r.dropAll.Load() {
						continue
					}
					_, _ = r.front.WriteToUDP(rbuf[:rn], &cAddr)
				}
			}(back, clientAddr)
		}
		r.mu.Unlock()
		_, _ = back.Write(buf[:n])
	}
}

type localEchoHY2Handler struct{}

func (localEchoHY2Handler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	defer conn.Close()
	target, err := net.DialTimeout("tcp", metadata.Destination.String(), 2*time.Second)
	if err != nil {
		return err
	}
	defer target.Close()
	return bufio.CopyConn(ctx, conn, target)
}

func (localEchoHY2Handler) NewPacketConnection(_ context.Context, conn snet.PacketConn, _ M.Metadata) error {
	return conn.Close()
}

func generateSelfSignedTLS(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert
}

func TestHY2SilentBlackholeFastEvictionAndRecovery(t *testing.T) {
	origDeadTimeout := hy2DeadPathTimeout
	hy2DeadPathTimeout = 180 * time.Millisecond
	t.Cleanup(func() { hy2DeadPathTimeout = origDeadTimeout })

	// 1) Start a local TCP echo target.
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

	// 2) Start an in-process Hysteria2 server with Salamander enabled.
	cert := generateSelfSignedTLS(t)
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer srvUDP.Close()

	svc, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context:            context.Background(),
		Logger:             log.SingLogger,
		SalamanderPassword: "obfs-secret",
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
		},
		QUICConfig: &quic.Config{
			InitialPacketSize: 1200,
			MaxIdleTimeout:    120 * time.Second,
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
		Name:           "hy2-blackhole-test",
		Server:         relayAP.Addr().String(),
		Port:           int(relayAP.Port()),
		Password:       "pass-secret",
		Obfs:           "salamander",
		ObfsPassword:   "obfs-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	meta := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAddr.Addr(),
		DstPort: echoAddr.Port(),
	}

	// Step A: Initial connection succeeds and echoes payload.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel1()
	conn1, err := out.DialContext(ctx1, meta)
	require.NoError(t, err)
	_, err = conn1.Write([]byte("ping-1"))
	require.NoError(t, err)
	reply := make([]byte, 16)
	n, err := conn1.Read(reply)
	require.NoError(t, err)
	require.Equal(t, "ping-1", string(reply[:n]))
	_ = conn1.Close()

	qc1 := out.activeQuicConn.Load()
	require.NotNil(t, qc1)

	// Step B: Simulate silent network blackhole (all UDP packets dropped without OS error).
	relay.dropAll.Store(true)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	conn2, err := out.DialContext(ctx2, meta)
	require.NoError(t, err)
	start := time.Now()
	_, err = conn2.Write([]byte("into-blackhole"))
	require.NoError(t, err)
	_, err = conn2.Read(reply)
	elapsed := time.Since(start)
	_ = conn2.Close()

	require.Error(t, err, "blackholed stream must fail fast rather than waiting 120s MaxIdleTimeout")
	require.Less(t, elapsed, 2*time.Second, "dead QUIC session should be evicted promptly")
	require.Error(t, qc1.Context().Err(), "stale QUIC connection must be closed upon dead-path detection")

	// Step C: Restore network reachability and verify automatic recovery onto a new QUIC session.
	relay.dropAll.Store(false)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel3()
	conn3, err := out.DialContext(ctx3, meta)
	require.NoError(t, err)
	_, err = conn3.Write([]byte("recovered-after-handoff"))
	require.NoError(t, err)
	n, err = conn3.Read(reply[:cap(reply)])
	// Read remaining if needed:
	fullReply := append([]byte(nil), reply[:n]...)
	for len(fullReply) < len("recovered-after-handoff") {
		rn, rerr := conn3.Read(reply)
		require.NoError(t, rerr)
		fullReply = append(fullReply, reply[:rn]...)
	}
	_ = conn3.Close()
	require.Equal(t, "recovered-after-handoff", string(fullReply))

	qc2 := out.activeQuicConn.Load()
	require.NotNil(t, qc2)
	require.NotSame(t, qc1, qc2, "client must establish a fresh QUIC session after dead-path eviction")
}

type benchLoopbackPacketConn struct {
	wire    [salamanderBufSize]byte
	wireLen int
	addr    net.Addr
}

func (b *benchLoopbackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	b.wireLen = copy(b.wire[:], p)
	b.addr = addr
	return len(p), nil
}

func (b *benchLoopbackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, b.wire[:b.wireLen]), b.addr, nil
}

func (b *benchLoopbackPacketConn) Close() error                     { return nil }
func (b *benchLoopbackPacketConn) LocalAddr() net.Addr              { return b.addr }
func (b *benchLoopbackPacketConn) SetDeadline(time.Time) error      { return nil }
func (b *benchLoopbackPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (b *benchLoopbackPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestHY2IOSReceiveWindowHardCap(t *testing.T) {
	// 1) Default zero values on iOS use progressive QUIC receive windows:
	//    512 KiB -> 4 MiB stream, 1.5 MiB -> 8 MiB connection.
	iosZero := &quic.Config{}
	require.True(t, hy2ReceiveWindowsNeedIOSClamp("ios", iosZero))
	clampHY2ReceiveWindowsForGOOS("ios", iosZero)
	require.False(t, hy2ReceiveWindowsNeedIOSClamp("ios", iosZero))
	require.Equal(t, uint64(512*1024), iosZero.InitialStreamReceiveWindow)
	require.Equal(t, uint64(4<<20), iosZero.MaxStreamReceiveWindow)
	require.Equal(t, uint64(1536*1024), iosZero.InitialConnectionReceiveWindow)
	require.Equal(t, uint64(8<<20), iosZero.MaxConnectionReceiveWindow)

	// 2) Oversized external proxy-provider values (e.g., 32/64 MiB stream, 64/128 MiB conn)
	//    must be clamped to 512 KiB/4 MiB stream and 1.5 MiB/8 MiB connection on iOS
	//    so PacketTunnel stays safely under the 50 MiB Jetsam ceiling.
	iosOversized := &quic.Config{
		InitialStreamReceiveWindow:     32 << 20,
		MaxStreamReceiveWindow:         64 << 20,
		InitialConnectionReceiveWindow: 64 << 20,
		MaxConnectionReceiveWindow:     128 << 20,
	}
	require.True(t, hy2ReceiveWindowsNeedIOSClamp("ios", iosOversized))
	clampHY2ReceiveWindowsForGOOS("ios", iosOversized)
	require.False(t, hy2ReceiveWindowsNeedIOSClamp("ios", iosOversized))
	require.Equal(t, uint64(512*1024), iosOversized.InitialStreamReceiveWindow)
	require.Equal(t, uint64(4<<20), iosOversized.MaxStreamReceiveWindow)
	require.Equal(t, uint64(1536*1024), iosOversized.InitialConnectionReceiveWindow)
	require.Equal(t, uint64(8<<20), iosOversized.MaxConnectionReceiveWindow)

	// 3) Smaller explicit iOS values (e.g. 256 KiB/2 MiB stream, 1 MiB/6 MiB conn) stay intact.
	iosSmaller := &quic.Config{
		InitialStreamReceiveWindow:     256 * 1024,
		MaxStreamReceiveWindow:         2 << 20,
		InitialConnectionReceiveWindow: 1 << 20,
		MaxConnectionReceiveWindow:     6 << 20,
	}
	require.False(t, hy2ReceiveWindowsNeedIOSClamp("ios", iosSmaller))
	clampHY2ReceiveWindowsForGOOS("ios", iosSmaller)
	require.Equal(t, uint64(256*1024), iosSmaller.InitialStreamReceiveWindow)
	require.Equal(t, uint64(2<<20), iosSmaller.MaxStreamReceiveWindow)
	require.Equal(t, uint64(1<<20), iosSmaller.InitialConnectionReceiveWindow)
	require.Equal(t, uint64(6<<20), iosSmaller.MaxConnectionReceiveWindow)

	// 4) Desktop / Android targets keep mainstream 16/32 MiB+ windows untouched.
	for _, goos := range []string{"darwin", "linux", "windows", "android"} {
		cfg := &quic.Config{
			InitialStreamReceiveWindow:     16 << 20,
			MaxStreamReceiveWindow:         16 << 20,
			InitialConnectionReceiveWindow: 32 << 20,
			MaxConnectionReceiveWindow:     32 << 20,
		}
		require.False(t, hy2ReceiveWindowsNeedIOSClamp(goos, cfg))
		clampHY2ReceiveWindowsForGOOS(goos, cfg)
		require.Equal(t, uint64(16<<20), cfg.MaxStreamReceiveWindow)
		require.Equal(t, uint64(32<<20), cfg.MaxConnectionReceiveWindow)
	}
}

func TestHY2DefaultHandshakeTimeoutUnblocksResetTransportDuringStalledOffer(t *testing.T) {
	require.Equal(t, 8*time.Second, normalizeHY2HandshakeTimeout(0))
	require.Equal(t, 8*time.Second, normalizeHY2HandshakeTimeout(-5))
	require.Equal(t, 12*time.Second, normalizeHY2HandshakeTimeout(12))

	// Silent UDP blackhole server: never replies to QUIC Initial packets.
	silentUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer silentUDP.Close()
	ap := silentUDP.LocalAddr().(*net.UDPAddr).AddrPort()

	out, err := NewHysteria2(Hysteria2Option{
		Name:             "hy2-stalled-handshake-reset",
		Server:           ap.Addr().String(),
		Port:             int(ap.Port()),
		Password:         "secret",
		SkipCertVerify:   true,
		SNI:              "localhost",
		HandshakeTimeout: 0, // Omitted in YAML -> must activate async 8s pending offer!
	})
	require.NoError(t, err)
	defer out.Close()

	dialDone := make(chan error, 1)
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer dialCancel()
	go func() {
		_, derr := out.DialContext(dialCtx, &C.Metadata{
			NetWork: C.TCP,
			DstIP:   netip.MustParseAddr("127.0.0.1"),
			DstPort: 80,
		})
		dialDone <- derr
	}()

	// Give DialContext a brief moment to enter sing-quic Client.offer().
	time.Sleep(80 * time.Millisecond)

	// ResetTransport() must NOT block waiting for the 6s/8s stalled handshake:
	// async c.pending lets c.CloseWithError acquire c.connAccess.Lock() immediately.
	resetStart := time.Now()
	out.ResetTransport()
	resetElapsed := time.Since(resetStart)
	require.Less(t, resetElapsed, 500*time.Millisecond, "ResetTransport must not block behind a stalled handshake mutex")

	select {
	case derr := <-dialDone:
		require.Error(t, derr)
	case <-time.After(time.Second):
		t.Fatal("in-flight DialContext was not promptly aborted by ResetTransport")
	}
}

func TestHY2HandshakeStreamConnZeroGoroutineAfterFuncCleanup(t *testing.T) {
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

	srvAP := srvUDP.LocalAddr().(*net.UDPAddr).AddrPort()
	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-afterfunc-burst",
		Server:         srvAP.Addr().String(),
		Port:           int(srvAP.Port()),
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	meta := &C.Metadata{NetWork: C.TCP, DstIP: echoAddr.Addr(), DstPort: echoAddr.Port()}
	// Warm up the shared QUIC session first.
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer warmCancel()
	warmConn, err := out.DialContext(warmCtx, meta)
	require.NoError(t, err)
	_, err = warmConn.Write([]byte("w"))
	require.NoError(t, err)
	var one [1]byte
	_, err = warmConn.Read(one[:])
	require.NoError(t, err)
	_ = warmConn.Close()

	qc := out.activeQuicConn.Load()
	require.NotNil(t, qc)

	// Hold 32 streams actively blocked INSIDE their first hy2HandshakeStreamConn.Read:
	// with time.AfterFunc, zero dead-path watcher goroutines are spawned per stream
	// (only the 32 caller goroutines exist, not 64), and all exit once first Read returns.
	baselineGoroutines := runtime.NumGoroutine()
	const burst = 32
	writers := make([]net.Conn, 0, burst)
	readers := make([]net.Conn, 0, burst)
	entered := make(chan struct{}, burst)
	done := make(chan error, burst)
	for range burst {
		r, w := net.Pipe()
		writers = append(writers, w)
		wrapped := newHY2HandshakeStreamConn(r, out, qc, 15*time.Second)
		readers = append(readers, wrapped)
		go func(c net.Conn) {
			entered <- struct{}{}
			var buf [4]byte
			_, rerr := io.ReadFull(c, buf[:])
			done <- rerr
		}(wrapped)
	}
	defer func() {
		for _, w := range writers {
			_ = w.Close()
		}
		for _, r := range readers {
			_ = r.Close()
		}
	}()
	for range burst {
		<-entered
	}
	time.Sleep(15 * time.Millisecond)
	inFlight := runtime.NumGoroutine() - baselineGoroutines
	require.LessOrEqual(t, inFlight, burst+4, "first Read must use time.AfterFunc with zero extra watcher goroutines per stream (got +%d for %d streams)", inFlight, burst)

	for _, w := range writers {
		_, werr := w.Write([]byte("ping"))
		require.NoError(t, werr)
	}
	for range burst {
		require.NoError(t, <-done)
	}
}

func BenchmarkSalamanderPacketConn1452(b *testing.B) {
	raw := &benchLoopbackPacketConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}
	obfs := wrapSalamanderPacketConn(raw, []byte("benchmark-salamander-psk"))
	payload := bytes.Repeat([]byte{0x6a}, 1452)
	out := make([]byte, 1452)

	b.SetBytes(1452)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := obfs.WriteTo(payload, raw.addr); err != nil {
			b.Fatal(err)
		}
		if _, _, err := obfs.ReadFrom(out); err != nil {
			b.Fatal(err)
		}
	}
}

func TestHY2DesktopAndroidReceiveWindowsAndInitialCWND(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows", "android"} {
		// 1) Zero windows default to full 16/32 MiB instead of sing-quic's 8/20 MiB.
		zeroCfg := &quic.Config{}
		require.True(t, hy2ReceiveWindowsNeedNormalize(goos, zeroCfg))
		clampHY2ReceiveWindowsForGOOS(goos, zeroCfg)
		require.False(t, hy2ReceiveWindowsNeedNormalize(goos, zeroCfg))
		require.Equal(t, uint64(16<<20), zeroCfg.InitialStreamReceiveWindow)
		require.Equal(t, uint64(16<<20), zeroCfg.MaxStreamReceiveWindow)
		require.Equal(t, uint64(32<<20), zeroCfg.InitialConnectionReceiveWindow)
		require.Equal(t, uint64(32<<20), zeroCfg.MaxConnectionReceiveWindow)

		// 2) Subscription specifying only Max (e.g., 40/80 MiB) gets Initial = 16/32 MiB.
		subCfg := &quic.Config{
			MaxStreamReceiveWindow:     40 << 20,
			MaxConnectionReceiveWindow: 80 << 20,
		}
		clampHY2ReceiveWindowsForGOOS(goos, subCfg)
		require.Equal(t, uint64(16<<20), subCfg.InitialStreamReceiveWindow)
		require.Equal(t, uint64(40<<20), subCfg.MaxStreamReceiveWindow)
		require.Equal(t, uint64(32<<20), subCfg.InitialConnectionReceiveWindow)
		require.Equal(t, uint64(80<<20), subCfg.MaxConnectionReceiveWindow)

		// 3) Explicit small Max (< 16/32 MiB) clamps Initial <= Max.
		smallCfg := &quic.Config{
			InitialStreamReceiveWindow:     24 << 20,
			MaxStreamReceiveWindow:         4 << 20,
			InitialConnectionReceiveWindow: 48 << 20,
			MaxConnectionReceiveWindow:     8 << 20,
		}
		clampHY2ReceiveWindowsForGOOS(goos, smallCfg)
		require.Equal(t, uint64(4<<20), smallCfg.InitialStreamReceiveWindow)
		require.Equal(t, uint64(4<<20), smallCfg.MaxStreamReceiveWindow)
		require.Equal(t, uint64(8<<20), smallCfg.InitialConnectionReceiveWindow)
		require.Equal(t, uint64(8<<20), smallCfg.MaxConnectionReceiveWindow)

		require.Equal(t, 32, defaultHY2InitialCWNDPackets)
		require.Equal(t, 32, normalizeHY2InitialCWND(goos, 0))
		require.Equal(t, 32, normalizeHY2InitialCWND(goos, -1))
		require.Equal(t, 96, normalizeHY2InitialCWND(goos, 96))
	}

	require.Equal(t, 32, iosDefaultHY2InitialCWNDPackets)
	require.Equal(t, 32, normalizeHY2InitialCWND("ios", 0))
	require.Equal(t, 32, normalizeHY2InitialCWND("ios", -4))
	require.Equal(t, 40, normalizeHY2InitialCWND("ios", 40))

	if runtime.GOOS != "ios" {
		out, err := NewHysteria2(Hysteria2Option{
			Name:           "hy2-desktop-windows",
			Server:         "127.0.0.1",
			Port:           443,
			Password:       "secret",
			SkipCertVerify: true,
			SNI:            "localhost",
		})
		require.NoError(t, err)
		defer out.Close()
		require.Equal(t, uint16(1350), out.quicConfig.InitialPacketSize)
		require.True(t, out.quicConfig.DisablePathMTUDiscovery)
		require.Equal(t, uint64(16<<20), out.quicConfig.InitialStreamReceiveWindow)
		require.Equal(t, uint64(16<<20), out.quicConfig.MaxStreamReceiveWindow)
		require.Equal(t, uint64(32<<20), out.quicConfig.InitialConnectionReceiveWindow)
		require.Equal(t, uint64(32<<20), out.quicConfig.MaxConnectionReceiveWindow)
	}
}

func TestHY2PreWarmTransportEstablishesReusableSessionFastPathAndSafeFailure(t *testing.T) {
	// Nil / uninitialized safety.
	var nilHY2 *Hysteria2
	require.NoError(t, nilHY2.PreWarmTransport(context.Background()))
	require.NoError(t, (&Hysteria2{}).PreWarmTransport(context.Background()))

	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	var acceptedTCP atomic.Int32
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			acceptedTCP.Add(1)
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

	srvAP := srvUDP.LocalAddr().(*net.UDPAddr).AddrPort()
	out, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-prewarm-live",
		Server:         srvAP.Addr().String(),
		Port:           int(srvAP.Port()),
		Password:       "pass-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer out.Close()

	wrapped := NewAutoCloseProxyAdapter(out)
	defer wrapped.Close()
	require.True(t, wrapped.(interface{ SupportsTransportPreWarm() bool }).SupportsTransportPreWarm())

	// 1) PreWarmTransport establishes the QUIC 1-RTT + /auth session with zero destination streams.
	require.Nil(t, out.activeQuicConn.Load())
	require.NoError(t, wrapped.(C.TransportPrewarmer).PreWarmTransport(context.Background()))
	qcWarm := out.activeQuicConn.Load()
	require.NotNil(t, qcWarm)
	require.NoError(t, qcWarm.Context().Err())
	require.Zero(t, acceptedTCP.Load(), "PreWarmTransport must open zero remote proxy streams")

	// 2) Fast-path no-op when activeQuicConn is alive: works even with an already-expired context!
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	cancelExpired()
	require.NoError(t, out.PreWarmTransport(expiredCtx), "alive activeQuicConn must hit 0ns fast-path before context check")
	require.Same(t, qcWarm, out.activeQuicConn.Load())

	// 3) First user DialContext reuses the exact pre-warmed QUIC session with zero handshake wait.
	meta := &C.Metadata{NetWork: C.TCP, DstIP: echoAddr.Addr(), DstPort: echoAddr.Port()}
	conn, err := out.DialContext(context.Background(), meta)
	require.NoError(t, err)
	_, err = conn.Write([]byte("instant"))
	require.NoError(t, err)
	var reply [7]byte
	_, err = io.ReadFull(conn, reply[:])
	require.NoError(t, err)
	require.Equal(t, "instant", string(reply[:]))
	_ = conn.Close()
	require.Same(t, qcWarm, out.activeQuicConn.Load())

	// 4) Unreachable / silent server fails safely within caller context budget without panicking.
	silentUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer silentUDP.Close()
	silentAP := silentUDP.LocalAddr().(*net.UDPAddr).AddrPort()

	deadOut, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-prewarm-dead",
		Server:         silentAP.Addr().String(),
		Port:           int(silentAP.Port()),
		Password:       "secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	defer deadOut.Close()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer shortCancel()
	require.Error(t, deadOut.PreWarmTransport(shortCtx))
	deadOut.ResetTransport()
	require.NoError(t, deadOut.Close())
}

type stubPreWarmResolver struct {
	lookups atomic.Int32
}

func (s *stubPreWarmResolver) LookupIP(_ context.Context, _ string) ([]netip.Addr, error) {
	s.lookups.Add(1)
	return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
}

func (s *stubPreWarmResolver) LookupIPv4(_ context.Context, _ string) ([]netip.Addr, error) {
	s.lookups.Add(1)
	return []netip.Addr{netip.MustParseAddr("198.51.100.42")}, nil
}

func (s *stubPreWarmResolver) LookupIPv6(_ context.Context, _ string) ([]netip.Addr, error) {
	return nil, resolver.ErrIPv6Disabled
}

func (s *stubPreWarmResolver) ResolveECH(context.Context, string) ([]byte, error) { return nil, nil }
func (s *stubPreWarmResolver) ExchangeContext(context.Context, *D.Msg) (*D.Msg, error) {
	return nil, nil
}
func (s *stubPreWarmResolver) Invalid() bool    { return true }
func (s *stubPreWarmResolver) ClearCache()      {}
func (s *stubPreWarmResolver) ResetConnection() {}

func TestVlessPreWarmTransportPrimesProxyServerDNSWithoutSocketDial(t *testing.T) {
	oldProxyResolver := resolver.ProxyServerHostResolver
	oldHosts := resolver.DefaultHosts
	stubRes := &stubPreWarmResolver{}
	resolver.ProxyServerHostResolver = stubRes
	t.Cleanup(func() {
		resolver.ProxyServerHostResolver = oldProxyResolver
		resolver.DefaultHosts = oldHosts
	})

	// Domain-based VLESS primes ProxyServerHostResolver without dialing TCP (port 1 is closed).
	domainVless, err := NewVless(VlessOption{
		Name:   "vless-domain",
		Server: "node.prewarm.example",
		Port:   1,
		UUID:   "00000000-0000-4000-8000-000000000001",
	})
	require.NoError(t, err)
	defer domainVless.Close()
	require.NoError(t, domainVless.PreWarmTransport(context.Background()))
	require.Equal(t, int32(1), stubRes.lookups.Load())

	// IP-literal VLESS skips DNS lookup completely.
	ipVless, err := NewVless(VlessOption{
		Name:   "vless-ip",
		Server: "198.51.100.42",
		Port:   1,
		UUID:   "00000000-0000-4000-8000-000000000001",
	})
	require.NoError(t, err)
	defer ipVless.Close()
	require.NoError(t, ipVless.PreWarmTransport(context.Background()))
	require.Equal(t, int32(1), stubRes.lookups.Load())
}
