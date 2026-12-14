package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
)

func TestGeckoSocketCapabilitiesAndInvalidRanges(t *testing.T) {
	minPkt, maxPkt, err := normalizeGeckoPacketSizes(0, 0)
	require.NoError(t, err)
	require.Equal(t, geckoDefaultMinPacketSize, minPkt)
	require.Equal(t, geckoDefaultMaxPacketSize, maxPkt)

	for _, bad := range [][2]int{
		{-1, 1200},
		{512, -1},
		{1300, 1200},
		{512, 2049},
	} {
		_, _, err := normalizeGeckoPacketSizes(bad[0], bad[1])
		require.Error(t, err, "expected error for range %v", bad)
		_, err = NewHysteria2(Hysteria2Option{
			Name:              "bad-gecko",
			Server:            "127.0.0.1",
			Port:              443,
			Password:          "pw",
			Obfs:              "gecko",
			ObfsPassword:      "obfs-pw",
			ObfsMinPacketSize: bad[0],
			ObfsMaxPacketSize: bad[1],
			SkipCertVerify:    true,
		})
		require.Error(t, err)
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer udpConn.Close()

	require.NoError(t, udpConn.SetReadBuffer(64*1024))
	require.NoError(t, udpConn.SetWriteBuffer(64*1024))
	rawBefore, err := udpConn.SyscallConn()
	require.NoError(t, err)
	rcvBefore, sndBefore := inspectSocketBufSizes(t, rawBefore)

	dialer := newHY2PacketDialer(staticPacketDialer{pc: udpConn})
	tunedPC, err := dialer.ListenPacket(context.Background(), "udp", "", netip.MustParseAddrPort("127.0.0.1:443"))
	require.NoError(t, err)

	wrapped := wrapGeckoPacketConn(tunedPC, []byte("test-gecko-psk"), 512, 1200)
	_, isOOB := wrapped.(quic.OOBCapablePacketConn)
	require.False(t, isOOB, "Gecko wrapper must not expose OOBCapablePacketConn or bypass obfuscation via GSO")

	udpCtrl, ok := wrapped.(udpSocketControlConn)
	require.True(t, ok, "Gecko wrapper over *net.UDPConn must expose SetReadBuffer/SetWriteBuffer/SyscallConn")
	rawAfter, err := udpCtrl.SyscallConn()
	require.NoError(t, err)
	rcvAfter, sndAfter := inspectSocketBufSizes(t, rawAfter)
	require.Greater(t, rcvAfter, rcvBefore)
	require.Greater(t, sndAfter, sndBefore)
	require.Same(t, udpConn, unwrapHY2RawPacketConn(wrapped))
}

func TestGeckoWireCompatibilityWithSingQuicAndCompatGeckoSpec(t *testing.T) {
	aUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer aUDP.Close()

	bUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	defer bUDP.Close()

	psk := []byte("shared-gecko-secret-20261214")
	// Use 600..1600 on reference sender to also prove fastConn reassembles
	// padded fragments larger than caller's 1350-byte QUIC packet buffer.
	fastConn := wrapGeckoPacketConn(aUDP, psk, 512, 1200)
	refConn := hysteria2.NewGeckoConn(bUDP, psk, 600, 1600)

	// 1) Short-Header 1-RTT QUIC packets (p[0]&0x80 == 0) in both directions.
	for _, sz := range []int{1, 31, 32, 33, 512, 1350, 1452} {
		payload := make([]byte, sz)
		_, err := rand.Read(payload)
		require.NoError(t, err)
		payload[0] &= 0x7f // Short header: high bit 0

		n, err := fastConn.WriteTo(payload, bUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		recvBuf := make([]byte, 2048)
		rn, _, err := refConn.ReadFrom(recvBuf)
		require.NoError(t, err)
		require.Equal(t, payload, recvBuf[:rn], "1-RTT fast->ref mismatch at size %d", sz)

		n, err = refConn.WriteTo(payload, aUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		exactBuf := make([]byte, sz)
		rn, _, err = fastConn.ReadFrom(exactBuf)
		require.NoError(t, err)
		require.Equal(t, payload, exactBuf[:rn], "1-RTT ref->fast mismatch at size %d", sz)
	}

	// 2) Long-Header QUIC Handshake packets (p[0]&0x80 != 0) in both directions.
	for _, sz := range []int{1, 8, 64, 512, 1200, 1350} {
		payload := make([]byte, sz)
		_, err := rand.Read(payload)
		require.NoError(t, err)
		payload[0] |= 0xc0 // QUIC Long Header (11xxxxxx)

		n, err := fastConn.WriteTo(payload, bUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		recvBuf := make([]byte, 2048)
		rn, _, err := refConn.ReadFrom(recvBuf)
		require.NoError(t, err)
		require.Equal(t, payload, recvBuf[:rn], "Long-Header fast->ref mismatch at size %d", sz)

		n, err = refConn.WriteTo(payload, aUDP.LocalAddr())
		require.NoError(t, err)
		require.Equal(t, sz, n)

		// Pass an exact-size destination buffer (smaller than 1600B padded fragments!)
		exactBuf := make([]byte, sz)
		rn, _, err = fastConn.ReadFrom(exactBuf)
		require.NoError(t, err)
		require.Equal(t, payload, exactBuf[:rn], "Long-Header ref->fast mismatch at size %d", sz)
	}

	// 3) Direct wire-format inspection matching yue-node compatobfs/compatgecko.go:
	//    - Outer Salamander: 8-byte salt + blake2b-256 XOR
	//    - Inner Gecko frame: 0x80 | msgID | chunkIdx<<4|totalChunks | padLen(BE16) | pad | chunk
	//    - Every padded wire fragment size within [minPacketSize, maxPacketSize]
	capture := &multiPacketCaptureConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}}
	geckoCap := wrapGeckoPacketConn(capture, psk, 512, 1200)
	longPkt := make([]byte, 1200)
	_, err = rand.Read(longPkt)
	require.NoError(t, err)
	longPkt[0] = 0xc3 // QUIC Initial
	_, err = geckoCap.WriteTo(longPkt, capture.addr)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(capture.packets), geckoMinChunks)
	require.LessOrEqual(t, len(capture.packets), geckoMaxChunks)

	var reassembled []byte
	expectedTotal := uint8(len(capture.packets))
	var expectedMsgID uint8
	for idx, wire := range capture.packets {
		require.GreaterOrEqual(t, len(wire), 512)
		require.LessOrEqual(t, len(wire), 1200)
		salt := wire[:salamanderSaltLen]
		key := blake2b.Sum256(append(append([]byte(nil), psk...), salt...))
		plain := make([]byte, len(wire)-salamanderSaltLen)
		for i, b := range wire[salamanderSaltLen:] {
			plain[i] = b ^ key[i%blake2b.Size256]
		}
		require.Equal(t, byte(0x80), plain[0], "compatgecko requires exact 0x80 fragment flag")
		if idx == 0 {
			expectedMsgID = plain[1]
		} else {
			require.Equal(t, expectedMsgID, plain[1])
		}
		require.Equal(t, uint8(idx), plain[2]>>4)
		require.Equal(t, expectedTotal, plain[2]&0x0f)
		padLen := int(binary.BigEndian.Uint16(plain[3:5]))
		require.LessOrEqual(t, geckoHeaderLen+padLen, len(plain))
		reassembled = append(reassembled, plain[geckoHeaderLen+padLen:]...)
	}
	require.Equal(t, longPkt, reassembled)

	// 4) Unfragmented long-header packet (0xc3) on wire must be dropped by Gecko ReadFrom,
	//    followed cleanly by a valid 1-RTT packet.
	plainSala := wrapSalamanderPacketConn(capture, psk)
	capture.packets = nil
	bogusLong := []byte{0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xaa, 0xbb}
	_, err = plainSala.WriteTo(bogusLong, capture.addr)
	require.NoError(t, err)
	validShort := []byte{0x42, 0x11, 0x22, 0x33, 0x44}
	_, err = plainSala.WriteTo(validShort, capture.addr)
	require.NoError(t, err)

	outBuf := make([]byte, 64)
	rn, _, err := geckoCap.ReadFrom(outBuf)
	require.NoError(t, err)
	require.Equal(t, validShort, outBuf[:rn])
}

type multiPacketCaptureConn struct {
	packets [][]byte
	readIdx int
	addr    net.Addr
}

func (m *multiPacketCaptureConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	m.packets = append(m.packets, cp)
	m.addr = addr
	return len(p), nil
}

func (m *multiPacketCaptureConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if m.readIdx >= len(m.packets) {
		return 0, m.addr, io.EOF
	}
	pkt := m.packets[m.readIdx]
	m.readIdx++
	return copy(p, pkt), m.addr, nil
}

func (m *multiPacketCaptureConn) Close() error                     { return nil }
func (m *multiPacketCaptureConn) LocalAddr() net.Addr              { return m.addr }
func (m *multiPacketCaptureConn) SetDeadline(time.Time) error      { return nil }
func (m *multiPacketCaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (m *multiPacketCaptureConn) SetWriteDeadline(time.Time) error { return nil }

func TestGeckoPacketConnZeroAllocations(t *testing.T) {
	raw := &benchLoopbackPacketConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}
	obfs := wrapGeckoPacketConn(raw, []byte("zero-alloc-gecko-psk"), 512, 1200)
	shortPayload := bytes.Repeat([]byte{0x42}, 1350) // Short-Header 1-RTT (0x42 & 0x80 == 0)
	out := make([]byte, 1350)

	allocs1RTT := testing.AllocsPerRun(500, func() {
		if _, err := obfs.WriteTo(shortPayload, raw.addr); err != nil {
			t.Fatal(err)
		}
		if _, _, err := obfs.ReadFrom(out); err != nil {
			t.Fatal(err)
		}
	})
	require.Equal(t, float64(0), allocs1RTT, "Gecko 1-RTT WriteTo+ReadFrom must allocate 0 heap objects per packet")

	longPayload := bytes.Repeat([]byte{0xc3}, 1200) // Long-Header Handshake (0xc3 & 0x80 != 0)
	allocsLongTX := testing.AllocsPerRun(200, func() {
		if _, err := obfs.WriteTo(longPayload, raw.addr); err != nil {
			t.Fatal(err)
		}
	})
	require.Equal(t, float64(0), allocsLongTX, "Gecko Long-Header fragmented WriteTo must allocate 0 heap objects")
}

func BenchmarkGeckoPacketConn1RTT1350(b *testing.B) {
	raw := &benchLoopbackPacketConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}
	obfs := wrapGeckoPacketConn(raw, []byte("benchmark-gecko-psk"), 512, 1200)
	payload := bytes.Repeat([]byte{0x42}, 1350)
	out := make([]byte, 1350)

	b.SetBytes(1350)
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

func TestHY2GeckoEndToEndAndInstantNetworkSwitchTransportReset(t *testing.T) {
	// Keep hy2DeadPathTimeout at its full 15s production value to prove
	// ResetTransport() evicts the dead-path QUIC session IMMEDIATELY without
	// waiting 15s for dead-path timeout expiry.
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
		Context:       context.Background(),
		Logger:        log.SingLogger,
		GeckoPassword: "gecko-e2e-secret",
		TLSConfig:     &tls.Config{Certificates: []tls.Certificate{cert}},
		QUICConfig: &quic.Config{
			InitialPacketSize:       1350,
			DisablePathMTUDiscovery: true,
			MaxIdleTimeout:          120 * time.Second,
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

	rawOut, err := NewHysteria2(Hysteria2Option{
		Name:           "hy2-gecko-reset-test",
		Server:         relayAP.Addr().String(),
		Port:           int(relayAP.Port()),
		Password:       "pass-secret",
		Obfs:           "gecko",
		ObfsPassword:   "gecko-e2e-secret",
		SkipCertVerify: true,
		SNI:            "localhost",
	})
	require.NoError(t, err)
	wrapped := NewAutoCloseProxyAdapter(rawOut)
	defer wrapped.Close()

	meta := &C.Metadata{
		NetWork: C.TCP,
		DstIP:   echoAddr.Addr(),
		DstPort: echoAddr.Port(),
	}

	// 1) Initial Gecko handshake + 1-RTT stream succeeds.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel1()
	conn1, err := wrapped.DialContext(ctx1, meta)
	require.NoError(t, err)
	_, err = conn1.Write([]byte("gecko-wifi-1"))
	require.NoError(t, err)
	reply := make([]byte, 32)
	n, err := conn1.Read(reply)
	require.NoError(t, err)
	require.Equal(t, "gecko-wifi-1", string(reply[:n]))
	_ = conn1.Close()

	qc1 := rawOut.activeQuicConn.Load()
	require.NotNil(t, qc1)
	require.NoError(t, qc1.Context().Err())

	// 2) Simulate Wi-Fi -> 5G network change: invoke ResetTransport through the
	//    autoCloseProxyAdapter wrapper and immediately dial on the new path.
	resetter, ok := wrapped.(C.TransportResetter)
	require.True(t, ok, "autoCloseProxyAdapter must forward C.TransportResetter")
	resetter.ResetTransport()

	require.Nil(t, rawOut.activeQuicConn.Load(), "activeQuicConn must be cleared immediately")
	require.Error(t, qc1.Context().Err(), "old QUIC session must be closed immediately on ResetTransport")

	// 3) Next DialContext immediately dials a fresh QUIC session + fresh BBR without
	//    tearing down the Hysteria2 outbound adapter.
	start := time.Now()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	conn2, err := wrapped.DialContext(ctx2, meta)
	require.NoError(t, err)
	_, err = conn2.Write([]byte("gecko-5g-2"))
	require.NoError(t, err)
	n, err = conn2.Read(reply)
	require.NoError(t, err)
	require.Equal(t, "gecko-5g-2", string(reply[:n]))
	_ = conn2.Close()
	require.Less(t, time.Since(start), time.Second, "re-dial after ResetTransport must be immediate, not gated by 15s dead-path timeout")

	qc2 := rawOut.activeQuicConn.Load()
	require.NotNil(t, qc2)
	require.NotSame(t, qc1, qc2, "must establish a brand new QUIC session after ResetTransport")
}
