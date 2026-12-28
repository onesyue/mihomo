package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

func generateTestDoHTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
		NextProtos: []string{
			string(C.HTTPVersion3),
			string(C.HTTPVersion2),
			string(C.HTTPVersion11),
		},
	}
}

func reserveLoopbackTCPAndUDP(t *testing.T) (net.Listener, *net.UDPConn, string) {
	t.Helper()
	for i := 0; i < 16; i++ {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			_ = tcpLn.Close()
			continue
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		return tcpLn, udpConn, addr
	}
	t.Fatal("failed to bind matching loopback TCP and UDP port")
	return nil, nil, ""
}

func newTestPreferH3DoH(t *testing.T, hostPort string) *dnsOverHTTPS {
	t.Helper()
	doh := newDoHClient(
		"https://"+hostPort+"/dns-query",
		nil,
		true,
		map[string]string{"skip-cert-verify": "true"},
		nil,
		"",
	).(*dnsOverHTTPS)
	t.Cleanup(func() { _ = doh.Close() })
	return doh
}

func TestDoHProbeH3DeterministicRaceAndMainlandBlackholeSafety(t *testing.T) {
	t.Run("a_quic_wins_cleanly_and_cancels_tls", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		_ = tcpLn.Close()
		_ = udpConn.Close()

		doh := newTestPreferH3DoH(t, addr)
		tlsStarted := make(chan struct{})
		tlsCanceled := make(chan error, 1)
		var startOnce sync.Once

		doh.probeQUICFn = func(ctx context.Context, _ string, _ *tls.Config) error {
			<-tlsStarted
			return nil
		}
		doh.probeTLSFn = func(ctx context.Context, _ *tls.Config) error {
			startOnce.Do(func() { close(tlsStarted) })
			<-ctx.Done()
			tlsCanceled <- ctx.Err()
			return ctx.Err()
		}

		gotAddr, err := doh.probeH3(t.Context(), &tls.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		require.Equal(t, addr, gotAddr)

		select {
		case cancelErr := <-tlsCanceled:
			require.ErrorIs(t, cancelErr, context.Canceled, "losing probeTLS goroutine must be cancelled immediately")
		case <-time.After(time.Second):
			t.Fatal("probeTLS was not cancelled after QUIC won probeH3")
		}
	})

	t.Run("b_tls_wins_cleanly_and_cancels_quic", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		_ = tcpLn.Close()
		_ = udpConn.Close()

		doh := newTestPreferH3DoH(t, addr)
		quicStarted := make(chan struct{})
		quicCanceled := make(chan error, 1)
		var startOnce sync.Once

		doh.probeQUICFn = func(ctx context.Context, _ string, _ *tls.Config) error {
			startOnce.Do(func() { close(quicStarted) })
			<-ctx.Done()
			quicCanceled <- ctx.Err()
			return ctx.Err()
		}
		doh.probeTLSFn = func(ctx context.Context, _ *tls.Config) error {
			<-quicStarted
			return nil
		}

		gotAddr, err := doh.probeH3(t.Context(), &tls.Config{InsecureSkipVerify: true})
		require.Error(t, err)
		require.Empty(t, gotAddr)
		require.Contains(t, err.Error(), "TLS handshake faster than QUIC")

		select {
		case cancelErr := <-quicCanceled:
			require.ErrorIs(t, cancelErr, context.Canceled, "losing probeQUIC goroutine must be cancelled immediately")
		case <-time.After(time.Second):
			t.Fatal("probeQUIC was not cancelled after TLS won probeH3")
		}
	})

	t.Run("c_tcp_fails_fast_while_quic_fails_or_times_out_never_selects_dead_h3", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		_ = tcpLn.Close()
		_ = udpConn.Close()

		// Subcase c1: TCP fails fast (RST/ECONNREFUSED) and QUIC explicitly fails.
		dohFail := newTestPreferH3DoH(t, addr)
		tlsDone := make(chan struct{})
		var c1Once sync.Once
		dohFail.probeTLSFn = func(context.Context, *tls.Config) error {
			defer c1Once.Do(func() { close(tlsDone) })
			return errors.New("connect: connection refused")
		}
		dohFail.probeQUICFn = func(context.Context, string, *tls.Config) error {
			<-tlsDone
			return errors.New("quic handshake idle timeout")
		}

		gotAddr, err := dohFail.probeH3(t.Context(), &tls.Config{InsecureSkipVerify: true})
		require.Error(t, err, "fast TCP failure with dead QUIC must NOT claim HTTP/3 succeeded")
		require.Empty(t, gotAddr)
		require.Contains(t, err.Error(), "quic handshake idle timeout")

		rt, trErr := dohFail.createTransport(t.Context())
		require.NoError(t, trErr)
		_, isH3 := rt.(*http3Transport)
		require.False(t, isH3, "createTransport must not lock onto dead HTTP/3 transport")
		_, isH2 := rt.(*http.Transport)
		require.True(t, isH2, "createTransport must fall back to HTTP/1.1+HTTP/2 transport")

		// Subcase c2: TCP fails fast while UDP/443 is GFW-blackholed until probeCtx deadline.
		dohTimeout := newTestPreferH3DoH(t, addr)
		tlsFailed := make(chan struct{})
		var c2Once sync.Once
		dohTimeout.probeTLSFn = func(context.Context, *tls.Config) error {
			c2Once.Do(func() { close(tlsFailed) })
			return errors.New("read: connection reset by peer")
		}
		dohTimeout.probeQUICFn = func(ctx context.Context, _ string, _ *tls.Config) error {
			<-tlsFailed
			<-ctx.Done()
			return ctx.Err()
		}

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		gotAddr, err = dohTimeout.probeH3(ctx, &tls.Config{InsecureSkipVerify: true})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Empty(t, gotAddr)
	})

	t.Run("d_tcp_fails_fast_while_quic_succeeds_selects_h3", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		_ = tcpLn.Close()
		_ = udpConn.Close()

		doh := newTestPreferH3DoH(t, addr)
		tlsFailed := make(chan struct{})
		var dOnce sync.Once
		doh.probeTLSFn = func(context.Context, *tls.Config) error {
			dOnce.Do(func() { close(tlsFailed) })
			return errors.New("connect: connection refused")
		}
		doh.probeQUICFn = func(context.Context, string, *tls.Config) error {
			<-tlsFailed
			return nil
		}

		gotAddr, err := doh.probeH3(t.Context(), &tls.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		require.Equal(t, addr, gotAddr)

		rt, trErr := doh.createTransport(t.Context())
		require.NoError(t, trErr)
		t.Cleanup(func() {
			if closer, ok := rt.(io.Closer); ok {
				_ = closer.Close()
			}
		})
		_, isH3 := rt.(*http3Transport)
		require.True(t, isH3, "createTransport must select HTTP/3 when TCP fails fast and QUIC handshake succeeds")
	})
}

func TestDoHProbeH3EndToEndLoopbackSockets(t *testing.T) {
	serverTLS := generateTestDoHTLSConfig(t)

	t.Run("socket_quic_wins_and_aborts_inflight_tcp_tls", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		t.Cleanup(func() { _ = tcpLn.Close() })
		t.Cleanup(func() { _ = udpConn.Close() })

		quicLn, err := quic.Listen(udpConn, serverTLS, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = quicLn.Close() })

		tcpClosed := make(chan struct{})
		go func() {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			defer close(tcpClosed)
			defer c.Close()
			// Stall TLS ServerHello until client cancels and closes socket.
			_, _ = io.Copy(io.Discard, c)
		}()

		go func() {
			qc, err := quicLn.Accept(t.Context())
			if err != nil {
				return
			}
			<-qc.HandshakeComplete()
		}()

		doh := newTestPreferH3DoH(t, addr)
		rt, err := doh.createTransport(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() {
			if closer, ok := rt.(io.Closer); ok {
				_ = closer.Close()
			}
		})
		_, isH3 := rt.(*http3Transport)
		require.True(t, isH3)

		select {
		case <-tcpClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("losing real TLS socket was not closed promptly when QUIC won probeH3")
		}
	})

	t.Run("socket_tcp_refused_and_udp_blackholed_falls_back_to_h2", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		// Close TCP listener immediately so TCP dials fail fast with ECONNREFUSED,
		// while UDP listener stays open and drops all QUIC Initial packets.
		_ = tcpLn.Close()
		t.Cleanup(func() { _ = udpConn.Close() })

		doh := newTestPreferH3DoH(t, addr)
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()

		rt, err := doh.createTransport(ctx)
		require.NoError(t, err)
		_, isH3 := rt.(*http3Transport)
		require.False(t, isH3, "ECONNREFUSED TCP + blackholed UDP must never select dead H3")
	})

	t.Run("socket_tcp_refused_and_quic_live_selects_h3", func(t *testing.T) {
		tcpLn, udpConn, addr := reserveLoopbackTCPAndUDP(t)
		_ = tcpLn.Close()
		t.Cleanup(func() { _ = udpConn.Close() })

		quicLn, err := quic.Listen(udpConn, serverTLS, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = quicLn.Close() })

		go func() {
			qc, err := quicLn.Accept(t.Context())
			if err != nil {
				return
			}
			<-qc.HandshakeComplete()
		}()

		doh := newTestPreferH3DoH(t, addr)
		rt, err := doh.createTransport(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() {
			if closer, ok := rt.(io.Closer); ok {
				_ = closer.Close()
			}
		})
		_, isH3 := rt.(*http3Transport)
		require.True(t, isH3)
	})
}
