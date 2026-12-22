package outboundgroup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/sing-quic/hysteria2"
	M "github.com/metacubex/sing/common/metadata"
	snet "github.com/metacubex/sing/common/network"
	"github.com/metacubex/tls"
	"github.com/stretchr/testify/require"
)

type groupEchoHY2Handler struct{}

func (groupEchoHY2Handler) NewConnection(_ context.Context, conn net.Conn, meta M.Metadata) error {
	defer conn.Close()
	if meta.Destination.Port == 9 {
		targetErr := errors.New("dial tcp 127.0.0.1:9: connect: connection refused")
		if hf, ok := conn.(interface{ HandshakeFailure(error) error }); ok {
			_ = hf.HandshakeFailure(targetErr)
		}
		return targetErr
	}
	_, err := io.Copy(conn, conn)
	return err
}

func (groupEchoHY2Handler) NewPacketConnection(_ context.Context, conn snet.PacketConn, _ M.Metadata) error {
	return conn.Close()
}

func generateGroupTestTLS(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	require.NoError(t, err)
	return cert
}

func TestHY2HandshakeCallbackFiresOnFirstServerReadRatherThanLocalWrite(t *testing.T) {
	cert := generateGroupTestTLS(t)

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
		Handler:    groupEchoHY2Handler{},
	})
	require.NoError(t, err)
	svc.UpdateUsers([]string{"u1"}, []string{"pass-secret"})
	require.NoError(t, svc.Start(srvUDP))
	defer svc.Close()

	// Front relay allows toggling silent UDP blackhole mid-session after QUIC 1-RTT is established.
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	back, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, srvUDP.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	var dropAll bool
	var dropMu sync.Mutex
	setDrop := func(v bool) {
		dropMu.Lock()
		dropAll = v
		dropMu.Unlock()
	}
	isDropped := func() bool {
		dropMu.Lock()
		defer dropMu.Unlock()
		return dropAll
	}
	var clientAddr net.UDPAddr
	var addrMu sync.Mutex
	doneFront := make(chan struct{})
	doneBack := make(chan struct{})
	go func() {
		defer close(doneFront)
		buf := make([]byte, 65535)
		for {
			n, src, rerr := front.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if isDropped() {
				continue
			}
			addrMu.Lock()
			clientAddr = *src
			addrMu.Unlock()
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		defer close(doneBack)
		buf := make([]byte, 65535)
		for {
			n, rerr := back.Read(buf)
			if rerr != nil {
				return
			}
			if isDropped() {
				continue
			}
			addrMu.Lock()
			dst := clientAddr
			addrMu.Unlock()
			if dst.Port != 0 {
				_, _ = front.WriteToUDP(buf[:n], &dst)
			}
		}
	}()
	t.Cleanup(func() {
		_ = front.Close()
		_ = back.Close()
		<-doneFront
		<-doneBack
	})

	relayPort := front.LocalAddr().(*net.UDPAddr).Port

	for _, groupKind := range []string{"url-test", "fallback"} {
		t.Run(groupKind, func(t *testing.T) {
			setDrop(false)
			rawHY2, err := outbound.NewHysteria2(outbound.Hysteria2Option{
				Name:           "hy2-node",
				Server:         "127.0.0.1",
				Port:           relayPort,
				Password:       "pass-secret",
				SkipCertVerify: true,
				SNI:            "localhost",
			})
			require.NoError(t, err)
			defer rawHY2.Close()

			hy2Proxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(rawHY2))
			healthDone := make(chan struct{}, 4)
			provider := &callbackHealthProvider{
				measuredProvider: &measuredProvider{proxies: []C.Proxy{hy2Proxy}, version: 1},
				onHealthCheck: func() {
					select {
					case healthDone <- struct{}{}:
					default:
					}
				},
			}
			opt := GroupCommonOption{
				Name:           "auto-" + groupKind,
				URL:            "https://probe.invalid/",
				TestTimeout:    5000,
				MaxFailedTimes: 3,
			}

			var dialFn func(context.Context, *C.Metadata) (C.Conn, error)
			var base *GroupBase
			if groupKind == "url-test" {
				g, gerr := NewURLTest(opt, URLTestOption{}, hy2Proxy, []P.ProxyProvider{provider})
				require.NoError(t, gerr)
				dialFn = g.DialContext
				base = g.GroupBase
			} else {
				g, gerr := NewFallback(opt, FallbackOption{}, hy2Proxy, []P.ProxyProvider{provider})
				require.NoError(t, gerr)
				dialFn = g.DialContext
				base = g.GroupBase
			}

			meta := &C.Metadata{
				NetWork: C.TCP,
				DstIP:   netip.MustParseAddr("127.0.0.1"),
				DstPort: 443,
			}

			// 1) Warm up QUIC session so subsequent DialContext opens 1-RTT multiplexed streams locally.
			warmConn, err := dialFn(t.Context(), meta)
			require.NoError(t, err)
			require.True(t, N.NeedFirstReadHandshake(warmConn))
			_, err = warmConn.Write([]byte("hello"))
			require.NoError(t, err)
			reply := make([]byte, 5)
			_, err = io.ReadFull(warmConn, reply)
			require.NoError(t, err)
			require.Equal(t, "hello", string(reply))
			_ = warmConn.Close()
			require.Zero(t, base.failedTimes.Load())

			// 2) Blackhole all UDP packets while QUIC session remains cached.
			//    Each DialContext + conn.Write() succeeds locally in RAM; it MUST NOT
			//    fire onDialSuccess() or wipe failedTimes, and the failing first Read()
			//    MUST accumulate failedTimes until MaxFailedTimes (3) triggers HealthCheck!
			setDrop(true)
			for attempt := 1; attempt <= 3; attempt++ {
				conn, derr := dialFn(t.Context(), meta)
				require.NoError(t, derr)

				_, werr := conn.Write([]byte("buffered-locally-into-quic-stream"))
				require.NoError(t, werr, "local QUIC stream buffer write succeeds even during 100%% UDP blackhole")

				if attempt > 1 {
					require.Equal(t, int64(attempt-1), base.failedTimes.Load(),
						"local HY2 stream Write must NEVER falsely invoke onDialSuccess and reset failedTimes to 0")
				}

				require.NoError(t, conn.SetReadDeadline(time.Now().Add(80*time.Millisecond)))
				var buf [16]byte
				_, rerr := conn.Read(buf[:])
				require.Error(t, rerr, "first server Read must fail under UDP blackhole")
				_ = conn.Close()

				if attempt < 3 {
					require.Eventually(t, func() bool {
						return base.failedTimes.Load() == int64(attempt)
					}, time.Second, 5*time.Millisecond)
				}
			}

			select {
			case <-healthDone:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s failedTimes never accumulated to MaxFailedTimes=3 to trigger HealthCheck", groupKind)
			}

			// 3) Restore UDP reachability: record one failure (failedTimes=1), then verify a real
			//    server Read response invokes onDialSuccess() and resets failedTimes to 0.
			connFail, err := dialFn(t.Context(), meta)
			require.NoError(t, err)
			_, err = connFail.Write([]byte("still-blackholed"))
			require.NoError(t, err)
			require.NoError(t, connFail.SetReadDeadline(time.Now().Add(60*time.Millisecond)))
			var one [1]byte
			_, err = connFail.Read(one[:])
			require.Error(t, err)
			_ = connFail.Close()
			require.Eventually(t, func() bool {
				return base.failedTimes.Load() == 1
			}, time.Second, 5*time.Millisecond)

			setDrop(false)
			connOK, err := dialFn(t.Context(), meta)
			require.NoError(t, err)
			_, err = connOK.Write([]byte("pong"))
			require.NoError(t, err)
			// Immediately after local Write (before Read), failedTimes is still 1.
			require.Equal(t, int64(1), base.failedTimes.Load())

			okBuf := make([]byte, 4)
			_, err = io.ReadFull(connOK, okBuf)
			require.NoError(t, err)
			require.Equal(t, "pong", string(okBuf))
			_ = connOK.Close()
			require.Zero(t, base.failedTimes.Load(), "real server Read response must trigger onDialSuccess and clear failedTimes")

			// 4) Target-side connection refusals ("remote error: ... connection refused") over a live HY2
			//    session prove the proxy tunnel is alive and MUST NOT increment failedTimes, trigger
			//    provider HealthCheck, or quarantine the healthy HY2 node!
			refusedMeta := &C.Metadata{
				NetWork: C.TCP,
				DstIP:   netip.MustParseAddr("127.0.0.1"),
				DstPort: 9,
			}
			for range 4 {
				connRefused, rerr := dialFn(t.Context(), refusedMeta)
				require.NoError(t, rerr)
				_, werr := connRefused.Write([]byte("probe-closed-target-port"))
				require.NoError(t, werr)
				var rbuf [16]byte
				_, readErr := connRefused.Read(rbuf[:])
				require.Error(t, readErr)
				require.Contains(t, readErr.Error(), "remote error:")
				_ = connRefused.Close()
			}
			require.Zero(t, base.failedTimes.Load(), "target-side HY2 remote error must not count as proxy failure")
			pen, quar := base.breaker.stateFor(hy2Proxy, opt.URL, time.Now())
			require.False(t, pen)
			require.False(t, quar)
			select {
			case <-healthDone:
				t.Fatalf("%s falsely triggered HealthCheck on target-side HY2 remote error", groupKind)
			case <-time.After(60 * time.Millisecond):
			}
		})
	}
}

type callbackHealthProvider struct {
	*measuredProvider
	onHealthCheck func()
}

func (p *callbackHealthProvider) Touch() {}
func (p *callbackHealthProvider) HealthCheck() {
	if p.onHealthCheck != nil {
		p.onHealthCheck()
	}
}
