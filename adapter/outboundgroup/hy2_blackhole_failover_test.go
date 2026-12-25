package outboundgroup

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func TestHedgeStallEscalatesToQuarantineAndExponentialBackoff20s60s180s(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var primaryBlackholed atomic.Bool
				primaryBlackholed.Store(true)

				primary := &hedgedTestProxy{
					measuredProxy: &measuredProxy{name: "hy2-primary", delay: 35, alive: true},
					kind:          C.Hysteria2,
					safeRetry:     true,
					dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
						if primaryBlackholed.Load() {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						_, peer, wrapped := newPipeOutboundConn("hy2-primary", C.Hysteria2)
						_ = peer.Close()
						return wrapped, nil
					},
				}
				secondary := &hedgedTestProxy{
					measuredProxy: &measuredProxy{name: "vless-secondary", delay: 110, alive: true},
					kind:          C.Vless,
					safeRetry:     true,
					dialFn: func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
						time.Sleep(25 * time.Millisecond)
						_, peer, wrapped := newPipeOutboundConn("vless-secondary", C.Vless)
						_ = peer.Close()
						return wrapped, nil
					},
				}

				// Use empty testURL here to isolate passiveCircuitBreaker's exponential
				// quarantine backoff (20s -> 60s -> 180s) without async HTTP probing.
				provider := &countingHealthProvider{
					measuredProvider: &measuredProvider{proxies: []C.Proxy{primary, secondary}, version: 1},
				}
				opt := GroupCommonOption{Name: "auto-backoff-" + kind, URL: ""}

				var dialFn func(context.Context, *C.Metadata) (C.Conn, error)
				var nowFn func() string
				var resetFn func()
				var breaker *passiveCircuitBreaker
				if kind == "url-test" {
					g, err := NewURLTest(opt, URLTestOption{Tolerance: 20}, primary, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					dialFn = g.DialContext
					nowFn = g.Now
					resetFn = g.fastSingle.Reset
					breaker = &g.breaker
				} else {
					g, err := NewFallback(opt, FallbackOption{}, primary, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					dialFn = g.DialContext
					nowFn = g.Now
					resetFn = g.resetIncumbent
					breaker = &g.breaker
				}

				meta := &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 443}
				dialAndClose := func() {
					c, err := dialFn(t.Context(), meta)
					require.NoError(t, err)
					require.NoError(t, c.Close())
					synctest.Wait()
				}

				// 1) 1st hedge-stall -> 8s soft penalty (not quarantined yet).
				require.Equal(t, "hy2-primary", nowFn())
				dialAndClose()
				pen, quar := breaker.stateFor(primary, "", time.Now())
				require.True(t, pen)
				require.False(t, quar)
				require.Equal(t, "vless-secondary", nowFn())

				// Advance past 8s penalty (8.1s < 30s failure window): primary gets retried once.
				time.Sleep(8100 * time.Millisecond)
				resetFn()
				require.Equal(t, "hy2-primary", nowFn())

				// 2) 2nd hedge-stall -> escalates into 1st quarantine (20s TTL)!
				dialAndClose()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.True(t, quar, "2nd hedge-stall must escalate into quarantine")
				require.Equal(t, "vless-secondary", nowFn())

				time.Sleep(19900 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.True(t, quar, "1st quarantine must hold for full 20s")
				require.Equal(t, "vless-secondary", nowFn())

				time.Sleep(200 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.False(t, quar)

				// 3) Probation hedge-stall after 1st quarantine -> 2nd quarantine (60s TTL)!
				dialAndClose()
				time.Sleep(59900 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.True(t, quar, "2nd consecutive quarantine must back off to 60s")

				time.Sleep(200 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.False(t, quar)

				// 4) Probation hedge-stall after 2nd quarantine -> 3rd quarantine (180s max TTL)!
				dialAndClose()
				time.Sleep(179900 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.True(t, quar, "3rd consecutive quarantine must back off to 180s")

				time.Sleep(200 * time.Millisecond)
				resetFn()
				_, quar = breaker.stateFor(primary, "", time.Now())
				require.False(t, quar)

				// 5) Clean recovery resets exponential quarantine strikes immediately to 0!
				primaryBlackholed.Store(false)
				dialAndClose()
				pen, quar = breaker.stateFor(primary, "", time.Now())
				require.False(t, pen)
				require.False(t, quar)

				// Re-blackholing starts fresh at 8s penalty -> 20s 1st quarantine (not 180s).
				primaryBlackholed.Store(true)
				dialAndClose()
				pen, quar = breaker.stateFor(primary, "", time.Now())
				require.True(t, pen)
				require.False(t, quar, "first stall after clean recovery must be 8s penalty, not immediate quarantine")

				// 6) Concurrent failures arriving while already inside an active 20s quarantine
				//    must NOT double-advance quarantineStrikes to 60s/180s, and a newer URLTest
				//    DelayHistory sample must reset strikes to 0 even after quarantine expires.
				time.Sleep(8100 * time.Millisecond)
				resetFn()
				dialAndClose() // enters 20s 1st quarantine (strikes=1)
				_, quar = breaker.stateFor(primary, "https://probe.invalid/", time.Now())
				require.True(t, quar)

				// Simulate 3 more concurrent in-flight streams failing 10ms later during the SAME quarantine.
				time.Sleep(10 * time.Millisecond)
				for range 3 {
					breaker.recordFailureTransition(primary, t.Context(), errors.New("dead path"), "https://probe.invalid/", time.Now())
				}
				// Must still expire right after 20s (not 60s or 180s!).
				time.Sleep(20100 * time.Millisecond)
				_, quar = breaker.stateFor(primary, "https://probe.invalid/", time.Now())
				require.False(t, quar, "concurrent failures within one quarantine episode must not jump backoff to 60s/180s")

				// Simulate background URLTest probe succeeding after quarantine expired.
				primary.history = []C.DelayHistory{{Time: time.Now(), Delay: 38}}
				time.Sleep(10 * time.Millisecond)
				dialAndClose() // 1st stall after URLTest recovery -> must be 8s penalty, NOT 60s quarantine!
				pen, quar = breaker.stateFor(primary, "https://probe.invalid/", time.Now())
				require.True(t, pen)
				require.False(t, quar, "URLTest probe success must reset exponential quarantine strikes to 0")
			})
		})
	}
}

type deferredReadFailConn struct {
	net.Conn
}

func (c *deferredReadFailConn) NeedHandshake() bool        { return true }
func (c *deferredReadFailConn) HandshakeOnFirstRead() bool { return true }
func (c *deferredReadFailConn) Write(p []byte) (int, error) {
	return len(p), nil
}
func (c *deferredReadFailConn) Read([]byte) (int, error) {
	return 0, errors.New("hysteria2: dead path evicted")
}

type controllableBlackholeAdapter struct {
	*outbound.Base
	targetAddr string
	delay      time.Duration
	blackholed *atomic.Bool
	warmMode   bool
	dials      atomic.Int32
}

func (a *controllableBlackholeAdapter) SupportsSafeDialRetry() bool { return true }

func (a *controllableBlackholeAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	a.dials.Add(1)
	if a.blackholed != nil && a.blackholed.Load() {
		if a.warmMode {
			left, right := net.Pipe()
			_ = right.Close()
			return outbound.NewConn(&deferredReadFailConn{Conn: left}, a.Base), nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if a.delay > 0 {
		timer := time.NewTimer(a.delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", a.targetAddr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, a.Base), nil
}

func TestQuarantineSingleProxyProbeFlipsBlackholedHY2DeadWithoutProbingHealthyVLESS(t *testing.T) {
	var probeHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probeHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	baselineGoroutines := runtime.NumGoroutine()

	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			var hy2Blackholed atomic.Bool
			hy2Adapter := &controllableBlackholeAdapter{
				Base:       outbound.NewBase(outbound.BaseOption{Name: "hy2-primary", Type: C.Hysteria2}),
				targetAddr: srv.Listener.Addr().String(),
				delay:      5 * time.Millisecond,
				blackholed: &hy2Blackholed,
				warmMode:   true,
			}
			vlessAdapter := &controllableBlackholeAdapter{
				Base:       outbound.NewBase(outbound.BaseOption{Name: "vless-backup", Type: C.Vless}),
				targetAddr: srv.Listener.Addr().String(),
				delay:      85 * time.Millisecond,
			}

			hy2Proxy := adapter.NewProxy(hy2Adapter)
			vlessProxy := adapter.NewProxy(vlessAdapter)

			provider := &countingHealthProvider{
				measuredProvider: &measuredProvider{proxies: []C.Proxy{hy2Proxy, vlessProxy}, version: 1},
			}
			opt := GroupCommonOption{
				Name:           "auto-probe-" + kind,
				URL:            srv.URL,
				ExpectedStatus: "204",
				TestTimeout:    200,
				MaxFailedTimes: 5,
			}

			var group interface {
				C.ProxyAdapter
				Now() string
				URLTest(context.Context, string, [][2]uint16) (map[string]uint16, error)
			}
			var base *GroupBase
			var dialFn func(context.Context, *C.Metadata) (C.Conn, error)
			var nowFn func() string
			var urlTestFn func(context.Context) error
			var closeFn func() error
			var resetFn func()
			if kind == "url-test" {
				g, gerr := NewURLTest(opt, URLTestOption{Tolerance: 20}, hy2Proxy, []P.ProxyProvider{provider})
				require.NoError(t, gerr)
				base = g.GroupBase
				dialFn = g.DialContext
				nowFn = g.Now
				urlTestFn = func(ctx context.Context) error { _, e := g.URLTest(ctx, srv.URL, nil); return e }
				closeFn = g.Close
				resetFn = g.fastSingle.Reset
				_ = group
			} else {
				g, gerr := NewFallback(opt, FallbackOption{}, hy2Proxy, []P.ProxyProvider{provider})
				require.NoError(t, gerr)
				base = g.GroupBase
				dialFn = g.DialContext
				nowFn = g.Now
				urlTestFn = func(ctx context.Context) error { _, e := g.URLTest(ctx, srv.URL, nil); return e }
				closeFn = g.Close
				resetFn = g.resetIncumbent
			}
			defer func() { _ = closeFn() }()

			// Initial group URLTest establishes both nodes alive, with HY2 selected as primary.
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			require.NoError(t, urlTestFn(ctx))
			cancel()
			require.True(t, hy2Proxy.AliveForTestUrl(srv.URL))
			require.True(t, vlessProxy.AliveForTestUrl(srv.URL))
			require.Equal(t, "hy2-primary", nowFn())

			vlessHistoryBefore := len(vlessProxy.DelayHistoryForTestUrl(srv.URL))
			vlessDialsBefore := vlessAdapter.dials.Load()

			// Switch traffic target to echoLn for user data streams (probe URL still hits srv.URL via hy2Adapter when probed).
			vlessAdapter.targetAddr = echoLn.Addr().String()
			hy2Blackholed.Store(true)

			meta := &C.Metadata{NetWork: C.TCP, Host: "app.example", DstPort: 443}

			// Open 2 concurrent warm HY2 streams (before 1st failure shifts Now()),
			// plus 1 healthy VLESS stream that calls onDialSuccess() and resets base.failedTimes to 0!
			conn1, err := dialFn(context.Background(), meta)
			require.NoError(t, err)
			conn2, err := dialFn(context.Background(), meta)
			require.NoError(t, err)
			require.True(t, N.NeedFirstReadHandshake(conn1))

			var buf [8]byte
			_, err = conn1.Write([]byte("ping"))
			require.NoError(t, err)
			_, err = conn1.Read(buf[:])
			require.Error(t, err)
			_ = conn1.Close()

			// Traffic immediately shifts to VLESS and succeeds (resetting base.failedTimes to 0!).
			vlessConn, err := dialFn(context.Background(), meta)
			require.NoError(t, err)
			_, err = vlessConn.Write([]byte("ok"))
			require.NoError(t, err)
			_, err = io.ReadFull(vlessConn, buf[:2])
			require.NoError(t, err)
			require.Equal(t, "ok", string(buf[:2]))
			_ = vlessConn.Close()
			require.Zero(t, base.failedTimes.Load(), "healthy VLESS traffic resets group failedTimes to 0")

			// 2nd warm HY2 stream fails -> HY2 enters quarantine and triggers single-proxy async URLTest!
			_, err = conn2.Write([]byte("ping2"))
			require.NoError(t, err)
			_, err = conn2.Read(buf[:])
			require.Error(t, err)
			_ = conn2.Close()

			// Single-proxy probe must flip hy2Proxy.AliveForTestUrl(srv.URL) to false within TestTimeout (200ms)
			// WITHOUT calling provider.HealthCheck() and WITHOUT re-probing healthy VLESS!
			require.Eventually(t, func() bool {
				return !hy2Proxy.AliveForTestUrl(srv.URL)
			}, 2*time.Second, 10*time.Millisecond, "single-proxy quarantine probe must mark blackholed HY2 dead")

			require.Zero(t, provider.healthChecks.Load(), "provider-wide HealthCheck did not run because VLESS kept failedTimes at 0")
			require.Equal(t, vlessHistoryBefore, len(vlessProxy.DelayHistoryForTestUrl(srv.URL)),
				"healthy VLESS peer must NOT be re-probed when HY2 enters quarantine")
			require.Equal(t, vlessDialsBefore+1, vlessAdapter.dials.Load(),
				"VLESS must only receive the 1 user connection dial, zero probe dials")

			// Even after clearing passive breaker state (simulating 20s / 60s / 180s expiry),
			// Now() stays locked on healthy VLESS with zero oscillation back to dead HY2!
			base.breaker.recordSuccess(hy2Proxy)
			resetFn()
			require.Equal(t, "vless-backup", nowFn(), "Now() must never oscillate back to dead HY2 after quarantine TTL expires")

			require.NoError(t, closeFn())
		})
	}

	require.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= baselineGoroutines+2
	}, 2*time.Second, 20*time.Millisecond, "quarantine single-proxy probes must leak zero goroutines")
}

func TestVLESSPreAppDataTLSFailureFastFailoversInRecoveryAndHedgedGroup(t *testing.T) {
	// Middlebox accepts TCP SYN-ACK then immediately corrupts/resets TLS ServerHello.
	middleboxLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer middleboxLn.Close()
	go func() {
		for {
			c, aerr := middleboxLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("RST-bad-tls-record"))
			}(c)
		}
	}()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	badVlessRaw, err := outbound.NewVless(outbound.VlessOption{
		Name:           "vless-tls-blocked",
		Server:         "127.0.0.1",
		Port:           middleboxLn.Addr().(*net.TCPAddr).Port,
		UUID:           "00000000-0000-4000-8000-000000000001",
		TLS:            true,
		SkipCertVerify: true,
	})
	require.NoError(t, err)
	defer badVlessRaw.Close()

	healthyAdapter := &controllableBlackholeAdapter{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "vless-healthy", Type: C.Vless}),
		targetAddr: echoLn.Addr().String(),
	}

	primary := &measuredProxy{Proxy: adapter.NewProxy(badVlessRaw), name: "vless-tls-blocked", delay: 20, alive: true}
	backup := &measuredProxy{Proxy: adapter.NewProxy(healthyAdapter), name: "vless-healthy", delay: 60, alive: true}

	for _, advisoryRetry := range []bool{false, true} {
		name := "hedged"
		if advisoryRetry {
			name = "advisory-recovery"
		}
		t.Run(name, func(t *testing.T) {
			provider := &advisoryProvider{&measuredProvider{proxies: []C.Proxy{primary, backup}, version: 1}}
			g, gerr := NewURLTest(GroupCommonOption{
				Name:           "vless-failover-" + name,
				URL:            "",
				ExpectedStatus: "204",
				AdvisoryRetry:  advisoryRetry,
			}, URLTestOption{Tolerance: 10}, primary, []P.ProxyProvider{provider})
			require.NoError(t, gerr)
			defer g.Close()

			if advisoryRetry {
				lease := advisoryLease(g, "vless-healthy")
				lease.Retry = true
				require.NoError(t, g.SetAdvisory(t.Context(), lease))
			}

			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, derr := g.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.example", DstPort: 443})
			require.NoError(t, derr, "pre-application-data TLS reset must fast-failover to healthy secondary")
			defer conn.Close()

			_, werr := conn.Write([]byte("hello"))
			require.NoError(t, werr)
			var reply [5]byte
			_, rerr := io.ReadFull(conn, reply[:])
			require.NoError(t, rerr)
			require.Equal(t, "hello", string(reply[:]))
		})
	}
}
