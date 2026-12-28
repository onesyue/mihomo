package outboundgroup

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/dialattempt"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type recoveryProxy struct {
	*measuredProxy
	kind  C.AdapterType
	safe  bool
	calls atomic.Int32
	dial  func(context.Context, *C.Metadata) (C.Conn, error)
}

func (p *recoveryProxy) Type() C.AdapterType {
	if p.kind != 0 {
		return p.kind
	}
	return C.Vless
}
func (p *recoveryProxy) Adapter() C.ProxyAdapter     { return p }
func (p *recoveryProxy) SupportsSafeDialRetry() bool { return p.safe }
func (p *recoveryProxy) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	p.calls.Add(1)
	return p.dial(ctx, m)
}

func newRecoveryProxy(name string) *recoveryProxy {
	return &recoveryProxy{measuredProxy: &measuredProxy{name: name, delay: 10, alive: true}, kind: C.Vless, safe: true}
}

func setupUnifiedRecoveryGroup(t *testing.T, kind string) (testAdvisoryGroup, *advisoryProvider, *recoveryProxy, *recoveryProxy, *recoveryProxy, AdvisoryLease) {
	t.Helper()
	a, b, c := newRecoveryProxy("a"), newRecoveryProxy("b"), newRecoveryProxy("c")
	a.delay, b.delay, c.delay = 15, 35, 55
	provider := &advisoryProvider{&measuredProvider{proxies: []C.Proxy{a, b, c}, version: 1}}
	opt := GroupCommonOption{
		Name:           "auto-" + kind,
		URL:            "https://probe.invalid/",
		ExpectedStatus: "204",
		AdvisoryRetry:  true,
	}
	var group testAdvisoryGroup
	if kind == "url-test" {
		g, err := NewURLTest(opt, URLTestOption{Tolerance: 10}, a, []P.ProxyProvider{provider})
		require.NoError(t, err)
		t.Cleanup(func() { _ = g.Close() })
		group = g
	} else {
		g, err := NewFallback(opt, FallbackOption{}, a, []P.ProxyProvider{provider})
		require.NoError(t, err)
		t.Cleanup(func() { _ = g.Close() })
		group = g
	}
	require.Equal(t, "a", group.Now())
	lease := advisoryLease(group, "b", "c")
	lease.Retry = true
	require.NoError(t, group.SetAdvisory(t.Context(), lease))
	return group, provider, a, b, c, lease
}

func TestRecoveryProofAndAtMostTwoAttempts(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		for _, tc := range []struct {
			name    string
			err     error
			safe    bool
			network C.NetWork
			wantB   int32
		}{
			{"proof_safe", dialattempt.BeforeApplicationData(errors.New("connect")), true, C.TCP, 1},
			{"proof_unsafe_primary", dialattempt.BeforeApplicationData(errors.New("connect")), false, C.TCP, 1},
			{"unproven_unsafe_primary", errors.New("post-handshake write"), false, C.TCP, 0},
			{"udp_no_tcp_hedge", dialattempt.BeforeApplicationData(errors.New("connect")), true, C.UDP, 0},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				group, _, a, b, c, _ := setupUnifiedRecoveryGroup(t, kind)
				a.safe = tc.safe
				a.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, tc.err }
				b.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
					return nil, dialattempt.BeforeApplicationData(errors.New("second"))
				}
				c.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
					t.Fatal("third attempt must never fire within a single DialContext")
					return nil, nil
				}
				_, err := group.DialContext(t.Context(), &C.Metadata{NetWork: tc.network, Host: "app.invalid", DstPort: 443})
				require.Error(t, err)
				require.Equal(t, int32(1), a.calls.Load())
				require.Equal(t, tc.wantB, b.calls.Load())
				require.Zero(t, c.calls.Load())
			})
		}
	}
}

func TestAdvisoryPrioritizesNonQuarantinedAlternateAndColdHY2DoesNotFailClosedAt3s(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind+"/advisory_alternate_priority_and_circuit_breaker_quarantine", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Group order: [a (15ms), poolFast (35ms), advisedAlt (60ms)].
				// Without AdvisoryLease, pickSecondary picks poolFast (35ms).
				// With AdvisoryLease(["a", "advised-alt"]), pickSecondary MUST prioritize
				// non-quarantined "advised-alt" and quarantine stalling "a" so later TCP
				// connections across the 90s lease never stall for 3s!
				a := &recoveryProxy{measuredProxy: &measuredProxy{name: "a", delay: 15, alive: true}, kind: C.Hysteria2, safe: true}
				poolFast := &recoveryProxy{measuredProxy: &measuredProxy{name: "pool-fast", delay: 35, alive: true}, kind: C.Vless, safe: true}
				advisedAlt := &recoveryProxy{measuredProxy: &measuredProxy{name: "advised-alt", delay: 60, alive: true}, kind: C.Vless, safe: true}

				a.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
					<-ctx.Done()
					return nil, dialattempt.BeforeApplicationData(ctx.Err())
				}
				poolFast.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
					_, peer, wrapped := newPipeOutboundConn("pool-fast", C.Vless)
					_ = peer.Close()
					return wrapped, nil
				}
				advisedAlt.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
					time.Sleep(20 * time.Millisecond)
					_, peer, wrapped := newPipeOutboundConn("advised-alt", C.Vless)
					_ = peer.Close()
					return wrapped, nil
				}

				provider := &advisoryProvider{&measuredProvider{proxies: []C.Proxy{a, poolFast, advisedAlt}, version: 1}}
				opt := GroupCommonOption{Name: "auto-adv-" + kind, URL: "", ExpectedStatus: "204", AdvisoryRetry: true}
				var group testAdvisoryGroup
				var breaker *passiveCircuitBreaker
				var resetFn func()
				if kind == "url-test" {
					g, err := NewURLTest(opt, URLTestOption{Tolerance: 10}, a, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					group = g
					breaker = &g.breaker
					resetFn = g.fastSingle.Reset
				} else {
					g, err := NewFallback(opt, FallbackOption{}, a, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					group = g
					breaker = &g.breaker
					resetFn = g.resetIncumbent
				}

				require.Equal(t, "a", group.Now())
				lease := AdvisoryLease{
					Revision:           group.Advisory().Revision,
					ExpectedGeneration: group.Advisory().Generation,
					Scope:              "net-1",
					Candidates:         []string{"a", "advised-alt"},
					ExpiresAt:          time.Now().Add(90 * time.Second).Unix(),
					Retry:              true,
				}
				require.NoError(t, group.SetAdvisory(t.Context(), lease))

				// 1st TCP connection: "a" stalls -> hedged at 1.2s to prioritized "advised-alt" (NOT pool-fast!),
				// and "a" receives +600ms soft penalty so Now() shifts away immediately!
				start1 := time.Now()
				c1, err := group.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "app.test", DstPort: 443})
				require.NoError(t, err)
				_ = c1.Close()
				synctest.Wait()
				require.Equal(t, 1220*time.Millisecond, time.Since(start1))
				require.Equal(t, int32(1), advisedAlt.calls.Load(), "advisory alternate must be prioritized over non-advised pool member")
				require.Zero(t, poolFast.calls.Load())
				pen, quar := breaker.stateFor(a, "", time.Now())
				require.True(t, pen)
				require.False(t, quar)

				// Immediate 2nd TCP connection while "a" is penalized: 0ms stall!
				start2 := time.Now()
				c2, err := group.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "app.test", DstPort: 443})
				require.NoError(t, err)
				_ = c2.Close()
				require.Less(t, time.Since(start2), 100*time.Millisecond, "subsequent connection must not stall on penalized advisory primary")

				// After 8.1s soft penalty expires, one probation stall puts "a" into 20s quarantine!
				time.Sleep(8100 * time.Millisecond)
				resetFn()
				require.Equal(t, "a", group.Now())
				c3, err := group.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "app.test", DstPort: 443})
				require.NoError(t, err)
				_ = c3.Close()
				synctest.Wait()
				_, quar = breaker.stateFor(a, "", time.Now())
				require.True(t, quar, "2nd stall on advisory primary must quarantine it immediately")
				require.NotEqual(t, "a", group.Now())
			})
		})

		t.Run(kind+"/cold_hy2_over_3s_succeeds_instead_of_failing_closed", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Cold HY2 primary takes 3.6s (> old 3s sequential cutoff, < 8s HandshakeTimeout)
				// while alternate fails fast. Unified dialStaggeredHedged must NOT kill cold HY2 at 3s!
				coldHY2 := &recoveryProxy{measuredProxy: &measuredProxy{name: "cold-hy2", delay: 40, alive: true}, kind: C.Hysteria2, safe: true}
				brokenAlt := &recoveryProxy{measuredProxy: &measuredProxy{name: "broken-alt", delay: 80, alive: true}, kind: C.Vless, safe: true}

				coldHY2.dial = func(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
					timer := time.NewTimer(3600 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return nil, dialattempt.BeforeApplicationData(ctx.Err())
					case <-timer.C:
						_, peer, wrapped := newPipeOutboundConn("cold-hy2", C.Hysteria2)
						_ = peer.Close()
						return wrapped, nil
					}
				}
				brokenAlt.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
					return nil, dialattempt.BeforeApplicationData(errors.New("connection refused"))
				}

				provider := &advisoryProvider{&measuredProvider{proxies: []C.Proxy{coldHY2, brokenAlt}, version: 1}}
				opt := GroupCommonOption{Name: "cold-hy2-" + kind, URL: "", ExpectedStatus: "204", AdvisoryRetry: true}
				var group testAdvisoryGroup
				if kind == "url-test" {
					g, err := NewURLTest(opt, URLTestOption{Tolerance: 20}, coldHY2, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					group = g
				} else {
					g, err := NewFallback(opt, FallbackOption{}, coldHY2, []P.ProxyProvider{provider})
					require.NoError(t, err)
					t.Cleanup(func() { _ = g.Close() })
					group = g
				}

				lease := advisoryLease(group, "cold-hy2", "broken-alt")
				lease.Retry = true
				require.NoError(t, group.SetAdvisory(t.Context(), lease))

				ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
				defer cancel()
				started := time.Now()
				conn, err := group.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.test", DstPort: 443})
				require.NoError(t, err, "cold 3.6s HY2 handshake must succeed under AdvisoryLease instead of failing closed at 3s")
				_ = conn.Close()
				require.Equal(t, 3600*time.Millisecond, time.Since(started))
			})
		})
	}
}

func TestRecoveryReturnedStreamDetachedWhenLeaseCleared(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			group, _, a, b, c, lease := setupUnifiedRecoveryGroup(t, kind)
			left, right := net.Pipe()
			defer right.Close()
			defer left.Close()
			wrapped := outbound.NewConn(left, outbound.NewBase(outbound.BaseOption{Name: "b", Type: C.Vless}))
			a.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
				return nil, dialattempt.BeforeApplicationData(errors.New("connect"))
			}
			b.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
				return wrapped, nil
			}
			c.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
				t.Fatal("unexpected third candidate")
				return nil, nil
			}
			conn, err := group.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, Host: "stream.test", DstPort: 443})
			require.NoError(t, err)
			require.NoError(t, group.ClearAdvisory(lease.Revision, lease.Scope, lease.ExpectedGeneration))
			done := make(chan error, 1)
			go func() { _, werr := right.Write([]byte("x")); done <- werr }()
			buf := make([]byte, 1)
			_, err = conn.Read(buf)
			require.NoError(t, err)
			require.NoError(t, <-done)
			_ = conn.Close()
		})
	}
}

func TestNestedGroupsForwardSupportsSafeDialRetryAndGuardCycles(t *testing.T) {
	safeLeaf := newRecoveryProxy("hy2-safe")
	safeLeaf.kind = C.Hysteria2
	safeLeaf.safe = true

	unsafeLeaf := newRecoveryProxy("ss-unsafe")
	unsafeLeaf.kind = C.Shadowsocks
	unsafeLeaf.safe = false

	regProvider := &measuredProvider{proxies: []C.Proxy{safeLeaf, unsafeLeaf}, version: 1}
	regionalURLTest, err := NewURLTest(
		GroupCommonOption{Name: "🇺🇸 美国聚合", URL: "https://probe.invalid/"},
		URLTestOption{Tolerance: 20},
		safeLeaf,
		[]P.ProxyProvider{regProvider},
	)
	require.NoError(t, err)
	defer regionalURLTest.Close()

	regionalFallback, err := NewFallback(
		GroupCommonOption{Name: "🇯🇵 日本自动", URL: "https://probe.invalid/"},
		FallbackOption{},
		safeLeaf,
		[]P.ProxyProvider{regProvider},
	)
	require.NoError(t, err)
	defer regionalFallback.Close()

	urlTestProxy := adapter.NewProxy(regionalURLTest)
	fallbackProxy := adapter.NewProxy(regionalFallback)

	rootProvider := &measuredProvider{proxies: []C.Proxy{urlTestProxy, fallbackProxy, unsafeLeaf}, version: 1}
	rootSelector, err := NewSelector(
		GroupCommonOption{Name: "🚀 节点选择"},
		SelectorOption{DefaultSelected: "🇺🇸 美国聚合"},
		urlTestProxy,
		[]P.ProxyProvider{rootProvider},
	)
	require.NoError(t, err)
	defer rootSelector.Close()
	rootProxy := adapter.NewProxy(rootSelector)

	// 1) Root Selector -> Regional URLTest -> Safe HY2 leaf => true!
	require.True(t, supportsSafeDialRetry(urlTestProxy))
	require.True(t, supportsSafeDialRetry(rootProxy))

	// 2) Root Selector -> Regional Fallback -> Safe HY2 leaf => true!
	require.NoError(t, rootSelector.Set("🇯🇵 日本自动"))
	require.True(t, supportsSafeDialRetry(fallbackProxy))
	require.True(t, supportsSafeDialRetry(rootProxy))

	// 3) When active leaf switches to unsafe Shadowsocks, nested groups immediately report false!
	safeLeaf.alive = false
	safeLeaf.delay = 0xffff
	regionalURLTest.fastSingle.Reset()
	require.NoError(t, rootSelector.Set("🇺🇸 美国聚合"))
	require.False(t, supportsSafeDialRetry(urlTestProxy))
	require.False(t, supportsSafeDialRetry(rootProxy))

	// 4) Malformed cyclic group references terminate cleanly at maxSafeDialRetryUnwrapDepth without stack overflow.
	cyclicProviderA := &measuredProvider{version: 1}
	cyclicProviderB := &measuredProvider{version: 1}
	selA, err := NewSelector(GroupCommonOption{Name: "cycle-a"}, SelectorOption{DefaultSelected: "cycle-b"}, unsafeLeaf, []P.ProxyProvider{cyclicProviderA})
	require.NoError(t, err)
	selB, err := NewSelector(GroupCommonOption{Name: "cycle-b"}, SelectorOption{DefaultSelected: "cycle-a"}, unsafeLeaf, []P.ProxyProvider{cyclicProviderB})
	require.NoError(t, err)
	proxyA := adapter.NewProxy(selA)
	proxyB := adapter.NewProxy(selB)
	cyclicProviderA.proxies = []C.Proxy{proxyB}
	cyclicProviderA.version++
	cyclicProviderB.proxies = []C.Proxy{proxyA}
	cyclicProviderB.version++
	require.False(t, supportsSafeDialRetry(proxyA))
}

func TestRecoveryDefaultOffPreservesCanceledDialAccounting(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		for _, mode := range []string{"default-off", "lease-off", "admitted"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					a, b := newRecoveryProxy("a"), newRecoveryProxy("b")
					a.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return nil, context.Canceled }
					group, _ := newAdvisoryGroup(t, kind, a, b)
					var base *GroupBase
					var state *automaticSelection
					switch g := group.(type) {
					case *URLTest:
						base = g.GroupBase
						state = &g.automaticSelection
					case *Fallback:
						base = g.GroupBase
						state = &g.automaticSelection
					}
					require.Equal(t, "a", group.Now())
					state.retryEnabled = mode != "default-off"
					lease := advisoryLease(group, "b")
					lease.Retry = mode == "admitted"
					require.NoError(t, group.SetAdvisory(t.Context(), lease))
					t.Cleanup(func() { state.RetireAdvisory() })
					ctx, cancel := context.WithCancel(t.Context())
					cancel()
					_, err := group.DialContext(ctx, &C.Metadata{NetWork: C.TCP})
					require.ErrorIs(t, err, context.Canceled)
					synctest.Wait()
					base.failedTestMux.Lock()
					count := base.failedTimes.Load()
					base.failedTestMux.Unlock()
					if mode == "admitted" {
						require.Zero(t, count)
						require.Zero(t, a.calls.Load())
						require.ErrorIs(t, err, errRecoveryInterrupted)
					} else {
						require.Equal(t, int64(1), count)
						require.Equal(t, int32(1), a.calls.Load())
						require.NotErrorIs(t, err, errRecoveryInterrupted)
					}
				})
			})
		}
	}
}

type partialWriteFailure struct {
	C.Conn
	writes atomic.Int32
}

func (c *partialWriteFailure) NeedHandshake() bool { return true }
func (c *partialWriteFailure) Write([]byte) (int, error) {
	c.writes.Add(1)
	return 2, errors.New("partial application write")
}

func TestRecoveryNeverReplaysPartialFirstWrite(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			a, b := newRecoveryProxy("a"), newRecoveryProxy("b")
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			conn := &partialWriteFailure{Conn: outbound.NewConn(left, outbound.NewBase(outbound.BaseOption{Name: "a", Type: C.Vless}))}
			a.dial = func(context.Context, *C.Metadata) (C.Conn, error) { return conn, nil }
			b.dial = func(context.Context, *C.Metadata) (C.Conn, error) {
				t.Error("application data replayed")
				return nil, errors.New("unexpected alternate")
			}
			group, _ := newAdvisoryGroup(t, kind, a, b)
			require.Equal(t, "a", group.Now())
			var state *automaticSelection
			switch g := group.(type) {
			case *URLTest:
				state = &g.automaticSelection
			case *Fallback:
				state = &g.automaticSelection
			}
			state.retryEnabled = true
			t.Cleanup(state.RetireAdvisory)
			lease := advisoryLease(group, "b")
			lease.Retry = true
			require.NoError(t, group.SetAdvisory(t.Context(), lease))
			result, err := group.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP})
			require.NoError(t, err)
			n, err := result.Write([]byte("application"))
			require.Equal(t, 2, n)
			require.Error(t, err)
			require.Equal(t, int32(1), conn.writes.Load())
			require.Equal(t, int32(1), a.calls.Load())
			require.Zero(t, b.calls.Load())
		})
	}
}
