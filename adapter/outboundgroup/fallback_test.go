package outboundgroup

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func TestFallbackReplacesUnavailableSelection(t *testing.T) {
	for _, removed := range []bool{false, true} {
		name := "failed"
		if removed {
			name = "removed"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first := &measuredProxy{name: "first"}
			healthy := &measuredProxy{name: "healthy", alive: true}
			selected := &measuredProxy{name: "selected", alive: true}
			provider := &measuredProvider{proxies: []C.Proxy{first, healthy, selected}, version: 1}
			group, err := NewFallback(GroupCommonOption{Name: "fallback", URL: "https://probe.invalid/"},
				FallbackOption{}, first, []P.ProxyProvider{provider})
			if err != nil {
				t.Fatal(err)
			}
			group.ForceSet(selected.Name())
			if got := group.Now(); got != selected.Name() {
				t.Fatalf("healthy fixed selection = %s, want %s", got, selected.Name())
			}
			if removed {
				provider.proxies = []C.Proxy{first, healthy}
				provider.version++
			} else {
				selected.alive = false
			}
			if got := group.Now(); got != healthy.Name() {
				t.Fatalf("selection after %s fixed member = %s, want %s", name, got, healthy.Name())
			}
			first.alive = true
			if got := group.Now(); got != first.Name() {
				t.Fatalf("recovered first member = %s, want %s", got, first.Name())
			}
			first.alive = false
			healthy.alive = false
			if got := group.Now(); got != first.Name() {
				t.Fatalf("all unavailable = %s, want existing first-member fallback %s", got, first.Name())
			}
		})
	}
}

type failingDialProxy struct {
	*measuredProxy
	kind C.AdapterType
}

func (p *failingDialProxy) Type() C.AdapterType { return p.kind }
func (p *failingDialProxy) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, errors.New("i/o timeout")
}
func (p *failingDialProxy) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, errors.New("i/o timeout")
}

type countingHealthProvider struct {
	*measuredProvider
	healthChecks atomic.Int32
}

func (p *countingHealthProvider) Touch()       {}
func (p *countingHealthProvider) HealthCheck() { p.healthChecks.Add(1) }

func TestSerialFiveSecondDialFailuresTriggerHealthCheck(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		for _, proto := range []string{"tcp", "udp"} {
			t.Run(kind+"/"+proto, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					member := &failingDialProxy{
						measuredProxy: &measuredProxy{name: "node", delay: 20, alive: true},
						kind:          C.Hysteria2,
					}
					provider := &countingHealthProvider{
						measuredProvider: &measuredProvider{proxies: []C.Proxy{member}, version: 1},
					}
					opt := GroupCommonOption{
						Name:           "auto",
						URL:            "https://probe.invalid/",
						TestTimeout:    5000,
						MaxFailedTimes: 3,
					}
					var dialOnce func()
					if kind == "url-test" {
						g, err := NewURLTest(opt, URLTestOption{}, member, []P.ProxyProvider{provider})
						require.NoError(t, err)
						dialOnce = func() {
							if proto == "tcp" {
								_, _ = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP})
							} else {
								_, _ = g.ListenPacketContext(t.Context(), &C.Metadata{NetWork: C.UDP})
							}
						}
					} else {
						g, err := NewFallback(opt, FallbackOption{}, member, []P.ProxyProvider{provider})
						require.NoError(t, err)
						dialOnce = func() {
							if proto == "tcp" {
								_, _ = g.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP})
							} else {
								_, _ = g.ListenPacketContext(t.Context(), &C.Metadata{NetWork: C.UDP})
							}
						}
					}

					// Isolated failure followed by an idle period longer than the 30s
					// window: the next failure must start a fresh count at 1 rather
					// than being discarded into 0.
					dialOnce()
					synctest.Wait()
					require.Zero(t, provider.healthChecks.Load())

					time.Sleep(35 * time.Second)

					// Three serial 5.2s-spaced dial timeouts (exceeding testTimeout=5s).
					for attempt := 1; attempt <= 3; attempt++ {
						if attempt > 1 {
							time.Sleep(5200 * time.Millisecond)
						}
						dialOnce()
						synctest.Wait()
						if attempt < 3 {
							require.Zero(t, provider.healthChecks.Load(), "attempt %d", attempt)
						}
					}
					require.Equal(t, int32(1), provider.healthChecks.Load())
				})
			})
		}
	}
}

type slowFallbackProbeProxy struct {
	C.Proxy
	name         string
	alive        atomic.Bool
	probeStarted chan struct{}
	probeExited  chan struct{}
	startOnce    sync.Once
	exitOnce     sync.Once
	ctxErrVal    atomic.Value
	probeFn      func(ctx context.Context) (uint16, error)
}

func (p *slowFallbackProbeProxy) Name() string                      { return p.name }
func (p *slowFallbackProbeProxy) AliveForTestUrl(string) bool       { return p.alive.Load() }
func (p *slowFallbackProbeProxy) LastDelayForTestUrl(string) uint16 { return 25 }

func (p *slowFallbackProbeProxy) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.startOnce.Do(func() {
		if p.probeStarted != nil {
			close(p.probeStarted)
		}
	})
	defer p.exitOnce.Do(func() {
		if p.probeExited != nil {
			close(p.probeExited)
		}
	})
	if p.probeFn != nil {
		return p.probeFn(ctx)
	}
	<-ctx.Done()
	if err := ctx.Err(); err != nil {
		p.ctxErrVal.Store(err)
		return 0, err
	}
	return 0, nil
}

func TestFallbackSetReturnsImmediatelyAndCancelsOnClose(t *testing.T) {
	t.Parallel()
	healthy := &measuredProxy{name: "healthy", alive: true, delay: 20}
	slow := &slowFallbackProbeProxy{
		name:         "slow-dead",
		probeStarted: make(chan struct{}),
		probeExited:  make(chan struct{}),
	}
	provider := &measuredProvider{proxies: []C.Proxy{healthy, slow}, version: 1}
	group, err := NewFallback(
		GroupCommonOption{Name: "fallback-async-set", URL: "https://probe.invalid/"},
		FallbackOption{},
		healthy,
		[]P.ProxyProvider{provider},
	)
	require.NoError(t, err)

	start := time.Now()
	require.NoError(t, group.Set("slow-dead"))
	setElapsed := time.Since(start)
	require.Less(t, setElapsed, 50*time.Millisecond, "Fallback.Set must not block synchronously on 5s URLTest")
	require.Equal(t, "slow-dead", group.Fixed())

	select {
	case <-slow.probeStarted:
	case <-time.After(time.Second):
		t.Fatal("background URLTest probe never started")
	}

	closeStart := time.Now()
	require.NoError(t, group.Close())
	closeElapsed := time.Since(closeStart)
	require.Less(t, closeElapsed, 100*time.Millisecond, "Fallback.Close must cancel in-flight Set URLTest immediately")

	select {
	case <-slow.probeExited:
	case <-time.After(time.Second):
		t.Fatal("background URLTest probe did not exit on Close")
	}
	gotErr, _ := slow.ctxErrVal.Load().(error)
	require.ErrorIs(t, gotErr, context.Canceled)
}

func TestFallbackSetNilProbeCtxFallbackRefreshesSelectionAsynchronously(t *testing.T) {
	t.Parallel()
	healthy := &measuredProxy{name: "healthy", alive: true, delay: 20}
	releaseProbe := make(chan struct{})
	recovering := &slowFallbackProbeProxy{
		name:         "recovering",
		probeStarted: make(chan struct{}),
		probeExited:  make(chan struct{}),
	}
	recovering.probeFn = func(ctx context.Context) (uint16, error) {
		select {
		case <-releaseProbe:
			recovering.alive.Store(true)
			return 35, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}

	provider := &measuredProvider{proxies: []C.Proxy{healthy, recovering}, version: 1}
	group, err := NewFallback(
		GroupCommonOption{Name: "fallback-nil-probectx", URL: "https://probe.invalid/"},
		FallbackOption{},
		healthy,
		[]P.ProxyProvider{provider},
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = group.Close() })

	// Explicitly exercise nil probeCtx fallback to context.Background().
	group.probeMu.Lock()
	if group.cancelProbes != nil {
		group.cancelProbes()
		group.cancelProbes = nil
	}
	group.probeCtx = nil
	group.probeMu.Unlock()

	require.NoError(t, group.Set("recovering"))
	select {
	case <-recovering.probeStarted:
	case <-time.After(time.Second):
		t.Fatal("background URLTest probe with nil probeCtx did not start")
	}

	// While recovering is still unverified, Now() serves healthy traffic without blocking.
	require.Equal(t, "healthy", group.Now())

	close(releaseProbe)
	select {
	case <-recovering.probeExited:
	case <-time.After(time.Second):
		t.Fatal("background URLTest probe did not finish")
	}

	require.Eventually(t, func() bool {
		return group.Now() == "recovering" && group.Fixed() == "recovering"
	}, time.Second, 5*time.Millisecond)
}
