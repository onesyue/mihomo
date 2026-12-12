package outboundgroup

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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
