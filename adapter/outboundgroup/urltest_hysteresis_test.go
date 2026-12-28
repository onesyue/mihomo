package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

type measuredProxy struct {
	C.Proxy
	name  string
	delay uint16
	alive bool
}

func (p *measuredProxy) Name() string                      { return p.name }
func (p *measuredProxy) AliveForTestUrl(string) bool       { return p.alive }
func (p *measuredProxy) LastDelayForTestUrl(string) uint16 { return p.delay }

type measuredProvider struct {
	P.ProxyProvider
	proxies []C.Proxy
	version uint32
}

func (p *measuredProvider) Proxies() []C.Proxy { return p.proxies }
func (p *measuredProvider) Version() uint32    { return p.version }

func measuredGroup(t *testing.T, proxies []C.Proxy) (*URLTest, *measuredProvider) {
	t.Helper()
	provider := &measuredProvider{proxies: proxies, version: 1}
	group, err := NewURLTest(GroupCommonOption{Name: "auto", URL: "https://probe.invalid/"},
		URLTestOption{Tolerance: 50}, proxies[0], []P.ProxyProvider{provider})
	if err != nil {
		t.Fatal(err)
	}
	return group, provider
}

func TestURLTestHysteresisAtEveryProviderPosition(t *testing.T) {
	for position := range 3 {
		for _, improvement := range []uint16{1, 49, 50, 51} {
			t.Run(fmt.Sprintf("position=%d/improvement=%d", position, improvement), func(t *testing.T) {
				current := &measuredProxy{name: "current", delay: 100, alive: true}
				alternate := &measuredProxy{name: "alternate", delay: 200, alive: true}
				third := &measuredProxy{name: "third", delay: 300, alive: true}
				proxies := []C.Proxy{alternate, third}
				proxies = append(proxies[:position], append([]C.Proxy{current}, proxies[position:]...)...)
				group, _ := measuredGroup(t, proxies)
				if got := group.Now(); got != "current" {
					t.Fatalf("initial = %s", got)
				}
				alternate.delay = 100 - improvement
				group.fastSingle.Reset()
				want := "current"
				if improvement > 50 {
					want = "alternate"
				}
				if got := group.Now(); got != want {
					t.Fatalf("selected = %s, want %s", got, want)
				}
			})
		}
	}
}

func TestURLTestHysteresisDoesNotRetainUnavailableOrRemovedProxy(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(fmt.Sprintf("removed=%t", removed), func(t *testing.T) {
			current := &measuredProxy{name: "current", delay: 100, alive: true}
			alternate := &measuredProxy{name: "alternate", delay: 110, alive: true}
			group, provider := measuredGroup(t, []C.Proxy{current, alternate})
			if got := group.Now(); got != "current" {
				t.Fatal(got)
			}
			if removed {
				provider.proxies = []C.Proxy{alternate}
				provider.version++
			} else {
				current.alive = false
				current.delay = 65535
			}
			group.fastSingle.Reset()
			if got := group.Now(); got != "alternate" {
				t.Fatalf("failed route retained: %s", got)
			}
		})
	}
}

func TestURLTestDefaultsZeroToleranceTo50msAntiJitter(t *testing.T) {
	current := &measuredProxy{name: "current", delay: 100, alive: true}
	alternate := &measuredProxy{name: "alternate", delay: 140, alive: true}
	provider := &measuredProvider{proxies: []C.Proxy{current, alternate}, version: 1}
	group, err := NewURLTest(
		GroupCommonOption{Name: "auto-default-tol", URL: "https://probe.invalid/"},
		URLTestOption{}, // Tolerance omitted (0) -> must default to 50ms
		current,
		[]P.ProxyProvider{provider},
	)
	if err != nil {
		t.Fatal(err)
	}
	if group.tolerance != 50 {
		t.Fatalf("tolerance = %d, want 50", group.tolerance)
	}
	if got := group.Now(); got != "current" {
		t.Fatalf("initial = %s, want current", got)
	}
	// 1ms..50ms improvement must NOT thrash fastNode; 51ms improvement switches cleanly.
	alternate.delay = 50
	group.fastSingle.Reset()
	if got := group.Now(); got != "current" {
		t.Fatalf("50ms diff switched prematurely to %s", got)
	}
	alternate.delay = 49
	group.fastSingle.Reset()
	if got := group.Now(); got != "alternate" {
		t.Fatalf("51ms improvement did not switch: got %s", got)
	}
}

func TestURLTestDualHysteresis15PercentMarginAnd15sDwellWindow(t *testing.T) {
	t.Run("relative_15_percent_margin_blocks_sub_15_percent_flapping_on_high_rtt", func(t *testing.T) {
		tests := []struct {
			name           string
			tolerance      uint16
			currentDelay   uint16
			candidateDelay uint16
			wantWinner     string
		}{
			{
				// current=400ms => 15% is 60ms (> 30ms tolerance). Candidate=345ms (55ms = 13.75% improvement) -> NO switch!
				name:           "13.75_percent_improvement_does_not_flap",
				tolerance:      30,
				currentDelay:   400,
				candidateDelay: 345,
				wantWinner:     "current",
			},
			{
				// Exact boundary: 400 - 340 = 60ms == 15% -> strict '>' required -> NO switch!
				name:           "exact_15_percent_boundary_does_not_flap",
				tolerance:      30,
				currentDelay:   400,
				candidateDelay: 340,
				wantWinner:     "current",
			},
			{
				// 400 - 339 = 61ms > 60ms (15.25% > 15%) -> real degradation/improvement switches!
				name:           "above_15_percent_improvement_switches",
				tolerance:      30,
				currentDelay:   400,
				candidateDelay: 339,
				wantWinner:     "candidate",
			},
			{
				// Low RTT: current=100ms => 15% is 15ms (< 50ms tolerance), so 50ms floor governs.
				name:           "low_rtt_uses_tolerance_floor",
				tolerance:      50,
				currentDelay:   100,
				candidateDelay: 60,
				wantWinner:     "current",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				current := &measuredProxy{name: "current", delay: tc.currentDelay, alive: true}
				candidate := &measuredProxy{name: "candidate", delay: tc.currentDelay + 100, alive: true}
				provider := &measuredProvider{proxies: []C.Proxy{current, candidate}, version: 1}
				group, err := NewURLTest(
					GroupCommonOption{Name: "auto-rel", URL: "https://probe.invalid/"},
					URLTestOption{Tolerance: tc.tolerance},
					current,
					[]P.ProxyProvider{provider},
				)
				require.NoError(t, err)
				require.Equal(t, "current", group.Now())

				candidate.delay = tc.candidateDelay
				group.fastSingle.Reset()
				require.Equal(t, tc.wantWinner, group.Now())
			})
		}
	})

	t.Run("15s_post_switch_dwell_prevents_ping_pong_but_bypasses_on_failure_or_quarantine", func(t *testing.T) {
		for _, bypassMode := range []string{"hold_then_expire", "probe_dead_bypass", "circuit_breaker_bypass"} {
			t.Run(bypassMode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					nodeA := &hedgedTestProxy{
						measuredProxy: &measuredProxy{name: "node-a", delay: 120, alive: true},
						kind:          C.Vless,
					}
					nodeB := &hedgedTestProxy{
						measuredProxy: &measuredProxy{name: "node-b", delay: 180, alive: true},
						kind:          C.Vless,
					}
					provider := &measuredProvider{proxies: []C.Proxy{nodeA, nodeB}, version: 1}
					group, err := NewURLTest(
						GroupCommonOption{Name: "auto-dwell", URL: "https://probe.invalid/"},
						URLTestOption{Tolerance: 30},
						nodeA,
						[]P.ProxyProvider{provider},
					)
					require.NoError(t, err)
					defer group.Close()

					// Initial selection picks node-a (no switch yet).
					require.Equal(t, "node-a", group.Now())

					// 1st switch: node-b drops to 40ms (120 > 40 + 30) -> switches immediately and starts 15s dwell.
					nodeB.delay = 40
					group.fastSingle.Reset()
					require.Equal(t, "node-b", group.Now())

					// 4s later (inside 15s dwell), node-b degrades to 150ms while node-a is 45ms.
					time.Sleep(4 * time.Second)
					nodeB.delay = 150
					nodeA.delay = 45
					group.fastSingle.Reset()

					switch bypassMode {
					case "hold_then_expire":
						// Healthy node-b is held during the 15s post-switch dwell window!
						require.Equal(t, "node-b", group.Now(), "healthy winner inside 15s dwell must not ping-pong")
						// At t=14.9s, still inside 15s dwell -> still held.
						time.Sleep(10900 * time.Millisecond)
						group.fastSingle.Reset()
						require.Equal(t, "node-b", group.Now())
						// At t=15.1s, dwell expires -> switches cleanly to node-a!
						time.Sleep(200 * time.Millisecond)
						group.fastSingle.Reset()
						require.Equal(t, "node-a", group.Now())

					case "probe_dead_bypass":
						nodeB.alive = false
						nodeB.delay = 0xffff
						group.fastSingle.Reset()
						require.Equal(t, "node-a", group.Now(), "probe failure must bypass 15s dwell immediately")

					case "circuit_breaker_bypass":
						group.breaker.recordFailureTransition(nodeB, context.Background(), errors.New("dial reset"), group.testUrl, time.Now())
						group.fastSingle.Reset()
						require.Equal(t, "node-a", group.Now(), "circuit-breaker penalty/quarantine must bypass 15s dwell immediately")
					}
				})
			})
		}
	})
}
