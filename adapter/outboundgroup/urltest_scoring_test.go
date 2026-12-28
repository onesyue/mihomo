package outboundgroup

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type historyMeasuredProxy struct {
	*measuredProxy
	history []C.DelayHistory
}

func (p *historyMeasuredProxy) DelayHistoryForTestUrl(string) []C.DelayHistory {
	return append([]C.DelayHistory(nil), p.history...)
}

func delaysToHistory(delays ...uint16) []C.DelayHistory {
	out := make([]C.DelayHistory, 0, len(delays))
	now := time.Now()
	for i, d := range delays {
		out = append(out, C.DelayHistory{
			Time:  now.Add(time.Duration(i) * time.Second),
			Delay: d,
		})
	}
	return out
}

func TestURLTestEffectiveDelayPenalizesPacketLossAndJitter(t *testing.T) {
	// 1) Mainland GFW 50%-loss throttled node (latest=35ms, 2 recent fails -> 35 + 2*180 = 395ms)
	//    vs rock-solid 0%-loss 60ms node (effective = 60ms).
	flaky := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "flaky-35ms", delay: 35, alive: true},
		history:       delaysToHistory(0, 35, 0, 35),
	}
	stable := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "stable-60ms", delay: 60, alive: true},
		history:       delaysToHistory(60, 60, 60, 60),
	}
	group, _ := measuredGroup(t, []C.Proxy{flaky, stable})
	require.Equal(t, uint32(395), group.effectiveDelay(flaky))
	require.Equal(t, uint32(60), group.effectiveDelay(stable))
	require.Equal(t, "stable-60ms", group.Now(), "stable 0%%-loss 60ms node must beat 50%%-loss 35ms node")

	// 2) High-jitter node (samples=[45, 305, 50, 45], round(ewma=84.585)=85 + (305-45)/2=130 -> 215ms)
	//    vs low-jitter 65ms node ([64, 66, 65, 65] -> 65 + (66-64)/2 = 66ms).
	jittery := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "jittery-45ms", delay: 45, alive: true},
		history:       delaysToHistory(45, 305, 50, 45),
	}
	solid := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "solid-65ms", delay: 65, alive: true},
		history:       delaysToHistory(64, 66, 65, 65),
	}
	jitterGroup, _ := measuredGroup(t, []C.Proxy{jittery, solid})
	require.Equal(t, uint32(215), jitterGroup.effectiveDelay(jittery))
	require.Equal(t, uint32(66), jitterGroup.effectiveDelay(solid))
	require.Equal(t, "solid-65ms", jitterGroup.Now(), "low-jitter 65ms node must beat spikey 45..305ms node")

	// 3) Only the last 4 entries count: older failures beyond the 4-sample window age out cleanly.
	recovered := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "recovered-40ms", delay: 40, alive: true},
		history:       delaysToHistory(0, 0, 0, 40, 40, 40, 40),
	}
	recoveredGroup, _ := measuredGroup(t, []C.Proxy{stable, recovered})
	require.Equal(t, uint32(40), recoveredGroup.effectiveDelay(recovered))
	require.Equal(t, "recovered-40ms", recoveredGroup.Now())

	// 4) Overflow clamp safety: extreme near-uint16-max delays + fails + jitter never wrap around,
	//    and still rank strictly ahead of untested (0xffff) and dead nodes.
	extreme := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "extreme", delay: 65500, alive: true},
		history:       delaysToHistory(0, 0, 10, 65500),
	}
	untested := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "untested", delay: 0xffff, alive: true},
	}
	dead := &historyMeasuredProxy{
		measuredProxy: &measuredProxy{name: "dead", delay: 0xffff, alive: false},
	}
	clampGroup, _ := measuredGroup(t, []C.Proxy{dead, untested, extreme})
	require.Equal(t, urlTestMaxMeasuredDelay, clampGroup.effectiveDelay(extreme))
	require.Less(t, clampGroup.effectiveDelay(extreme), clampGroup.effectiveDelay(untested))
	require.Less(t, clampGroup.effectiveDelay(untested), clampGroup.effectiveDelay(dead))
	require.Equal(t, "extreme", clampGroup.Now())
}

type scriptedDelayAdapter struct {
	*outbound.Base
	targetAddr string
	step       atomic.Int32
	schedule   []time.Duration // negative duration => simulate timeout/failure
}

func (a *scriptedDelayAdapter) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	idx := int(a.step.Add(1)) - 1
	var d time.Duration
	if idx < len(a.schedule) {
		d = a.schedule[idx]
	} else if len(a.schedule) > 0 {
		d = a.schedule[len(a.schedule)-1]
	}
	if d < 0 {
		return nil, errors.New("simulated GFW UDP/TCP packet loss")
	}
	if d > 0 {
		timer := time.NewTimer(d)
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
	return outbound.NewConn(c, a), nil
}

func TestURLTestEndToEndWithRealAdapterProxyDelayHistory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	// lossyNode fails rounds 1 & 3, succeeds fast (~5ms) on rounds 2 & 4.
	lossyNode := adapter.NewProxy(&scriptedDelayAdapter{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "lossy-fast", Type: C.Hysteria2}),
		targetAddr: srv.Listener.Addr().String(),
		schedule:   []time.Duration{-1, 5 * time.Millisecond, -1, 5 * time.Millisecond},
	})
	// steadyNode succeeds all 4 rounds at ~45ms with near-zero jitter.
	steadyNode := adapter.NewProxy(&scriptedDelayAdapter{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "steady-clean", Type: C.Vless}),
		targetAddr: srv.Listener.Addr().String(),
		schedule:   []time.Duration{45 * time.Millisecond, 45 * time.Millisecond, 45 * time.Millisecond, 45 * time.Millisecond},
	})

	provider := &measuredProvider{proxies: []C.Proxy{lossyNode, steadyNode}, version: 1}
	group, err := NewURLTest(
		GroupCommonOption{Name: "auto-e2e", URL: srv.URL},
		URLTestOption{Tolerance: 20},
		lossyNode,
		[]P.ProxyProvider{provider},
	)
	require.NoError(t, err)

	for range 4 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := group.URLTest(ctx, srv.URL, nil)
		cancel()
		require.NoError(t, err)
	}

	// Both nodes are alive after round 4, and lossyNode has a lower raw LastDelay (~5-15ms < ~45-60ms),
	// yet steadyNode wins because lossyNode carries 2*180ms = 360ms loss penalty in its 4-probe window!
	require.True(t, lossyNode.AliveForTestUrl(srv.URL))
	require.True(t, steadyNode.AliveForTestUrl(srv.URL))
	require.Less(t, lossyNode.LastDelayForTestUrl(srv.URL), steadyNode.LastDelayForTestUrl(srv.URL))
	require.Equal(t, "steady-clean", group.Now())
}

type typedHistoryProxy struct {
	*historyMeasuredProxy
	kind C.AdapterType
}

func (p *typedHistoryProxy) Type() C.AdapterType { return p.kind }

func newTypedHistoryProxy(name string, kind C.AdapterType, delay uint16, alive bool, samples ...uint16) *typedHistoryProxy {
	if len(samples) == 0 && delay != 0 && delay != 0xffff {
		samples = []uint16{delay}
	}
	return &typedHistoryProxy{
		historyMeasuredProxy: &historyMeasuredProxy{
			measuredProxy: &measuredProxy{name: name, delay: delay, alive: alive},
			history:       delaysToHistory(samples...),
		},
		kind: kind,
	}
}

func TestURLTestHysteria2ReliabilityBias(t *testing.T) {
	// Probed VLESS at 100ms beats probed HY2 at 80ms: 100 < 80+40.
	vless := newTypedHistoryProxy("vless", C.Vless, 100, true)
	hy2 := newTypedHistoryProxy("hy2", C.Hysteria2, 80, true)
	group, _ := measuredGroup(t, []C.Proxy{hy2, vless})
	require.Equal(t, uint32(100), group.effectiveDelay(vless))
	require.Equal(t, uint32(120), group.effectiveDelay(hy2))
	require.Equal(t, "vless", group.Now())

	// HY2 at 80ms still beats VLESS at 160ms: 80+40 = 120 < 160.
	faster := newTypedHistoryProxy("hy2-fast", C.Hysteria2, 80, true)
	slower := newTypedHistoryProxy("vless-slow", C.Vless, 160, true)
	fasterGroup, _ := measuredGroup(t, []C.Proxy{slower, faster})
	require.Equal(t, uint32(120), fasterGroup.effectiveDelay(faster))
	require.Equal(t, uint32(160), fasterGroup.effectiveDelay(slower))
	require.Equal(t, "hy2-fast", fasterGroup.Now())

	// A dead VLESS incumbent fails over to HY2 on the next selection.
	live := newTypedHistoryProxy("vless-live", C.Vless, 100, true)
	backup := newTypedHistoryProxy("hy2-backup", C.Hysteria2, 80, true)
	failGroup, _ := measuredGroup(t, []C.Proxy{live, backup})
	require.Equal(t, "vless-live", failGroup.Now())
	live.alive = false
	failGroup.fastSingle.Reset()
	require.Equal(t, "hy2-backup", failGroup.Now())

	// Extreme probed HY2 delay clamps to the measured ceiling and stays
	// strictly ahead of untested and dead sentinels.
	extreme := newTypedHistoryProxy("hy2-extreme", C.Hysteria2, 65500, true, 0, 0, 10, 65500)
	untested := newTypedHistoryProxy("untested", C.Vless, 0xffff, true)
	dead := newTypedHistoryProxy("dead", C.Vless, 0xffff, false)
	clampGroup, _ := measuredGroup(t, []C.Proxy{dead, untested, extreme})
	require.Equal(t, urlTestMaxMeasuredDelay, clampGroup.effectiveDelay(extreme))
	require.Less(t, clampGroup.effectiveDelay(extreme), clampGroup.effectiveDelay(untested))
	require.Less(t, clampGroup.effectiveDelay(untested), clampGroup.effectiveDelay(dead))
	require.Equal(t, "hy2-extreme", clampGroup.Now())
}

func TestURLTestEWMATrendAndAdvisoryPriorPenaltyTableDriven(t *testing.T) {
	t.Run("ewma_and_positive_degradation_trend_table", func(t *testing.T) {
		tests := []struct {
			name    string
			samples []uint16
			latest  uint16
			want    uint32
		}{
			{
				name:    "steady_samples_zero_trend",
				samples: []uint16{80, 80, 80, 80},
				latest:  80,
				want:    80,
			},
			{
				// ewma: 50 -> 50 -> 50 -> 0.35*250+0.65*50 = 120.0
				// trend: 0.4 * (250 - 120.0) = 52.0 => rttScore = 172
				// jitter (last 4): (250 - 50)/2 = 100 => 172 + 100 = 272
				name:    "sudden_upward_spike_adds_degradation_trend_penalty",
				samples: []uint16{50, 50, 50, 250},
				latest:  250,
				want:    272,
			},
			{
				// ewma: 200 -> 200 -> 200 -> 0.35*50+0.65*200 = 147.5 (zero positive trend) => rttScore = 148
				// jitter (last 4): (200 - 50)/2 = 75 => 148 + 75 = 223 (dampens single lucky low packet!)
				name:    "single_lucky_low_sample_dampened_by_ewma",
				samples: []uint16{200, 200, 200, 50},
				latest:  50,
				want:    223,
			},
			{
				// 8-sample series exercises full rolling EWMA beyond 4-sample fail/jitter window:
				// [200, 200, 200, 200, 60, 60, 60, 60]:
				// ewma after 4x200 = 200
				// s5(60): 151.0 -> s6(60): 119.15 -> s7(60): 98.4475 -> s8(60): 84.990875 => round=85
				// trailing 4 window [60,60,60,60]: fails=0, jitter=0 => effective=85
				name:    "multi_window_ewma_remembers_prior_congestion_tail",
				samples: []uint16{200, 200, 200, 200, 60, 60, 60, 60},
				latest:  60,
				want:    85,
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				node := &historyMeasuredProxy{
					measuredProxy: &measuredProxy{name: tc.name, delay: tc.latest, alive: true},
					history:       delaysToHistory(tc.samples...),
				}
				group, _ := measuredGroup(t, []C.Proxy{node})
				require.Equal(t, tc.want, group.effectiveDelay(node))
			})
		}
	})

	t.Run("prior_penalty_ms_steers_urltest_and_fallback_and_clamps_to_2000ms", func(t *testing.T) {
		for _, kind := range []string{"url-test", "fallback"} {
			t.Run(kind, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					fastPeakDegraded := newAdvisoryMember("hk-evening-congested", 35)
					cleanCarrier := newAdvisoryMember("sg-carrier-clean", 90)
					heavyPenalized := newAdvisoryMember("jp-overloaded", 40)

					group, _ := newAdvisoryGroup(t, kind, fastPeakDegraded, cleanCarrier, heavyPenalized)
					require.Equal(t, "hk-evening-congested", group.Now())

					lease := advisoryLease(group, "sg-carrier-clean")
					lease.PriorPenaltyMS = map[string]uint16{
						"hk-evening-congested": 600,
						"jp-overloaded":        5000, // must clamp to 2000ms
					}
					require.NoError(t, group.SetAdvisory(t.Context(), lease))

					status := group.Advisory()
					require.True(t, status.Active)
					require.Equal(t, uint16(600), status.PriorPenaltyMS["hk-evening-congested"])
					require.Equal(t, MaxAdvisoryPriorPenaltyMS, status.PriorPenaltyMS["jp-overloaded"])

					if u, ok := group.(*URLTest); ok {
						now := time.Now()
						require.Equal(t, uint32(635), u.scoredDelay(fastPeakDegraded, now, false))
						require.Equal(t, uint32(90), u.scoredDelay(cleanCarrier, now, false))
						require.Equal(t, uint32(2040), u.scoredDelay(heavyPenalized, now, false))
					}

					// Both URLTest and Fallback must steer away from hk-evening-congested to sg-carrier-clean!
					require.Equal(t, "sg-carrier-clean", group.Now())

					// Expiring the advisory lease restores neutral prior scoring automatically.
					time.Sleep(61 * time.Second)
					resetAdvisorySelection(group)
					if u, ok := group.(*URLTest); ok {
						// Also past 15s dwell window (>61s), so hk-evening-congested (35ms) reclaims winner.
						require.Equal(t, uint32(35), u.scoredDelay(fastPeakDegraded, time.Now(), false))
					}
					require.Equal(t, "hk-evening-congested", group.Now())
				})
			})
		}
	})
}
