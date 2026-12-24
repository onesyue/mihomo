package outboundgroup

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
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

	// 2) High-jitter node (latest=45ms, spike=305ms -> 45 + (305-45)/2 = 175ms)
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
	require.Equal(t, uint32(175), jitterGroup.effectiveDelay(jittery))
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
