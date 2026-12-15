package recoveryprobe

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
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type testProbeLeaf struct {
	*outbound.Base
	address string
	fail    bool
	calls   atomic.Int32
}

func (p *testProbeLeaf) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	p.calls.Add(1)
	if p.fail {
		return nil, errors.New("probe dial failed")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", p.address)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, p), nil
}

func buildProbeEngine(t *testing.T, membersSpec []struct {
	name string
	kind C.AdapterType
	fail bool
}) (*Engine, map[string]*testProbeLeaf) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	proxies := make(map[string]C.Proxy)
	leaves := make(map[string]*testProbeLeaf)
	members := make([]C.Proxy, 0, len(membersSpec))
	for _, spec := range membersSpec {
		leaf := &testProbeLeaf{
			Base:    outbound.NewBase(outbound.BaseOption{Name: spec.name, Type: spec.kind}),
			address: srv.Listener.Addr().String(),
			fail:    spec.fail,
		}
		wrapped := adapter.NewProxy(leaf)
		proxies[spec.name] = wrapped
		leaves[spec.name] = leaf
		members = append(members, wrapped)
	}
	hc := provider.NewHealthCheck(members, "", 0, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("main-provider", members, hc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pd.Close() })
	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "main"},
		outboundgroup.SelectorOption{DefaultSelected: members[0].Name()},
		members[0],
		[]P.ProxyProvider{pd},
	)
	if err != nil {
		t.Fatal(err)
	}
	proxies["main"] = adapter.NewProxy(sel)

	engine := New(
		func(name string) (C.Proxy, bool) {
			p, ok := proxies[name]
			return p, ok
		},
		func() bool { return true },
	)
	engine.SetTargetForTest(srv.URL)
	return engine, leaves
}

func TestProbeZeroInitialPauseAndInterAttemptJitterOnlyOnRetry(t *testing.T) {
	// 1. First candidate healthy -> 0 pause() calls (no 400-1200ms delay before attempt #1!).
	engine1, leaves1 := buildProbeEngine(t, []struct {
		name string
		kind C.AdapterType
		fail bool
	}{
		{name: "current", kind: C.Vless, fail: true},
		{name: "cand-1", kind: C.Hysteria2, fail: false},
		{name: "cand-2", kind: C.Vless, fail: false},
	})
	var pauses1 atomic.Int32
	engine1.SetPauseForTest(func() time.Duration {
		pauses1.Add(1)
		return 500 * time.Millisecond
	})

	start := time.Now()
	res1 := engine1.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-first-fast",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current"},
		ProbeTarget: "default-204",
		Candidates: []Candidate{
			{Group: "main", Node: "cand-1"},
			{Group: "main", Node: "cand-2"},
		},
	})
	elapsed := time.Since(start)
	if res1.Status != "healthy_candidate" || res1.Attempted != 1 {
		t.Fatalf("unexpected first-candidate result: %+v", res1)
	}
	if pauses1.Load() != 0 {
		t.Fatalf("expected 0 pauses before first attempt, got %d", pauses1.Load())
	}
	if elapsed >= 400*time.Millisecond {
		t.Fatalf("first attempt unexpectedly slept %v", elapsed)
	}
	if leaves1["cand-1"].calls.Load() != 1 || leaves1["cand-2"].calls.Load() != 0 {
		t.Fatalf("unexpected dial counts: cand-1=%d cand-2=%d", leaves1["cand-1"].calls.Load(), leaves1["cand-2"].calls.Load())
	}

	// 2. First two fail, third succeeds -> pause() called twice (before attempt #2 and #3 only).
	engine2, _ := buildProbeEngine(t, []struct {
		name string
		kind C.AdapterType
		fail bool
	}{
		{name: "current", kind: C.Vless, fail: true},
		{name: "cand-1", kind: C.Hysteria2, fail: true},
		{name: "cand-2", kind: C.Vless, fail: true},
		{name: "cand-3", kind: C.Hysteria2, fail: false},
	})
	var pauses2 atomic.Int32
	engine2.SetPauseForTest(func() time.Duration {
		pauses2.Add(1)
		return time.Millisecond
	})
	res2 := engine2.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-three-attempts",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current"},
		ProbeTarget: "default-204",
		Candidates: []Candidate{
			{Group: "main", Node: "cand-1"},
			{Group: "main", Node: "cand-2"},
			{Group: "main", Node: "cand-3"},
		},
	})
	if res2.Status != "healthy_candidate" || res2.Attempted != 3 {
		t.Fatalf("unexpected third-candidate result: %+v", res2)
	}
	if pauses2.Load() != 2 {
		t.Fatalf("expected exactly 2 inter-attempt pauses for 3 attempts, got %d", pauses2.Load())
	}

	// 3. Pre-cancelled context before attempt #1 still exits immediately without dialing.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	res3 := engine2.Probe(canceledCtx, Request{
		Schema:      1,
		Episode:     "ep-canceled",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current"},
		ProbeTarget: "default-204",
		Candidates:  []Candidate{{Group: "main", Node: "cand-3"}},
	})
	if res3.Status != "cancelled" || res3.Attempted != 0 {
		t.Fatalf("expected cancelled with 0 attempts, got %+v", res3)
	}
}
