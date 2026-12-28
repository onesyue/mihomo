package recoveryprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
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

func TestProbeMultiProtocolCandidatesAndSingleOwnerCommitFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	type memberDef struct {
		name string
		kind C.AdapterType
		fail bool
		via  string
	}
	defs := []memberDef{
		{name: "current-hy2", kind: C.Hysteria2, fail: true},
		{name: "direct-skip", kind: C.Direct, fail: false},
		{name: "reject-skip", kind: C.Reject, fail: false},
		{name: "chained-skip", kind: C.Trojan, fail: false, via: "upstream-group"},
		{name: "trojan-dead", kind: C.Trojan, fail: true},
		{name: "ss-dead", kind: C.Shadowsocks, fail: true},
		{name: "vmess-good", kind: C.Vmess, fail: false},
		{name: "tuic-good", kind: C.Tuic, fail: false},
		{name: "anytls-good", kind: C.AnyTLS, fail: false},
	}

	proxies := make(map[string]C.Proxy)
	leaves := make(map[string]*chainedTestProbeLeaf)
	members := make([]C.Proxy, 0, len(defs))
	for _, d := range defs {
		leaf := &chainedTestProbeLeaf{
			testProbeLeaf: testProbeLeaf{
				Base:    outbound.NewBase(outbound.BaseOption{Name: d.name, Type: d.kind}),
				address: srv.Listener.Addr().String(),
				fail:    d.fail,
			},
			via: d.via,
		}
		wrapped := adapter.NewProxy(leaf)
		proxies[d.name] = wrapped
		leaves[d.name] = leaf
		members = append(members, wrapped)
	}

	hc := provider.NewHealthCheck(members, "", 0, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("multi-proto-provider", members, hc)
	if err != nil {
		t.Fatal(err)
	}
	defer pd.Close()

	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "main"},
		outboundgroup.SelectorOption{DefaultSelected: "current-hy2"},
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
	engine.SetPauseForTest(func() time.Duration { return 0 })

	// 1) HTTP request with "commit": false probes Trojan (fail) -> Shadowsocks (fail) -> Vmess (ok),
	//    skips Direct/Reject/chained leaves, reports protocol_attempts accurately, and DOES NOT mutate sel.Now()!
	reqBody := `{
		"schema": 1,
		"episode": "ep-multi-nocommit",
		"root": "main",
		"current": {"group": "main", "selection": "current-hy2"},
		"probe_target": "default-204",
		"commit": false,
		"candidates": [
			{"group": "main", "node": "direct-skip"},
			{"group": "main", "node": "reject-skip"},
			{"group": "main", "node": "chained-skip"},
			{"group": "main", "node": "trojan-dead"},
			{"group": "main", "node": "ss-dead"},
			{"group": "main", "node": "vmess-good"},
			{"group": "main", "node": "tuic-good"}
		]
	}`
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/yuelink/recovery/probe", strings.NewReader(reqBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var res Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	// Eligible = current-hy2 + trojan-dead + ss-dead + vmess-good + tuic-good + anytls-good = 6
	if res.Status != "healthy_candidate" || !res.CheckedThisEpisode || res.Eligible != 6 ||
		res.Attempted != 3 || res.Failed != 2 || res.Unattempted != 3 {
		t.Fatalf("unexpected multi-protocol result: %+v", res)
	}
	if len(res.Route) != 1 || res.Route[0] != (Selection{Group: "main", Selection: "vmess-good"}) {
		t.Fatalf("unexpected route: %+v", res.Route)
	}
	if res.ProtocolAttempts["trojan"] != 1 || res.ProtocolAttempts["shadowsocks"] != 1 || res.ProtocolAttempts["vmess"] != 1 {
		t.Fatalf("unexpected protocol_attempts: %+v", res.ProtocolAttempts)
	}
	if sel.Now() != "current-hy2" {
		t.Fatalf("commit=false must preserve single-owner selector state, but sel.Now()=%s", sel.Now())
	}
	if leaves["direct-skip"].calls.Load() != 0 || leaves["reject-skip"].calls.Load() != 0 || leaves["chained-skip"].calls.Load() != 0 {
		t.Fatal("Direct/Reject/chained leaf must never be dialed")
	}

	// 2) Tuic & AnyTLS are also admitted cleanly; DryRun=true skips commit, default (omitted) commits selector.
	resDry := engine.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-tuic-dryrun",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current-hy2"},
		ProbeTarget: "default-204",
		DryRun:      true,
		Candidates:  []Candidate{{Group: "main", Node: "tuic-good"}},
	})
	if resDry.Status != "healthy_candidate" || resDry.ProtocolAttempts["tuic"] != 1 || sel.Now() != "current-hy2" {
		t.Fatalf("tuic dry-run unexpected: res=%+v sel=%s", resDry, sel.Now())
	}

	resCommit := engine.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-anytls-default-commit",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current-hy2"},
		ProbeTarget: "default-204",
		Candidates:  []Candidate{{Group: "main", Node: "anytls-good"}},
	})
	if resCommit.Status != "healthy_candidate" || resCommit.ProtocolAttempts["anytls"] != 1 || sel.Now() != "anytls-good" {
		t.Fatalf("anytls default commit unexpected: res=%+v sel=%s", resCommit, sel.Now())
	}

	// 3) Contradictory commit=true + dry_run=true is rejected as invalid_request.
	trueVal := true
	badRes := engine.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-contradiction",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "anytls-good"},
		ProbeTarget: "default-204",
		Commit:      &trueVal,
		DryRun:      true,
		Candidates:  []Candidate{{Group: "main", Node: "vmess-good"}},
	})
	if badRes.Status != "invalid_request" {
		t.Fatalf("expected invalid_request for contradictory commit/dry_run, got %+v", badRes)
	}
}

type chainedTestProbeLeaf struct {
	testProbeLeaf
	via string
}

func (p *chainedTestProbeLeaf) ProxyInfo() C.ProxyInfo {
	info := p.Base.ProxyInfo()
	info.DialerProxy = p.via
	return info
}

func TestDefaultInterCandidatePauseCadence80To200ms(t *testing.T) {
	eng := New(func(string) (C.Proxy, bool) { return nil, false }, func() bool { return true })
	for range 200 {
		d := eng.pause()
		if d < 80*time.Millisecond || d >= 200*time.Millisecond {
			t.Fatalf("default recoveryprobe inter-candidate pause %v outside [80ms, 200ms)", d)
		}
	}
}

type dialerBackedProbeLeaf struct {
	*outbound.Base
	targetAddr string
}

func (p *dialerBackedProbeLeaf) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	conn, err := dialer.DialContext(ctx, "tcp", p.targetAddr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, p), nil
}

func TestProbeWaterfallBreakdownOnHTTPSAndFailureStages(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()
	if err := ca.AddCertificate(string(tlsSrv.Certificate().Raw)); err != nil {
		t.Fatal(err)
	}
	defer ca.ResetCertificate()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	// 1) Healthy HTTPS candidate populates all 5 waterfall fields (dns_ms, connect_ms, tls_ms, ttfb_ms, total_ms) and omits failure_stage.
	currentDead := adapter.NewProxy(&testProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "current", Type: C.Vless}),
		fail: true,
	})
	connectFail := adapter.NewProxy(&dialerBackedProbeLeaf{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "tcp-dead", Type: C.Vless}),
		targetAddr: closedAddr,
	})
	httpsGood := adapter.NewProxy(&dialerBackedProbeLeaf{
		Base:       outbound.NewBase(outbound.BaseOption{Name: "https-good", Type: C.Hysteria2}),
		targetAddr: tlsSrv.Listener.Addr().String(),
	})

	members := []C.Proxy{currentDead, connectFail, httpsGood}
	hc := provider.NewHealthCheck(members, "", 0, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("wf-provider", members, hc)
	if err != nil {
		t.Fatal(err)
	}
	defer pd.Close()
	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "main"},
		outboundgroup.SelectorOption{DefaultSelected: "current"},
		members[0],
		[]P.ProxyProvider{pd},
	)
	if err != nil {
		t.Fatal(err)
	}
	proxies := map[string]C.Proxy{
		"main":       adapter.NewProxy(sel),
		"current":    currentDead,
		"tcp-dead":   connectFail,
		"https-good": httpsGood,
	}
	eng := New(func(name string) (C.Proxy, bool) {
		p, ok := proxies[name]
		return p, ok
	}, func() bool { return true })
	eng.SetTargetForTest(tlsSrv.URL)
	eng.SetPauseForTest(func() time.Duration { return 0 })

	okRes := eng.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-wf-https-ok",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current"},
		ProbeTarget: "default-204",
		DryRun:      true,
		Candidates: []Candidate{
			{Group: "main", Node: "tcp-dead"},
			{Group: "main", Node: "https-good"},
		},
	})
	if okRes.Status != "healthy_candidate" || okRes.FailureStage != "" {
		t.Fatalf("expected healthy_candidate with empty failure_stage, got %+v", okRes)
	}
	if okRes.DNSMS == nil || okRes.ConnectMS == nil || okRes.TLSMS == nil || okRes.TTFBMS == nil || okRes.TotalMS == nil {
		t.Fatalf("missing waterfall stage fields on healthy HTTPS probe: %+v", okRes)
	}
	if *okRes.DNSMS < 0 || *okRes.ConnectMS < 0 || *okRes.TLSMS < 0 || *okRes.TTFBMS < 0 || *okRes.TotalMS < 0 {
		t.Fatalf("negative waterfall stage timing: %+v", okRes)
	}

	// 2) Failed real TCP connect candidate populates dns_ms, connect_ms, total_ms, failure_stage="tcp_connect" while leaving unreached tls_ms/ttfb_ms nil.
	failRes := eng.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "ep-wf-tcp-fail",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "current"},
		ProbeTarget: "default-204",
		DryRun:      true,
		Candidates:  []Candidate{{Group: "main", Node: "tcp-dead"}},
	})
	if failRes.Status != "budget_exhausted" || failRes.FailureStage != "tcp_connect" {
		t.Fatalf("expected budget_exhausted with tcp_connect failure_stage, got %+v", failRes)
	}
	if failRes.DNSMS == nil || failRes.ConnectMS == nil || failRes.TotalMS == nil || failRes.TLSMS != nil || failRes.TTFBMS != nil {
		t.Fatalf("unexpected partial waterfall on tcp_connect failure: %+v", failRes)
	}

	// 3) Uninstrumented synthetic error stub omits all optional waterfall/failure_stage fields so legacy wire goldens stay byte-identical.
	onlyStub := adapter.NewProxy(&testProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "only", Type: C.Vless}),
		fail: true,
	})
	directSeat := adapter.NewProxy(&testProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "seat", Type: C.Direct}),
	})
	stubMembers := []C.Proxy{directSeat, onlyStub}
	stubHC := provider.NewHealthCheck(stubMembers, "", 0, 0, true, nil)
	stubPD, err := provider.NewCompatibleProvider("stub-provider", stubMembers, stubHC)
	if err != nil {
		t.Fatal(err)
	}
	defer stubPD.Close()
	stubSel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "main"},
		outboundgroup.SelectorOption{DefaultSelected: "seat"},
		stubMembers[0],
		[]P.ProxyProvider{stubPD},
	)
	if err != nil {
		t.Fatal(err)
	}
	stubMap := map[string]C.Proxy{"main": adapter.NewProxy(stubSel), "seat": directSeat, "only": onlyStub}
	stubEng := New(func(name string) (C.Proxy, bool) {
		p, ok := stubMap[name]
		return p, ok
	}, func() bool { return true })
	stubEng.SetTargetForTest(tlsSrv.URL)
	stubRes := stubEng.Probe(context.Background(), Request{
		Schema:      1,
		Episode:     "episode-1",
		Root:        "main",
		Current:     Selection{Group: "main", Selection: "seat"},
		ProbeTarget: "default-204",
		Candidates:  []Candidate{{Group: "main", Node: "only"}},
	})
	rawBytes, err := json.Marshal(stubRes)
	if err != nil {
		t.Fatal(err)
	}
	const wantLegacyGolden = `{"schema":1,"episode":"episode-1","status":"exhausted","route":[],"checked_this_episode":true,"attempted":1,"failed":1,"eligible":1,"unattempted":0,"protocol_attempts":{"hysteria2":0,"vless":1}}`
	if string(rawBytes) != wantLegacyGolden {
		t.Fatalf("legacy exhaustion wire golden drifted:\ngot:  %s\nwant: %s", string(rawBytes), wantLegacyGolden)
	}

	// 4) DNS failure classification maps resolver.ErrIPNotFound to "dns" without leaking hostname.
	if got := classifyRecoveryFailure(nil, resolver.ErrIPNotFound, true); got != "dns" {
		t.Fatalf("expected dns failure stage, got %q", got)
	}
}

type chooseHealthyStubProxy struct {
	C.Proxy
	alive bool
}

func (p *chooseHealthyStubProxy) AliveForTestUrl(string) bool { return p.alive }

func TestChooseHealthyClosesEphemeralFallbackCleanly(t *testing.T) {
	const targetURL = "https://cp.cloudflare.com/generate_204"
	dead := &chooseHealthyStubProxy{
		Proxy: adapter.NewProxy(outbound.NewBase(outbound.BaseOption{Name: "dead-leaf", Type: C.Hysteria2})),
		alive: false,
	}
	alive := &chooseHealthyStubProxy{
		Proxy: adapter.NewProxy(outbound.NewBase(outbound.BaseOption{Name: "alive-leaf", Type: C.Vless})),
		alive: true,
	}

	if _, err := ChooseHealthy([]C.Proxy{dead}, targetURL); !errors.Is(err, errScope) {
		t.Fatalf("expected errScope when all candidates are dead, got %v", err)
	}

	for range 64 {
		chosen, err := ChooseHealthy([]C.Proxy{dead, alive}, targetURL)
		if err != nil {
			t.Fatalf("ChooseHealthy unexpected error: %v", err)
		}
		if chosen != "alive-leaf" {
			t.Fatalf("ChooseHealthy = %q, want %q", chosen, "alive-leaf")
		}
	}
}
