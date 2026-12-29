package route

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"github.com/stretchr/testify/require"
)

type routeProbeLeaf struct {
	*outbound.Base
	addr string
}

func (l *routeProbeLeaf) DialContext(ctx context.Context, _ *C.Metadata) (C.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.addr)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(c, l), nil
}

type trackedClosableConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedClosableConn) Close() error {
	c.closed.Store(true)
	if c.Conn != nil {
		return c.Conn.Close()
	}
	return nil
}

var standaloneProbeTestSeq atomic.Int64

func TestYueLinkRecoveryProbeRouteMountedInStandaloneController(t *testing.T) {
	runID := standaloneProbeTestSeq.Add(1)
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origStatus := tunnel.Status()
	t.Cleanup(func() {
		SetYueLinkRecoveryReady(nil)
		yueLinkRecoveryEngine.SetTargetForTest(C.DefaultTestURL)
		tunnel.UpdateProxies(origProxies, origProviders)
		switch origStatus {
		case tunnel.Running:
			tunnel.OnRunning()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnSuspend()
		}
	})

	mux := router(false, "desktop-tun-secret", "", Cors{})

	// 1) Unauthenticated request must return 401 (never 404).
	unauthReq := httptest.NewRequest(http.MethodPost, "/yuelink/recovery/probe", strings.NewReader(`{}`))
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, unauthReq)
	require.Equal(t, http.StatusUnauthorized, unauthRec.Code)

	// 2) Non-POST methods must return 405 Method Not Allowed (proving route is mounted, not 404).
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/yuelink/recovery/probe", nil)
		req.Header.Set("Authorization", "Bearer desktop-tun-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	}

	// 3) While standalone tunnel status is Suspend, a valid schema-1 request returns 503 unavailable.
	SetYueLinkRecoveryReady(nil)
	tunnel.OnSuspend()
	suspendBody := fmt.Sprintf(`{"schema":1,"episode":"ep_standalone_suspend_%d","root":"PROXY","current":{"group":"PROXY","selection":"hy2-bad"},"probe_target":"default-204","candidates":[]}`, runID)
	suspendReq := httptest.NewRequest(http.MethodPost, "/yuelink/recovery/probe", strings.NewReader(suspendBody))
	suspendReq.Header.Set("Authorization", "Bearer desktop-tun-secret")
	suspendRec := httptest.NewRecorder()
	mux.ServeHTTP(suspendRec, suspendReq)
	require.Equal(t, http.StatusServiceUnavailable, suspendRec.Code)

	// 4) Once standalone tunnel status is Running, cross-protocol recovery probe succeeds (200 healthy_candidate).
	srv204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv204.Close()
	yueLinkRecoveryEngine.SetTargetForTest(srv204.URL)
	yueLinkRecoveryEngine.SetPauseForTest(func() time.Duration { return 0 })

	badLeaf := adapter.NewProxy(&routeProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-bad", Type: C.Hysteria2}),
		addr: "127.0.0.1:1",
	})
	goodLeaf := adapter.NewProxy(&routeProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "vless-good", Type: C.Vless}),
		addr: srv204.Listener.Addr().String(),
	})
	trojanLeaf := adapter.NewProxy(&routeProbeLeaf{
		Base: outbound.NewBase(outbound.BaseOption{Name: "trojan-good", Type: C.Trojan}),
		addr: srv204.Listener.Addr().String(),
	})
	hc := provider.NewHealthCheck([]C.Proxy{badLeaf, goodLeaf, trojanLeaf}, srv204.URL, 5000, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("standalone-provider", []C.Proxy{badLeaf, goodLeaf, trojanLeaf}, hc)
	require.NoError(t, err)
	defer pd.Close()

	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: "PROXY", URL: srv204.URL},
		outboundgroup.SelectorOption{},
		badLeaf,
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)
	require.NoError(t, sel.Set("hy2-bad"))
	rootProxy := adapter.NewProxy(sel)

	tunnel.UpdateProxies(
		map[string]C.Proxy{
			"PROXY":       rootProxy,
			"hy2-bad":     badLeaf,
			"vless-good":  goodLeaf,
			"trojan-good": trojanLeaf,
		},
		map[string]P.ProxyProvider{"standalone-provider": pd},
	)
	tunnel.OnRunning()

	runBody := fmt.Sprintf(`{"schema":1,"episode":"ep_standalone_ok_%d","root":"PROXY","current":{"group":"PROXY","selection":"hy2-bad"},"probe_target":"default-204","candidates":[{"group":"PROXY","node":"vless-good"}]}`, runID)
	runReq := httptest.NewRequest(http.MethodPost, "/yuelink/recovery/probe", strings.NewReader(runBody))
	runReq.Header.Set("Authorization", "Bearer desktop-tun-secret")
	runRec := httptest.NewRecorder()
	mux.ServeHTTP(runRec, runReq)
	require.Equal(t, http.StatusOK, runRec.Code)

	var decoded struct {
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(runRec.Body.Bytes(), &decoded))
	require.Equal(t, "healthy_candidate", decoded.Status)
	require.Equal(t, "vless-good", sel.Now())

	// 5) Multi-protocol (Trojan) probe with "commit": false returns healthy_candidate without mutating sel.Now().
	noCommitBody := fmt.Sprintf(`{"schema":1,"episode":"ep_standalone_trojan_nocommit_%d","root":"PROXY","current":{"group":"PROXY","selection":"vless-good"},"probe_target":"default-204","commit":false,"candidates":[{"group":"PROXY","node":"trojan-good"}]}`, runID)
	noCommitReq := httptest.NewRequest(http.MethodPost, "/yuelink/recovery/probe", strings.NewReader(noCommitBody))
	noCommitReq.Header.Set("Authorization", "Bearer desktop-tun-secret")
	noCommitRec := httptest.NewRecorder()
	mux.ServeHTTP(noCommitRec, noCommitReq)
	require.Equal(t, http.StatusOK, noCommitRec.Code)
	require.NoError(t, json.Unmarshal(noCommitRec.Body.Bytes(), &decoded))
	require.Equal(t, "healthy_candidate", decoded.Status)
	require.Equal(t, "vless-good", sel.Now())
}

func TestYueLinkNetworkChangedRouteResetsOutboundTransportsAndPreservesFakeIP(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origHosts := resolver.DefaultHosts
	t.Cleanup(func() {
		tunnel.UpdateProxies(origProxies, origProviders)
		resolver.DefaultHosts = origHosts
	})

	stub := &routeResetStub{
		Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-wake-stub", Type: C.Hysteria2}),
	}
	proxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(stub))
	tunnel.UpdateProxies(
		map[string]C.Proxy{"hy2-wake-stub": proxy},
		map[string]P.ProxyProvider{},
	)

	// Track one active connection to verify /yuelink/network/changed drains stale sockets.
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	trackedRaw := &trackedClosableConn{Conn: left}
	tracker := statistic.NewTCPTracker(outbound.NewConn(trackedRaw, stub), statistic.DefaultManager, &C.Metadata{}, nil, 0, 0, true)
	t.Cleanup(func() { _ = tracker.Close() })

	// Create an isolated Fake-IP pool to verify Fake-IP mappings survive network/wake resets.
	pool, err := fakeip.New(fakeip.Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/16"),
		Size:  64,
	})
	require.NoError(t, err)
	syntheticIP := pool.Lookup("keepalive.yue.to")
	require.True(t, syntheticIP.IsValid())

	mux := router(false, "wake-secret", "", Cors{})

	// 1) Auth check + method check.
	unauth := httptest.NewRecorder()
	mux.ServeHTTP(unauth, httptest.NewRequest(http.MethodPost, "/yuelink/network/changed", nil))
	require.Equal(t, http.StatusUnauthorized, unauth.Code)

	wrongMethod := httptest.NewRequest(http.MethodGet, "/yuelink/network/changed", nil)
	wrongMethod.Header.Set("Authorization", "Bearer wake-secret")
	wrongRec := httptest.NewRecorder()
	mux.ServeHTTP(wrongRec, wrongMethod)
	require.Equal(t, http.StatusMethodNotAllowed, wrongRec.Code)

	// 2) Authenticated POST closes tracked connections and resets outbound transports while keeping Fake-IP intact.
	req := httptest.NewRequest(http.MethodPost, "/yuelink/network/changed", nil)
	req.Header.Set("Authorization", "Bearer wake-secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, int32(1), stub.resets.Load())
	require.Eventually(t, trackedRaw.closed.Load, time.Second, 5*time.Millisecond, "active tracked connection should be closed on network/wake reset")
	host, ok := pool.LookBack(syntheticIP)
	require.True(t, ok)
	require.Equal(t, "keepalive.yue.to", host)
}

func TestYueLinkQuicDNSResetRouteHealsQuicAndDNSWithoutClosingTrackedTCPConnections(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origHosts := resolver.DefaultHosts
	t.Cleanup(func() {
		tunnel.UpdateProxies(origProxies, origProviders)
		resolver.DefaultHosts = origHosts
	})

	stub := &routeResetStub{
		Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-samepath-wake-stub", Type: C.Hysteria2}),
	}
	proxy := adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(stub))
	tunnel.UpdateProxies(
		map[string]C.Proxy{"hy2-samepath-wake-stub": proxy},
		map[string]P.ProxyProvider{},
	)

	// Track an active SSH/IM TCP connection: lightweight same-path wake reset MUST keep it open!
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	trackedRaw := &trackedClosableConn{Conn: left}
	tracker := statistic.NewTCPTracker(outbound.NewConn(trackedRaw, stub), statistic.DefaultManager, &C.Metadata{}, nil, 0, 0, true)
	t.Cleanup(func() { _ = tracker.Close() })

	pool, err := fakeip.New(fakeip.Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/16"),
		Size:  64,
	})
	require.NoError(t, err)
	syntheticIP := pool.Lookup("ssh.yue.to")
	require.True(t, syntheticIP.IsValid())

	mux := router(false, "wake-secret", "", Cors{})

	unauth := httptest.NewRecorder()
	mux.ServeHTTP(unauth, httptest.NewRequest(http.MethodPost, "/yuelink/recovery/quic-dns-reset", nil))
	require.Equal(t, http.StatusUnauthorized, unauth.Code)

	wrongMethod := httptest.NewRequest(http.MethodGet, "/yuelink/recovery/quic-dns-reset", nil)
	wrongMethod.Header.Set("Authorization", "Bearer wake-secret")
	wrongRec := httptest.NewRecorder()
	mux.ServeHTTP(wrongRec, wrongMethod)
	require.Equal(t, http.StatusMethodNotAllowed, wrongRec.Code)

	req := httptest.NewRequest(http.MethodPost, "/yuelink/recovery/quic-dns-reset", nil)
	req.Header.Set("Authorization", "Bearer wake-secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, int32(1), stub.resets.Load(), "outbound QUIC transport must be reset")
	require.False(t, trackedRaw.closed.Load(), "active tracked TCP connection MUST NOT be closed by /yuelink/recovery/quic-dns-reset")
	host, ok := pool.LookBack(syntheticIP)
	require.True(t, ok)
	require.Equal(t, "ssh.yue.to", host)
}

func TestYueLinkDiagnosticsRouteExposesPortHopAndFailoverCounters(t *testing.T) {
	hopBefore := statistic.Hy2PortHops()
	foBefore := statistic.GroupFastFailovers()
	statistic.RecordHy2PortHop()
	statistic.RecordGroupFastFailover()

	mux := router(false, "diag-secret", "", Cors{})

	unauth := httptest.NewRecorder()
	mux.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/yuelink/diagnostics", nil))
	require.Equal(t, http.StatusUnauthorized, unauth.Code)

	req := httptest.NewRequest(http.MethodGet, "/yuelink/diagnostics", nil)
	req.Header.Set("Authorization", "Bearer diag-secret")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var payload struct {
		Hy2PortHops        uint64 `json:"hy2_port_hops"`
		GroupFastFailovers uint64 `json:"group_fast_failovers"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload))
	require.GreaterOrEqual(t, payload.Hy2PortHops, hopBefore+1)
	require.GreaterOrEqual(t, payload.GroupFastFailovers, foBefore+1)
}

type slowRouteSweepTracker struct {
	C.Connection
	id                  string
	info                *statistic.TrackerInfo
	blockFor            time.Duration
	abortCh             <-chan struct{}
	resetsSource        *atomic.Int32
	resetsBeforeFinish  atomic.Int32
	closeStarted        atomic.Bool
	closeCompleted      atomic.Bool
	closeCalls          atomic.Int32
	leaveDefaultManager bool
}

func (s *slowRouteSweepTracker) ID() string                   { return s.id }
func (s *slowRouteSweepTracker) Info() *statistic.TrackerInfo { return s.info }
func (s *slowRouteSweepTracker) MarshalJSON() ([]byte, error) {
	return []byte(`{"id":"` + s.id + `"}`), nil
}

func (s *slowRouteSweepTracker) Close() error {
	s.closeCalls.Add(1)
	s.closeStarted.Store(true)
	if s.blockFor > 0 {
		timer := time.NewTimer(s.blockFor)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-s.abortCh:
		}
	}
	if s.resetsSource != nil {
		s.resetsBeforeFinish.Store(s.resetsSource.Load())
	}
	s.closeCompleted.Store(true)
	if s.leaveDefaultManager {
		statistic.DefaultManager.Leave(s)
	}
	return nil
}

type routePreWarmResetStub struct {
	routeResetStub
	prewarms atomic.Int32
}

func (r *routePreWarmResetStub) PreWarmTransport(context.Context) error {
	r.prewarms.Add(1)
	return nil
}

func waitRouteConnSweeperIdle(t *testing.T, s *staleConnectionSweeper) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.running && len(s.pending) == 0
	}, 3*time.Second, 5*time.Millisecond)
}

func TestYueLinkNetworkChangedNonBlockingSweepOrderAndDeduplication(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origStatus := tunnel.Status()
	abortCh := make(chan struct{})
	t.Cleanup(func() {
		close(abortCh)
		waitRouteConnSweeperIdle(t, &networkChangeConnSweeper)
		SetYueLinkRecoveryReady(nil)
		tunnel.CancelPreWarm()
		tunnel.UpdateProxies(origProxies, origProviders)
		switch origStatus {
		case tunnel.Running:
			tunnel.OnRunning()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnSuspend()
		}
	})

	SetYueLinkRecoveryReady(func() bool { return false })
	stub := &routeResetStub{
		Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-nonblocking-stub", Type: C.Hysteria2}),
	}
	tunnel.UpdateProxies(
		map[string]C.Proxy{"hy2-nonblocking-stub": adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(stub))},
		map[string]P.ProxyProvider{},
	)

	wedgedTracker := &slowRouteSweepTracker{
		id:                  "wedged-pre-switch-tracker",
		info:                &statistic.TrackerInfo{},
		blockFor:            500 * time.Millisecond,
		abortCh:             abortCh,
		resetsSource:        &stub.resets,
		leaveDefaultManager: true,
	}
	statistic.DefaultManager.Join(wedgedTracker)
	t.Cleanup(func() { statistic.DefaultManager.Leave(wedgedTracker) })

	mux := router(false, "sweep-secret", "", Cors{})
	req1 := httptest.NewRequest(http.MethodPost, "/yuelink/network/changed", nil)
	req1.Header.Set("Authorization", "Bearer sweep-secret")
	rec1 := httptest.NewRecorder()

	start := time.Now()
	mux.ServeHTTP(rec1, req1)
	elapsed := time.Since(start)

	require.Equal(t, http.StatusNoContent, rec1.Code)
	require.Less(t, elapsed, 50*time.Millisecond, "POST /yuelink/network/changed must not wait for 500ms Tracker.Close()")
	require.Equal(t, int32(1), stub.resets.Load(), "ResetOutboundTransportsAndDNS must run synchronously before handler returns")
	require.False(t, wedgedTracker.closeCompleted.Load(), "ResetOutboundTransportsAndDNS must complete before 500ms Close() finishes")

	// Rapid second flap while wedgedTracker is still mid-Close (and still in
	// DefaultManager) must return in <50ms and deduplicate wedgedTracker by ID.
	req2 := httptest.NewRequest(http.MethodPost, "/yuelink/network/changed", nil)
	req2.Header.Set("Authorization", "Bearer sweep-secret")
	rec2 := httptest.NewRecorder()
	start2 := time.Now()
	mux.ServeHTTP(rec2, req2)
	elapsed2 := time.Since(start2)
	require.Equal(t, http.StatusNoContent, rec2.Code)
	require.Less(t, elapsed2, 50*time.Millisecond)
	require.Equal(t, int32(2), stub.resets.Load())

	// A post-switch connection joined AFTER the handler returned must NOT be closed
	// by the background sweeper draining pre-switch snapshots.
	postSwitchTracker := &slowRouteSweepTracker{
		id:                  "post-switch-fresh-tracker",
		info:                &statistic.TrackerInfo{},
		abortCh:             abortCh,
		leaveDefaultManager: true,
	}
	statistic.DefaultManager.Join(postSwitchTracker)
	t.Cleanup(func() { statistic.DefaultManager.Leave(postSwitchTracker) })

	waitRouteConnSweeperIdle(t, &networkChangeConnSweeper)
	require.True(t, wedgedTracker.closeCompleted.Load())
	require.GreaterOrEqual(t, wedgedTracker.resetsBeforeFinish.Load(), int32(1))
	require.Equal(t, int32(1), wedgedTracker.closeCalls.Load(), "duplicate pre-switch tracker ID across coalesced flaps must be closed once")
	require.Equal(t, int32(0), postSwitchTracker.closeCalls.Load(), "post-switch tracker must never be swept")

	// Direct batch deduplication check: duplicate tracker IDs in a single slice are closed once.
	var localSweeper staleConnectionSweeper
	dupA := &slowRouteSweepTracker{id: "same-tracker-id", info: &statistic.TrackerInfo{}, abortCh: abortCh}
	dupB := &slowRouteSweepTracker{id: "same-tracker-id", info: &statistic.TrackerInfo{}, abortCh: abortCh}
	uniqueC := &slowRouteSweepTracker{id: "other-tracker-id", info: &statistic.TrackerInfo{}, abortCh: abortCh}
	localSweeper.enqueue([]statistic.Tracker{dupA, dupB, uniqueC})
	waitRouteConnSweeperIdle(t, &localSweeper)
	require.Equal(t, int32(1), dupA.closeCalls.Load()+dupB.closeCalls.Load(), "duplicate tracker IDs in batch must be closed once")
	require.Equal(t, int32(1), uniqueC.closeCalls.Load())
}

func TestYueLinkNetworkResetRoutesGuardPreWarmBehindRecoveryReadiness(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origMode := tunnel.Mode()
	origStatus := tunnel.Status()
	t.Cleanup(func() {
		SetYueLinkRecoveryReady(nil)
		tunnel.CancelPreWarm()
		waitRouteConnSweeperIdle(t, &networkChangeConnSweeper)
		tunnel.UpdateProxies(origProxies, origProviders)
		tunnel.SetMode(origMode)
		switch origStatus {
		case tunnel.Running:
			tunnel.OnRunning()
		case tunnel.Inner:
			tunnel.OnInnerLoading()
		default:
			tunnel.OnSuspend()
		}
	})

	stub := &routePreWarmResetStub{
		routeResetStub: routeResetStub{
			Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-prewarm-ready-stub", Type: C.Hysteria2}),
		},
	}
	tunnel.UpdateProxies(
		map[string]C.Proxy{"GLOBAL": adapter.NewProxy(stub)},
		map[string]P.ProxyProvider{},
	)
	tunnel.SetMode(tunnel.Global)
	tunnel.OnRunning()

	mux := router(false, "ready-secret", "", Cors{})
	post := func(path string) {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer ready-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNoContent, rec.Code)
	}

	// 1) Even when tunnel.Status() == tunnel.Running, a false isYueLinkRecoveryReady()
	//    predicate suppresses PreWarmActiveOutbounds on both routes.
	SetYueLinkRecoveryReady(func() bool { return false })
	post("/yuelink/recovery/quic-dns-reset")
	post("/yuelink/network/changed")
	time.Sleep(40 * time.Millisecond)
	require.Equal(t, int32(2), stub.resets.Load())
	require.Equal(t, int32(0), stub.prewarms.Load(), "PreWarmActiveOutbounds must not run while isYueLinkRecoveryReady() is false")

	// 2) Once isYueLinkRecoveryReady() is true, both routes trigger PreWarmActiveOutbounds.
	SetYueLinkRecoveryReady(func() bool { return true })
	time.Sleep(220 * time.Millisecond)
	post("/yuelink/recovery/quic-dns-reset")
	require.Eventually(t, func() bool {
		return stub.prewarms.Load() == 1
	}, time.Second, 5*time.Millisecond)

	time.Sleep(220 * time.Millisecond)
	post("/yuelink/network/changed")
	require.Eventually(t, func() bool {
		return stub.prewarms.Load() == 2
	}, time.Second, 5*time.Millisecond)
}

func TestYueLinkMemoryScavengeRouteAuthCooldownAndConcurrentRace(t *testing.T) {
	resetScavenger := func() {
		yueLinkDefaultMemoryScavenger.mu.Lock()
		yueLinkDefaultMemoryScavenger.running = false
		yueLinkDefaultMemoryScavenger.lastScavengeAt = time.Time{}
		yueLinkDefaultMemoryScavenger.cooldown = yueLinkMemoryScavengeCooldown
		yueLinkDefaultMemoryScavenger.now = nil
		yueLinkDefaultMemoryScavenger.collect = nil
		yueLinkDefaultMemoryScavenger.mu.Unlock()
	}
	resetScavenger()
	t.Cleanup(resetScavenger)

	require.Equal(t, 30*time.Second, yueLinkMemoryScavengeCooldown)

	mux := router(false, "scavenge-secret", "", Cors{})

	// 1) Unauthenticated request must return 401 Unauthorized.
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/yuelink/memory/scavenge", nil))
	require.Equal(t, http.StatusUnauthorized, unauthRec.Code)

	// 2) Non-POST methods must return 405 Method Not Allowed.
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/yuelink/memory/scavenge", nil)
		req.Header.Set("Authorization", "Bearer scavenge-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	}

	// 3) First authenticated POST runs real runtime.GC() + debug.FreeOSMemory()
	//    and returns 200 OK with status="ok", heap_inuse_bytes, and heap_released_bytes.
	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	var realCollectCalls atomic.Int32
	yueLinkDefaultMemoryScavenger.mu.Lock()
	yueLinkDefaultMemoryScavenger.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	yueLinkDefaultMemoryScavenger.mu.Unlock()

	callScavenge := func() (*httptest.ResponseRecorder, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/yuelink/memory/scavenge", nil)
		req.Header.Set("Authorization", "Bearer scavenge-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
		return rec, raw
	}

	_, firstBody := callScavenge()
	require.Equal(t, "ok", firstBody["status"])
	inuseVal, hasInuse := firstBody["heap_inuse_bytes"].(float64)
	_, hasReleased := firstBody["heap_released_bytes"].(float64)
	require.True(t, hasInuse, "ok response must include heap_inuse_bytes")
	require.True(t, hasReleased, "ok response must include heap_released_bytes")
	require.Greater(t, inuseVal, float64(0))

	// 4) Immediate repeat call and +29s call within the 30s cooldown return
	//    200 OK {"status":"throttled"} as cheap O(1) no-ops.
	yueLinkDefaultMemoryScavenger.mu.Lock()
	yueLinkDefaultMemoryScavenger.collect = func() {
		realCollectCalls.Add(1)
	}
	yueLinkDefaultMemoryScavenger.mu.Unlock()

	_, secondBody := callScavenge()
	require.Equal(t, map[string]any{"status": "throttled"}, secondBody)
	require.Zero(t, realCollectCalls.Load())

	clockMu.Lock()
	fakeNow = fakeNow.Add(29 * time.Second)
	clockMu.Unlock()
	_, at29sBody := callScavenge()
	require.Equal(t, map[string]any{"status": "throttled"}, at29sBody)
	require.Zero(t, realCollectCalls.Load())

	// 5) Once 30s cooldown elapses, the next POST is admitted again.
	clockMu.Lock()
	fakeNow = fakeNow.Add(time.Second)
	clockMu.Unlock()
	_, at30sBody := callScavenge()
	require.Equal(t, "ok", at30sBody["status"])
	require.Equal(t, int32(1), realCollectCalls.Load())

	// 6) Concurrent burst under -race: while one admitted scavenge is running,
	//    15 concurrent callers return {"status":"throttled"} immediately without blocking.
	clockMu.Lock()
	fakeNow = fakeNow.Add(31 * time.Second)
	clockMu.Unlock()

	collectStarted := make(chan struct{})
	releaseCollect := make(chan struct{})
	var burstCollects atomic.Int32
	yueLinkDefaultMemoryScavenger.mu.Lock()
	yueLinkDefaultMemoryScavenger.collect = func() {
		burstCollects.Add(1)
		close(collectStarted)
		<-releaseCollect
	}
	yueLinkDefaultMemoryScavenger.mu.Unlock()

	const workers = 16
	var okCount, throttledCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, body := callScavenge()
		if body["status"] == "ok" {
			okCount.Add(1)
		} else if body["status"] == "throttled" {
			throttledCount.Add(1)
		}
	}()

	<-collectStarted

	var fastWG sync.WaitGroup
	startFast := time.Now()
	for range workers - 1 {
		fastWG.Add(1)
		go func() {
			defer fastWG.Done()
			_, body := callScavenge()
			if body["status"] == "ok" {
				okCount.Add(1)
			} else if body["status"] == "throttled" {
				throttledCount.Add(1)
			}
		}()
	}
	fastWG.Wait()
	require.Less(t, time.Since(startFast), 100*time.Millisecond, "throttled callers must not block on in-flight GC")
	require.Equal(t, int32(workers-1), throttledCount.Load())

	close(releaseCollect)
	wg.Wait()
	require.Equal(t, int32(1), okCount.Load())
	require.Equal(t, int32(1), burstCollects.Load())
}
