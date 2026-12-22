package route

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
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
	require.True(t, trackedRaw.closed.Load(), "active tracked connection should be closed on network/wake reset")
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
