package tunnel

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type stubProxyAdapter struct {
	name   string
	addr   string
	resets *atomic.Int32
}

func (a *stubProxyAdapter) Name() string        { return a.name }
func (a *stubProxyAdapter) Type() C.AdapterType { return C.Hysteria2 }
func (a *stubProxyAdapter) Addr() string {
	if a.addr != "" {
		return a.addr
	}
	return "127.0.0.1:443"
}
func (a *stubProxyAdapter) SupportUDP() bool             { return true }
func (a *stubProxyAdapter) ProxyInfo() C.ProxyInfo       { return C.ProxyInfo{} }
func (a *stubProxyAdapter) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }
func (a *stubProxyAdapter) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, C.ErrNotSupport
}
func (a *stubProxyAdapter) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, C.ErrNotSupport
}
func (a *stubProxyAdapter) SupportUOT() bool                 { return false }
func (a *stubProxyAdapter) IsL3Protocol(*C.Metadata) bool    { return false }
func (a *stubProxyAdapter) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (a *stubProxyAdapter) Close() error                     { return nil }
func (a *stubProxyAdapter) ResetTransport()                  { a.resets.Add(1) }

type nonComparableStubAdapter struct {
	tags   []string // makes value type non-comparable
	resets *atomic.Int32
}

func (a nonComparableStubAdapter) Name() string                 { return "non-comparable" }
func (a nonComparableStubAdapter) Type() C.AdapterType          { return C.Hysteria2 }
func (a nonComparableStubAdapter) Addr() string                 { return "127.0.0.1:443" }
func (a nonComparableStubAdapter) SupportUDP() bool             { return true }
func (a nonComparableStubAdapter) ProxyInfo() C.ProxyInfo       { return C.ProxyInfo{} }
func (a nonComparableStubAdapter) MarshalJSON() ([]byte, error) { return []byte(`{}`), nil }
func (a nonComparableStubAdapter) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, C.ErrNotSupport
}
func (a nonComparableStubAdapter) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, C.ErrNotSupport
}
func (a nonComparableStubAdapter) SupportUOT() bool                 { return false }
func (a nonComparableStubAdapter) IsL3Protocol(*C.Metadata) bool    { return false }
func (a nonComparableStubAdapter) Unwrap(*C.Metadata, bool) C.Proxy { return nil }
func (a nonComparableStubAdapter) Close() error                     { return nil }
func (a nonComparableStubAdapter) ResetTransport()                  { a.resets.Add(1) }

type stubProxyWrapper struct {
	C.ProxyAdapter
}

func (p *stubProxyWrapper) Adapter() C.ProxyAdapter                      { return p.ProxyAdapter }
func (p *stubProxyWrapper) AliveForTestUrl(string) bool                  { return true }
func (p *stubProxyWrapper) DelayHistory() []C.DelayHistory               { return nil }
func (p *stubProxyWrapper) ExtraDelayHistories() map[string]C.ProxyState { return nil }
func (p *stubProxyWrapper) LastDelayForTestUrl(string) uint16            { return 1 }
func (p *stubProxyWrapper) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	return 1, nil
}
func (p *stubProxyWrapper) ResetTransport() {
	if r, ok := p.ProxyAdapter.(C.TransportResetter); ok {
		r.ResetTransport()
	}
}

type staticProxyProvider struct {
	name    string
	proxies []C.Proxy
}

func (s *staticProxyProvider) Name() string               { return s.name }
func (s *staticProxyProvider) VehicleType() P.VehicleType { return P.Compatible }
func (s *staticProxyProvider) Type() P.ProviderType       { return P.Proxy }
func (s *staticProxyProvider) Initial() error             { return nil }
func (s *staticProxyProvider) Update() error              { return nil }
func (s *staticProxyProvider) Proxies() []C.Proxy         { return s.proxies }
func (s *staticProxyProvider) Count() int                 { return len(s.proxies) }
func (s *staticProxyProvider) Touch()                     {}
func (s *staticProxyProvider) HealthCheck()               {}
func (s *staticProxyProvider) Version() uint32            { return 1 }
func (s *staticProxyProvider) HealthCheckURL() string     { return "" }
func (s *staticProxyProvider) RegisterHealthCheckTask(string, utils.IntRanges[uint16], string, uint) {
}

func TestResetOutboundTransportsWalksProxiesAndProvidersOnce(t *testing.T) {
	configMux.RLock()
	origProxies := proxies
	origProviders := providers
	configMux.RUnlock()
	t.Cleanup(func() {
		UpdateProxies(origProxies, origProviders)
	})

	var directResets, sharedResets, providerOnlyResets, nonCompResets atomic.Int32
	pDirect := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "hy2-direct", resets: &directResets}}
	pShared := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "hy2-shared", resets: &sharedResets}}
	pProviderOnly := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "hy2-provider", resets: &providerOnlyResets}}
	pNonComparable := &stubProxyWrapper{ProxyAdapter: nonComparableStubAdapter{tags: []string{"nc"}, resets: &nonCompResets}}

	UpdateProxies(
		map[string]C.Proxy{
			"hy2-direct": pDirect,
			"hy2-shared": pShared,
			"custom-val": pNonComparable,
		},
		map[string]P.ProxyProvider{
			"default": &staticProxyProvider{
				name:    "default",
				proxies: []C.Proxy{pShared, pProviderOnly},
			},
		},
	)

	ResetOutboundTransports()

	require.Equal(t, int32(1), directResets.Load())
	require.Equal(t, int32(1), sharedResets.Load(), "shared adapter across Proxies and Providers must only reset once")
	require.Equal(t, int32(1), providerOnlyResets.Load())
	require.Equal(t, int32(1), nonCompResets.Load())
}

type preWarmStubLeaf struct {
	stubProxyAdapter
	prewarms atomic.Int32
	blockCh  <-chan struct{}
}

func (a *preWarmStubLeaf) PreWarmTransport(ctx context.Context) error {
	a.prewarms.Add(1)
	if a.blockCh != nil {
		select {
		case <-a.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type preWarmStubGroup struct {
	stubProxyAdapter
	groupType C.AdapterType
	selected  C.Proxy
}

func (g *preWarmStubGroup) Type() C.AdapterType              { return g.groupType }
func (g *preWarmStubGroup) Unwrap(*C.Metadata, bool) C.Proxy { return g.selected }

type preWarmStubRule struct {
	tp      C.RuleType
	adapter string
}

func (r preWarmStubRule) RuleType() C.RuleType                                { return r.tp }
func (r preWarmStubRule) Match(*C.Metadata, C.RuleMatchHelper) (bool, string) { return true, r.adapter }
func (r preWarmStubRule) Adapter() string                                     { return r.adapter }
func (r preWarmStubRule) Payload() string                                     { return "" }
func (r preWarmStubRule) ProviderNames() []string                             { return nil }

type recordingTunnelResolver struct {
	mu          sync.Mutex
	hosts       []string
	clearCaches atomic.Int32
	resetConns  atomic.Int32
}

func (r *recordingTunnelResolver) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.hosts = append(r.hosts, host)
	r.mu.Unlock()
	return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
}

func (r *recordingTunnelResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, host)
}

func (r *recordingTunnelResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, resolver.ErrIPv6Disabled
}

func (r *recordingTunnelResolver) ResolveECH(context.Context, string) ([]byte, error) {
	return nil, nil
}
func (r *recordingTunnelResolver) ExchangeContext(context.Context, *D.Msg) (*D.Msg, error) {
	return nil, nil
}
func (r *recordingTunnelResolver) Invalid() bool    { return true }
func (r *recordingTunnelResolver) ClearCache()      { r.clearCaches.Add(1) }
func (r *recordingTunnelResolver) ResetConnection() { r.resetConns.Add(1) }

func (r *recordingTunnelResolver) Hosts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hosts...)
}

func TestPreWarmActiveOutboundsAndPreWarmProxyLifecycle(t *testing.T) {
	configMux.RLock()
	origProxies := proxies
	origProviders := providers
	origRules := rules
	origMode := Mode()
	configMux.RUnlock()
	origStatus := Status()
	origProxyResolver := resolver.ProxyServerHostResolver
	origHosts := resolver.DefaultHosts
	recRes := &recordingTunnelResolver{}
	resolver.ProxyServerHostResolver = recRes
	t.Cleanup(func() {
		CancelPreWarm()
		preWarmWG.Wait()
		resolver.ProxyServerHostResolver = origProxyResolver
		resolver.DefaultHosts = origHosts
		UpdateProxies(origProxies, origProviders)
		UpdateRules(origRules, nil, nil)
		SetMode(origMode)
		switch origStatus {
		case Running:
			OnRunning()
		case Inner:
			OnInnerLoading()
		default:
			OnSuspend()
		}
	})

	var resets atomic.Int32
	leaf1 := &preWarmStubLeaf{stubProxyAdapter: stubProxyAdapter{name: "hy2-1", addr: "hy2-1.node.example:443", resets: &resets}}
	leaf2 := &preWarmStubLeaf{stubProxyAdapter: stubProxyAdapter{name: "hy2-2", addr: "hy2-2.node.example:443", resets: &resets}}
	leaf3 := &preWarmStubLeaf{stubProxyAdapter: stubProxyAdapter{name: "hy2-3", addr: "hy2-3.node.example:443", resets: &resets}}
	leaf4 := &preWarmStubLeaf{stubProxyAdapter: stubProxyAdapter{name: "hy2-4", addr: "hy2-4.node.example:443", resets: &resets}}

	p1 := &stubProxyWrapper{ProxyAdapter: leaf1}
	p2 := &stubProxyWrapper{ProxyAdapter: leaf2}
	p3 := &stubProxyWrapper{ProxyAdapter: leaf3}
	p4 := &stubProxyWrapper{ProxyAdapter: leaf4}

	gMatch := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "PROXY"}, groupType: C.Selector, selected: p1}}
	gAI := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "AI"}, groupType: C.Selector, selected: p2}}
	gDup := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "DUP"}, groupType: C.URLTest, selected: p1}}
	gMedia := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "MEDIA"}, groupType: C.Fallback, selected: p3}}
	gExtra := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "EXTRA"}, groupType: C.Selector, selected: p4}}
	gGlobal := &stubProxyWrapper{ProxyAdapter: &preWarmStubGroup{stubProxyAdapter: stubProxyAdapter{name: "GLOBAL"}, groupType: C.Selector, selected: p4}}

	UpdateProxies(map[string]C.Proxy{
		"hy2-1":  p1,
		"hy2-2":  p2,
		"hy2-3":  p3,
		"hy2-4":  p4,
		"PROXY":  gMatch,
		"AI":     gAI,
		"DUP":    gDup,
		"MEDIA":  gMedia,
		"EXTRA":  gExtra,
		"GLOBAL": gGlobal,
	}, nil)
	UpdateRules([]C.Rule{
		preWarmStubRule{tp: C.DomainSuffix, adapter: "AI"},
		preWarmStubRule{tp: C.DomainSuffix, adapter: "DUP"},
		preWarmStubRule{tp: C.DomainSuffix, adapter: "MEDIA"},
		preWarmStubRule{tp: C.DomainSuffix, adapter: "EXTRA"},
		preWarmStubRule{tp: C.MATCH, adapter: "PROXY"},
	}, nil, nil)

	// 1) While Suspend, PreWarmActiveOutbounds and PreWarmProxy are strict no-ops.
	OnSuspend()
	SetMode(Rule)
	PreWarmActiveOutbounds()
	PreWarmProxy(gMatch)
	preWarmWG.Wait()
	require.Zero(t, leaf1.prewarms.Load())

	// 2) In Running + Rule mode, ONLY the 1 primary MATCH target (leaf1) performs full
	//    PreWarmTransport (QUIC session handshake), while up to 2 unique secondary rule-group
	//    leaves (leaf2, leaf3) ONLY pre-resolve proxy server hostname DNS without opening idle
	//    QUIC sessions (leaf4 is capped out, DUP is deduplicated).
	OnRunning()
	PreWarmActiveOutbounds()
	// Immediate burst repeat within 200ms is coalesced.
	PreWarmActiveOutbounds()
	preWarmWG.Wait()
	require.Equal(t, int32(1), leaf1.prewarms.Load(), "primary MATCH leaf must perform full PreWarmTransport")
	require.Zero(t, leaf2.prewarms.Load(), "secondary rule leaf must NOT open an idle QUIC session")
	require.Zero(t, leaf3.prewarms.Load(), "secondary rule leaf must NOT open an idle QUIC session")
	require.Zero(t, leaf4.prewarms.Load())
	require.ElementsMatch(t, []string{"hy2-2.node.example", "hy2-3.node.example"}, recRes.Hosts())

	// 3) Direct mode pre-warms nothing; PreWarmProxy warms explicit selection immediately.
	lastActivePreWarmUnixNano.Store(0)
	SetMode(Direct)
	PreWarmActiveOutbounds()
	preWarmWG.Wait()
	require.Zero(t, leaf4.prewarms.Load())

	SetMode(Global)
	lastActivePreWarmUnixNano.Store(0)
	PreWarmActiveOutbounds()
	preWarmWG.Wait()
	require.Equal(t, int32(1), leaf4.prewarms.Load())

	PreWarmProxy(gExtra)
	preWarmWG.Wait()
	require.Equal(t, int32(2), leaf4.prewarms.Load())

	// 4) OnSuspend cancels in-flight pre-warm tasks immediately.
	block := make(chan struct{})
	slowLeaf := &preWarmStubLeaf{
		stubProxyAdapter: stubProxyAdapter{name: "hy2-slow", resets: &resets},
		blockCh:          block,
	}
	PreWarmProxy(&stubProxyWrapper{ProxyAdapter: slowLeaf})
	OnSuspend()
	preWarmWG.Wait()
	close(block)
}

func TestResetOutboundTransportsAndDNSClearsResolversSynchronously(t *testing.T) {
	configMux.RLock()
	origProxies := proxies
	origProviders := providers
	configMux.RUnlock()
	origDefault := resolver.DefaultResolver
	origProxy := resolver.ProxyServerHostResolver
	origDirect := resolver.DirectHostResolver
	origSystem := resolver.SystemResolver
	t.Cleanup(func() {
		UpdateProxies(origProxies, origProviders)
		resolver.DefaultResolver = origDefault
		resolver.ProxyServerHostResolver = origProxy
		resolver.DirectHostResolver = origDirect
		resolver.SystemResolver = origSystem
	})

	var resets atomic.Int32
	p1 := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "hy2-1", resets: &resets}}
	UpdateProxies(map[string]C.Proxy{"hy2-1": p1}, nil)

	defRes := &recordingTunnelResolver{}
	proxyRes := &recordingTunnelResolver{}
	sysRes := &recordingTunnelResolver{}
	resolver.DefaultResolver = defRes
	resolver.ProxyServerHostResolver = proxyRes
	resolver.DirectHostResolver = defRes // shared reference must only reset once
	resolver.SystemResolver = sysRes

	ResetOutboundTransportsAndDNS()

	require.Equal(t, int32(1), resets.Load())
	require.Equal(t, int32(1), defRes.clearCaches.Load(), "DefaultResolver cache must be evicted synchronously before return")
	require.Equal(t, int32(1), proxyRes.clearCaches.Load(), "ProxyServerHostResolver cache must be evicted synchronously before return")
	require.Equal(t, int32(1), sysRes.clearCaches.Load(), "SystemResolver cache must be evicted synchronously before return")

	require.Eventually(t, func() bool {
		return defRes.resetConns.Load() == 1 &&
			proxyRes.resetConns.Load() == 1 &&
			sysRes.resetConns.Load() == 1
	}, time.Second, 2*time.Millisecond)
	require.Equal(t, int32(1), defRes.resetConns.Load(), "shared Default/Direct resolver must only reset once")
}

type blockingDoHHandshakeResolver struct {
	recordingTunnelResolver
	clientMu     sync.Mutex
	resetEntered chan struct{}
	resetDone    chan struct{}
	enterOnce    sync.Once
	doneOnce     sync.Once
}

func (r *blockingDoHHandshakeResolver) ResetConnection() {
	r.enterOnce.Do(func() { close(r.resetEntered) })
	r.clientMu.Lock()
	r.resetConns.Add(1)
	r.clientMu.Unlock()
	r.doneOnce.Do(func() { close(r.resetDone) })
}

func TestResetOutboundTransportsAndDNSReturnsFastWhileDoHBlockedIn5sHandshake(t *testing.T) {
	configMux.RLock()
	origProxies := proxies
	origProviders := providers
	configMux.RUnlock()
	origDefault := resolver.DefaultResolver
	origProxy := resolver.ProxyServerHostResolver
	origDirect := resolver.DirectHostResolver
	origSystem := resolver.SystemResolver
	t.Cleanup(func() {
		UpdateProxies(origProxies, origProviders)
		resolver.DefaultResolver = origDefault
		resolver.ProxyServerHostResolver = origProxy
		resolver.DirectHostResolver = origDirect
		resolver.SystemResolver = origSystem
	})

	var proxyResets atomic.Int32
	p1 := &stubProxyWrapper{ProxyAdapter: &stubProxyAdapter{name: "hy2-fast-switch", resets: &proxyResets}}
	UpdateProxies(map[string]C.Proxy{"hy2-fast-switch": p1}, nil)

	dohBlocked := &blockingDoHHandshakeResolver{
		resetEntered: make(chan struct{}),
		resetDone:    make(chan struct{}),
	}
	// Simulate an in-flight DoH query holding doh.clientMu during a 5-second stalled handshake.
	dohBlocked.clientMu.Lock()
	handshakeRelease := make(chan struct{})
	handshakeDone := make(chan struct{})
	go func() {
		defer close(handshakeDone)
		select {
		case <-handshakeRelease:
		case <-time.After(5 * time.Second):
		}
		dohBlocked.clientMu.Unlock()
	}()
	t.Cleanup(func() {
		select {
		case <-handshakeRelease:
		default:
			close(handshakeRelease)
		}
		<-handshakeDone
		<-dohBlocked.resetDone
	})

	resolver.DefaultResolver = dohBlocked
	resolver.ProxyServerHostResolver = dohBlocked
	resolver.DirectHostResolver = dohBlocked
	resolver.SystemResolver = nil

	start := time.Now()
	ResetOutboundTransportsAndDNS()
	elapsed := time.Since(start)

	require.Less(t, elapsed, 50*time.Millisecond, "ResetOutboundTransportsAndDNS must never stall OS callbacks on wedged DoH clientMu")
	require.Equal(t, int32(1), proxyResets.Load(), "outbound transports must reset synchronously")
	require.Equal(t, int32(1), dohBlocked.clearCaches.Load(), "DNS cache must be cleared synchronously before return")
	require.Zero(t, dohBlocked.resetConns.Load(), "wedged clientMu must still hold ResetConnection in background")

	select {
	case <-dohBlocked.resetEntered:
	case <-time.After(time.Second):
		t.Fatal("async ResetConnection goroutine did not start")
	}

	close(handshakeRelease)
	select {
	case <-dohBlocked.resetDone:
	case <-time.After(time.Second):
		t.Fatal("async ResetConnection did not complete after handshake released clientMu")
	}
	require.Equal(t, int32(1), dohBlocked.resetConns.Load(), "aliased resolver slots must deduplicate async ResetConnection")
}
