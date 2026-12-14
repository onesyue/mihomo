package tunnel

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type stubProxyAdapter struct {
	name   string
	resets *atomic.Int32
}

func (a *stubProxyAdapter) Name() string                 { return a.name }
func (a *stubProxyAdapter) Type() C.AdapterType          { return C.Hysteria2 }
func (a *stubProxyAdapter) Addr() string                 { return "127.0.0.1:443" }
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
