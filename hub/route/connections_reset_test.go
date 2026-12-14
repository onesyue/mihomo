package route

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/stretchr/testify/require"
)

type routeResetStub struct {
	*outbound.Base
	resets atomic.Int32
}

func (r *routeResetStub) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return nil, C.ErrNotSupport
}

func (r *routeResetStub) ResetTransport() {
	r.resets.Add(1)
}

func TestDeleteAllConnectionsResetsOutboundTransports(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	t.Cleanup(func() {
		tunnel.UpdateProxies(origProxies, origProviders)
	})

	stub := &routeResetStub{
		Base: outbound.NewBase(outbound.BaseOption{Name: "hy2-stub", Type: C.Hysteria2}),
	}
	tunnel.UpdateProxies(
		map[string]C.Proxy{"hy2-stub": adapter.NewProxy(outbound.NewAutoCloseProxyAdapter(stub))},
		map[string]P.ProxyProvider{},
	)

	mux := router(false, "", "", Cors{})

	singleReq := httptest.NewRequest(http.MethodDelete, "/connections/single-id", nil)
	singleRec := httptest.NewRecorder()
	mux.ServeHTTP(singleRec, singleReq)
	require.Equal(t, http.StatusNoContent, singleRec.Code)
	require.Equal(t, int32(0), stub.resets.Load(), "closing one connection must not evict shared QUIC transports")

	req := httptest.NewRequest(http.MethodDelete, "/connections", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, int32(1), stub.resets.Load())
}
