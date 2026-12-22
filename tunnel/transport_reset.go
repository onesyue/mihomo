package tunnel

import (
	"reflect"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

// ResetOutboundTransports evicts active reusable outbound sessions (such as
// Hysteria2/TUIC QUIC connections and mux pools) without closing or retiring
// the outbound adapters themselves. Callers invoke this on physical network
// transitions after closing active tracked flows so subsequent dials establish
// fresh sockets and congestion-control state on the new path immediately.
func ResetOutboundTransports() {
	configMux.RLock()
	proxySnap := make([]C.Proxy, 0, len(proxies))
	for _, p := range proxies {
		if p != nil {
			proxySnap = append(proxySnap, p)
		}
	}
	providerSnap := make([]P.ProxyProvider, 0, len(providers))
	for _, pp := range providers {
		if pp != nil {
			providerSnap = append(providerSnap, pp)
		}
	}
	configMux.RUnlock()

	visited := make(map[C.ProxyAdapter]struct{}, len(proxySnap))
	resetOne := func(p C.Proxy) {
		if p == nil {
			return
		}
		adapter := p.Adapter()
		if adapter != nil && reflect.TypeOf(adapter).Comparable() {
			if _, seen := visited[adapter]; seen {
				return
			}
			visited[adapter] = struct{}{}
		}
		if r, ok := p.(C.TransportResetter); ok {
			r.ResetTransport()
			return
		}
		if adapter != nil {
			if r, ok := adapter.(C.TransportResetter); ok {
				r.ResetTransport()
			}
		}
	}

	for _, p := range proxySnap {
		resetOne(p)
	}
	for _, pp := range providerSnap {
		for _, p := range pp.Proxies() {
			resetOne(p)
		}
	}
}

// ResetOutboundTransportsAndDNS evicts active reusable outbound transports
// (such as Hysteria2/TUIC QUIC sessions aged across system sleep) and flushes
// upstream DNS answer caches and idle DNS connections while preserving both
// Fake-IP mappings and active tracked TCP connections.
func ResetOutboundTransportsAndDNS() {
	ResetOutboundTransports()
	visited := make([]resolver.Resolver, 0, 4)
	resetOneResolver := func(r resolver.Resolver) {
		if r == nil {
			return
		}
		for _, prev := range visited {
			if reflect.DeepEqual(prev, r) {
				return
			}
		}
		visited = append(visited, r)
		r.ClearCache()
		r.ResetConnection()
	}
	resetOneResolver(resolver.DefaultResolver)
	resetOneResolver(resolver.ProxyServerHostResolver)
	resetOneResolver(resolver.DirectHostResolver)
	resetOneResolver(resolver.SystemResolver)
}
