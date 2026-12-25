package dns

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	icontext "github.com/metacubex/mihomo/context"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type countingUpstreamResolver struct {
	resolver.Resolver
	calls atomic.Int32
	reply func(*D.Msg) (*D.Msg, error)
}

func (r *countingUpstreamResolver) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	r.calls.Add(1)
	if r.reply != nil {
		return r.reply(m)
	}
	resp := new(D.Msg)
	resp.SetReply(m)
	return resp, nil
}

func TestFakeIP19819PreservesAcrossReloadAndBlocksSVCBHTTPSLeak(t *testing.T) {
	prefix19819 := netip.MustParsePrefix("198.19.0.1/16")
	pool1, err := fakeip.New(fakeip.Options{IPNet: prefix19819, Size: 128})
	require.NoError(t, err)

	var skipBuilder trie.DomainSetBuilder
	require.NoError(t, skipBuilder.Insert("+.direct.yue.to"))
	skipper := &fakeip.Skipper{Host: []C.DomainMatcher{skipBuilder.Build()}}

	enhancer1 := NewEnhancer(EnhancerConfig{
		EnhancedMode:  C.DNSFakeIP,
		FakeIPPool:    pool1,
		FakeIPSkipper: skipper,
		FakeIPTTL:     1,
		UseHosts:      true,
	})

	upstream := &countingUpstreamResolver{
		reply: func(m *D.Msg) (*D.Msg, error) {
			resp := new(D.Msg)
			resp.SetReply(m)
			q := m.Question[0]
			if q.Qtype == D.TypeHTTPS {
				resp.Answer = []D.RR{
					&D.HTTPS{
						SVCB: D.SVCB{
							Hdr:      D.RR_Header{Name: q.Name, Rrtype: D.TypeHTTPS, Class: D.ClassINET, Ttl: 60},
							Priority: 1,
							Target:   ".",
							Value: []D.SVCBKeyValue{
								&D.SVCBIPv4Hint{Hint: []net.IP{net.IPv4(104, 21, 8, 9).To4()}},
							},
						},
					},
				}
			}
			return resp, nil
		},
	}

	h1 := newHandler(upstream, enhancer1)

	// 1) Non-skipped Fake-IP domain allocates 198.19.x.x on TypeA and synthesizes
	//    DNSTypeFakeIP NODATA on TypeHTTPS/TypeSVCB with zero upstream calls.
	qA := new(D.Msg)
	qA.SetQuestion("video.example.com.", D.TypeA)
	ctxA := &icontext.DNSContext{}
	respA, err := h1(ctxA, qA)
	require.NoError(t, err)
	require.Equal(t, icontext.DNSTypeFakeIP, ctxA.Type())
	require.Len(t, respA.Answer, 1)
	allocatedIP, ok := netip.AddrFromSlice(respA.Answer[0].(*D.A).A)
	require.True(t, ok)
	require.True(t, strings.HasPrefix(allocatedIP.String(), "198.19."), "expected 198.19.x.x fake IP, got %s", allocatedIP)

	for _, qt := range []uint16{D.TypeHTTPS, D.TypeSVCB} {
		q := new(D.Msg)
		q.SetQuestion("video.example.com.", qt)
		dctx := &icontext.DNSContext{}
		resp, qErr := h1(dctx, q)
		require.NoError(t, qErr)
		require.Equal(t, icontext.DNSTypeFakeIP, dctx.Type())
		require.Empty(t, resp.Answer)
	}
	require.Equal(t, int32(0), upstream.calls.Load(), "Fake-IP HTTPS/SVCB must never leak to upstream DoH")

	// 2) Reload into enhancer2 with the same 198.19.0.1/16 range preserves reverse mapping and next offset.
	pool2, err := fakeip.New(fakeip.Options{IPNet: prefix19819, Size: 128})
	require.NoError(t, err)
	enhancer2 := NewEnhancer(EnhancerConfig{
		EnhancedMode:  C.DNSFakeIP,
		FakeIPPool:    pool2,
		FakeIPSkipper: skipper,
		FakeIPTTL:     1,
		UseHosts:      true,
	})
	enhancer2.PatchFrom(enhancer1)
	resolvedHost, found := enhancer2.FindHostByIP(allocatedIP)
	require.True(t, found)
	require.Equal(t, "video.example.com", resolvedHost)

	// 3) Skipped fake-ip-filter domain resolves TypeHTTPS upstream and records SVCBIPv4Hint in reverse mapping!
	qSkippedHTTPS := new(D.Msg)
	qSkippedHTTPS.SetQuestion("api.direct.yue.to.", D.TypeHTTPS)
	respSkipped, err := newHandler(upstream, enhancer2)(&icontext.DNSContext{}, qSkippedHTTPS)
	require.NoError(t, err)
	require.Len(t, respSkipped.Answer, 1)
	require.Equal(t, int32(1), upstream.calls.Load())
	hintHost, hintFound := enhancer2.FindHostByIP(netip.MustParseAddr("104.21.8.9"))
	require.True(t, hintFound, "HTTPS RR ipv4hint must populate reverse IP->domain mapping")
	require.Equal(t, "api.direct.yue.to", hintHost)

	// 4) Static hosts entry shields TypeHTTPS/TypeSVCB with DNSTypeHost NODATA even when skipped by fake-ip-filter.
	origHosts := resolver.DefaultHosts
	t.Cleanup(func() { resolver.DefaultHosts = origHosts })
	hostTrie := trie.New[resolver.HostValue]()
	hv, err := resolver.NewHostValueByIPs([]netip.Addr{netip.MustParseAddr("10.0.0.8")})
	require.NoError(t, err)
	require.NoError(t, hostTrie.Insert("local.direct.yue.to", hv))
	resolver.DefaultHosts = resolver.NewHosts(hostTrie)

	mapping := lru.New(lru.WithSize[netip.Addr, string](16))
	hWithHosts := compose([]middleware{withHosts(mapping)}, withResolver(upstream, false))
	qHostHTTPS := new(D.Msg)
	qHostHTTPS.SetQuestion("local.direct.yue.to.", D.TypeHTTPS)
	hostCtx := &icontext.DNSContext{}
	respHostHTTPS, err := hWithHosts(hostCtx, qHostHTTPS)
	require.NoError(t, err)
	require.Equal(t, icontext.DNSTypeHost, hostCtx.Type())
	require.Empty(t, respHostHTTPS.Answer)
	require.Equal(t, int32(1), upstream.calls.Load(), "static hosts HTTPS query must not leak upstream")
}

func TestDoHZeroHzIdleConfigConcurrencyBoundsAndResetDeduplication(t *testing.T) {
	var inFlight atomic.Int32
	var peakInFlight atomic.Int32
	gate := make(chan struct{})
	saturated := make(chan struct{})
	var saturatedOnce sync.Once

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := peakInFlight.Load()
			if cur <= prev || peakInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur == maxConcurrentDoHRequests {
			saturatedOnce.Do(func() { close(saturated) })
		}
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
		q := new(D.Msg)
		q.SetQuestion("ok.example.com.", D.TypeA)
		resp := new(D.Msg)
		resp.SetReply(q)
		resp.Id = 0
		resp.Answer = []D.RR{
			&D.A{
				Hdr: D.RR_Header{Name: "ok.example.com.", Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
				A:   net.IPv4(93, 184, 216, 34).To4(),
			},
		}
		packed, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	doh := newDoHClient(srv.URL+"/dns-query", nil, false, map[string]string{"skip-cert-verify": "true"}, nil, "").(*dnsOverHTTPS)
	t.Cleanup(func() { _ = doh.Close() })

	// 1) Verify 0 Hz idle battery discipline on both QUIC and HTTP/2 transport configs.
	require.Equal(t, time.Duration(0), doh.getQUICConfig().KeepAlivePeriod, "DoH QUIC KeepAlivePeriod must be 0 Hz while idle")
	client, _, err := doh.getClient(context.Background())
	require.NoError(t, err)
	tr, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, maxDoHConnsPerHost, tr.MaxConnsPerHost)
	require.NotNil(t, tr.HTTP2)
	require.Equal(t, time.Duration(0), tr.HTTP2.SendPingTimeout, "DoH HTTP/2 SendPingTimeout must be 0 Hz while idle")
	require.True(t, tr.HTTP2.StrictMaxConcurrentRequests)

	// 2) Deduplicated resetClientIfSame: a second reset citing the already-replaced failedClient reuses the new client.
	c1 := client
	c2, err := doh.resetClientIfSame(context.Background(), c1, io.ErrUnexpectedEOF)
	require.NoError(t, err)
	require.NotSame(t, c1, c2)
	c3, err := doh.resetClientIfSame(context.Background(), c1, io.ErrUnexpectedEOF)
	require.NoError(t, err)
	require.Same(t, c2, c3, "concurrent reset on stale client pointer must not tear down freshly created client")

	// 3) Launch 40 concurrent DoH exchanges; verify in-flight upstream requests never exceed maxConcurrentDoHRequests (32)
	//    and a queued 33rd+ caller respects context cancellation immediately.
	const totalWorkers = maxConcurrentDoHRequests + 8
	var wg sync.WaitGroup
	errs := make([]error, totalWorkers)
	for i := range totalWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			m := new(D.Msg)
			m.SetQuestion("ok.example.com.", D.TypeA)
			m.Id = uint16(100 + idx)
			_, errs[idx] = doh.ExchangeContext(context.Background(), m)
		}(i)
	}

	select {
	case <-saturated:
	case <-time.After(10 * time.Second):
		close(gate)
		t.Fatal("DoH concurrency semaphore did not saturate at maxConcurrentDoHRequests")
	}

	// While all 32 slots are occupied, an extra caller with an expiring context fails fast without entering the server.
	shortCtx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	extraMsg := new(D.Msg)
	extraMsg.SetQuestion("queued.example.com.", D.TypeA)
	_, extraErr := doh.ExchangeContext(shortCtx, extraMsg)
	require.ErrorIs(t, extraErr, context.DeadlineExceeded)
	require.LessOrEqual(t, peakInFlight.Load(), int32(maxConcurrentDoHRequests))

	close(gate)
	wg.Wait()
	for i, e := range errs {
		require.NoError(t, e, "worker %d failed", i)
	}
	require.LessOrEqual(t, peakInFlight.Load(), int32(maxConcurrentDoHRequests))
}
