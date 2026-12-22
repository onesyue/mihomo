package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type mutableDNSClient struct {
	mu      sync.Mutex
	ipv4    net.IP
	ipv6    net.IP
	ttl     uint32
	rcode   int
	err     error
	queries atomic.Int32
}

func (c *mutableDNSClient) Address() string  { return "mutable-fixture" }
func (c *mutableDNSClient) ResetConnection() {}

func (c *mutableDNSClient) ExchangeContext(_ context.Context, req *D.Msg) (*D.Msg, error) {
	c.queries.Add(1)
	c.mu.Lock()
	ipv4, ipv6, ttl, rcode, err := c.ipv4, c.ipv6, c.ttl, c.rcode, c.err
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	reply := new(D.Msg)
	reply.SetReply(req)
	if rcode != 0 {
		reply.Rcode = rcode
		return reply, nil
	}
	q := req.Question[0]
	switch q.Qtype {
	case D.TypeA:
		if ipv4 != nil {
			reply.Answer = []D.RR{&D.A{
				Hdr: D.RR_Header{Name: q.Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: ttl},
				A:   ipv4,
			}}
		}
	case D.TypeAAAA:
		if ipv6 != nil {
			reply.Answer = []D.RR{&D.AAAA{
				Hdr:  D.RR_Header{Name: q.Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: ttl},
				AAAA: ipv6,
			}}
		}
	}
	return reply, nil
}

func TestProxyResolverSyncRefreshOnExpiryAndStaleFallback(t *testing.T) {
	for _, algo := range []string{"lru", "arc"} {
		t.Run(algo, func(t *testing.T) {
			// Verify NewResolver sets serveStale=false ONLY on ProxyResolver.
			ns := []NameServer{{Net: "rcode", Addr: "success"}}
			built := NewResolver(Config{
				Main:           ns,
				ProxyServer:    ns,
				DirectServer:   ns,
				CacheAlgorithm: algo,
			})
			require.True(t, built.Resolver.serveStale)
			require.True(t, built.DirectResolver.serveStale)
			require.False(t, built.ProxyResolver.serveStale)

			client := &mutableDNSClient{
				ipv4: net.IPv4(198, 51, 100, 1),
				ttl:  10,
			}
			proxyResolver := &Resolver{
				serveStale: false,
				main:       []dnsClient{client},
				cache:      Config{CacheAlgorithm: algo}.newCache(),
			}
			generalResolver := &Resolver{
				serveStale: true,
				main:       []dnsClient{client},
				cache:      Config{CacheAlgorithm: algo}.newCache(),
			}

			now := time.Now().Truncate(time.Second)
			var clockMu sync.Mutex
			clockNow := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}
			advanceClock := func(d time.Duration) {
				clockMu.Lock()
				now = now.Add(d)
				clockMu.Unlock()
			}
			proxyResolver.nowFn = clockNow
			generalResolver.nowFn = clockNow

			// 1. Initial lookup populates ProxyResolver and general Resolver with 198.51.100.1.
			ips, err := proxyResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.1")}, ips)

			generalIPs, err := generalResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.1")}, generalIPs)

			// 2. Rotate upstream IP to 198.51.100.2 and advance clock past 10s TTL.
			client.mu.Lock()
			client.ipv4 = net.IPv4(198, 51, 100, 2)
			client.mu.Unlock()
			advanceClock(15 * time.Second)

			// ProxyResolver MUST synchronously fetch 198.51.100.2 on the VERY FIRST lookup!
			ips, err = proxyResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.2")}, ips)

			// General Resolver keeps serveStale == true (returns stale 198.51.100.1 immediately).
			generalIPs, err = generalResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.1")}, generalIPs)

			// 3. Expire ProxyResolver entry again, make upstream fail (both SERVFAIL and transport err),
			// and verify ProxyResolver falls back to stale cached 198.51.100.2 as last resort.
			advanceClock(15 * time.Second)
			client.mu.Lock()
			client.rcode = D.RcodeServerFailure
			client.mu.Unlock()

			fallbackIPs, err := proxyResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.2")}, fallbackIPs)

			client.mu.Lock()
			client.rcode = 0
			client.err = errors.New("upstream DoH unreachable")
			client.mu.Unlock()

			fallbackIPs, err = proxyResolver.LookupIPv4(t.Context(), "hk1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.2")}, fallbackIPs)

			// 4. Caller context cancellation must not be masked by stale fallback.
			canceledCtx, cancel := context.WithCancel(t.Context())
			cancel()
			_, err = proxyResolver.LookupIPv4(canceledCtx, "hk1.yuetong.online")
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

func TestEvictProxyHostCooldownAndConcurrency(t *testing.T) {
	for _, algo := range []string{"lru", "arc"} {
		t.Run(algo, func(t *testing.T) {
			client := &mutableDNSClient{
				ipv4: net.IPv4(203, 0, 113, 10),
				ipv6: net.ParseIP("2001:db8::10"),
				ttl:  300,
			}
			r := &Resolver{
				ipv6:       true,
				serveStale: false,
				main:       []dnsClient{client},
				cache:      Config{CacheAlgorithm: algo}.newCache(),
			}

			now := time.Now()
			var clockMu sync.Mutex
			r.nowFn = func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}
			advanceClock := func(d time.Duration) {
				clockMu.Lock()
				now = now.Add(d)
				clockMu.Unlock()
			}

			// IP literals and empty hosts must never be accepted for eviction.
			require.False(t, r.EvictProxyHost(""))
			require.False(t, r.EvictProxyHost("203.0.113.10"))
			require.False(t, r.EvictProxyHost("2001:db8::10"))

			// Populate both A and AAAA caches (300s TTL, not expired).
			v4, err := r.LookupIPv4(t.Context(), "relay1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.10")}, v4)
			v6, err := r.LookupIPv6(t.Context(), "relay1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::10")}, v6)
			require.EqualValues(t, 2, client.queries.Load())

			// Rotate upstream records while TTL is still valid.
			client.mu.Lock()
			client.ipv4 = net.IPv4(203, 0, 113, 20)
			client.ipv6 = net.ParseIP("2001:db8::20")
			client.mu.Unlock()

			// 32 concurrent failing streams call EvictProxyHost simultaneously:
			// exact 1 goroutine wins the 3s cooldown CAS.
			var wg sync.WaitGroup
			var wins atomic.Int32
			for i := 0; i < 32; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if r.EvictProxyHost("RELAY1.YueTong.Online.") {
						wins.Add(1)
					}
				}()
			}
			wg.Wait()
			require.EqualValues(t, 1, wins.Load())

			// Both A and AAAA must now fetch the fresh rotated IPs immediately.
			v4, err = r.LookupIPv4(t.Context(), "relay1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.20")}, v4)
			v6, err = r.LookupIPv6(t.Context(), "relay1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::20")}, v6)
			require.EqualValues(t, 4, client.queries.Load())

			// Within 3s cooldown, repeat EvictProxyHost on same host is debounced,
			// while a different host is NOT blocked.
			advanceClock(2 * time.Second)
			require.False(t, r.EvictProxyHost("relay1.yuetong.online"))
			require.True(t, r.EvictProxyHost("relay2.yuetong.online"))

			// Once 3s cooldown elapses, relay1.yuetong.online can be evicted again.
			advanceClock(1500 * time.Millisecond)
			client.mu.Lock()
			client.ipv4 = net.IPv4(203, 0, 113, 30)
			client.mu.Unlock()
			require.True(t, r.EvictProxyHost("relay1.yuetong.online"))
			v4, err = r.LookupIPv4(t.Context(), "relay1.yuetong.online")
			require.NoError(t, err)
			require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.30")}, v4)
		})
	}
}

func TestDialerEvictsProxyHostOnConnectFailureButNotCancelOrDirect(t *testing.T) {
	oldProxy := resolver.ProxyServerHostResolver
	oldDefault := resolver.DefaultResolver
	oldDirect := resolver.DirectHostResolver
	t.Cleanup(func() {
		resolver.ProxyServerHostResolver = oldProxy
		resolver.DefaultResolver = oldDefault
		resolver.DirectHostResolver = oldDirect
	})

	// Allocate a dead TCP port by opening and immediately closing a listener,
	// plus a live TCP listener on the same port? Wait: dialer uses the port in address,
	// so to simulate IP rotation on the same port, bind live listener on 127.0.0.2 or
	// use a custom NetDialer that rejects old IP 198.51.100.10 and accepts new IP 198.51.100.20!
	client := &mutableDNSClient{
		ipv4: net.IPv4(198, 51, 100, 10),
		ttl:  300,
	}
	proxyRes := &Resolver{
		ipv6:       false,
		serveStale: false,
		main:       []dnsClient{client},
		cache:      Config{CacheAlgorithm: "lru"}.newCache(),
	}
	directRes := &Resolver{
		ipv6:       false,
		serveStale: true,
		main:       []dnsClient{client},
		cache:      Config{CacheAlgorithm: "lru"}.newCache(),
	}
	resolver.ProxyServerHostResolver = proxyRes
	resolver.DefaultResolver = directRes
	resolver.DirectHostResolver = directRes

	now := time.Now()
	proxyRes.nowFn = func() time.Time { return now }

	fakeNetDialer := dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(address)
		if host == "198.51.100.10" {
			return nil, errors.New("connection refused")
		}
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	})

	// 1. First dial resolves 198.51.100.10 (cached for 300s), fails connect, and evicts proxy host cache.
	_, err := dialer.DialContext(t.Context(), "tcp", "edge.yuetong.online:443", dialer.WithNetDialer(fakeNetDialer))
	require.Error(t, err)
	require.EqualValues(t, 1, client.queries.Load())

	// Rotate upstream DNS to 198.51.100.20; second dial immediately sees fresh IP without waiting 300s TTL!
	client.mu.Lock()
	client.ipv4 = net.IPv4(198, 51, 100, 20)
	client.mu.Unlock()

	conn, err := dialer.DialContext(t.Context(), "tcp", "edge.yuetong.online:443", dialer.WithNetDialer(fakeNetDialer))
	require.NoError(t, err)
	_ = conn.Close()
	require.EqualValues(t, 2, client.queries.Load())

	// 2. Advance past 3s cooldown, make 198.51.100.20 block until caller cancels context:
	// caller cancellation MUST NOT evict cached 198.51.100.20!
	now = now.Add(5 * time.Second)
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancelingDialer := dialer.NetDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		cancel()
		return nil, ctx.Err()
	})
	_, err = dialer.DialContext(cancelCtx, "tcp", "edge.yuetong.online:443", dialer.WithNetDialer(cancelingDialer))
	require.ErrorIs(t, err, context.Canceled)

	// Next dial still hits cached 198.51.100.20 (queries stays 2).
	conn, err = dialer.DialContext(t.Context(), "tcp", "edge.yuetong.online:443", dialer.WithNetDialer(fakeNetDialer))
	require.NoError(t, err)
	_ = conn.Close()
	require.EqualValues(t, 2, client.queries.Load())

	// 3. Direct outbound dial failure (WithResolver(DirectHostResolver)) must NOT evict ProxyServerHostResolver.
	client.mu.Lock()
	client.ipv4 = net.IPv4(198, 51, 100, 10)
	client.mu.Unlock()
	// Prime ProxyServerHostResolver for direct-only.test with 198.51.100.10 (query #3), then DirectHostResolver (query #4).
	_, err = proxyRes.LookupIPv4(t.Context(), "site.example")
	require.NoError(t, err)
	require.EqualValues(t, 3, client.queries.Load())

	_, err = dialer.DialContext(
		t.Context(),
		"tcp",
		"site.example:443",
		dialer.WithResolver(resolver.DirectHostResolver),
		dialer.WithNetDialer(fakeNetDialer),
	)
	require.Error(t, err)
	require.EqualValues(t, 4, client.queries.Load())

	// ProxyServerHostResolver must STILL hold cached site.example (no extra query #5).
	_, err = proxyRes.LookupIPv4(t.Context(), "site.example")
	require.NoError(t, err)
	require.EqualValues(t, 4, client.queries.Load())
}

func TestDNSProactive10sPrefetchPreservesShortTTLCacheHitsAndPostExpiryStrictness(t *testing.T) {
	// 1) Short-TTL records (ttl <= 20s, e.g. 5s or 10s) must NOT trigger background prefetch
	//    on cache hit within their lifetime.
	shortClient := &mutableDNSClient{
		ipv4: net.IPv4(198, 51, 100, 50),
		ttl:  10,
	}
	shortRes := &Resolver{
		serveStale: true,
		main:       []dnsClient{shortClient},
		cache:      Config{CacheAlgorithm: "lru"}.newCache(),
	}
	now := time.Now().Truncate(time.Second)
	var clockMu sync.Mutex
	clockNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	shortRes.nowFn = clockNow

	ips, err := shortRes.LookupIPv4(t.Context(), "short-ttl.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.50")}, ips)
	require.EqualValues(t, 1, shortClient.queries.Load())

	advanceClock(6 * time.Second) // remaining = 4s (<= 10s), but origTTL == 10 <= 20 -> 0 prefetch!
	ips, err = shortRes.LookupIPv4(t.Context(), "short-ttl.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.50")}, ips)
	time.Sleep(30 * time.Millisecond)
	require.EqualValues(t, 1, shortClient.queries.Load(), "short-TTL cache hit must not trigger background upstream queries")

	// 2) Normal-TTL records (ttl = 60s > 20s) do NOT prefetch at remaining = 30s,
	//    DO prefetch singleflight in background at remaining <= 10s while returning
	//    the valid cached answer immediately, and ProxyResolver keeps serveStale=false after expiry.
	longClient := &mutableDNSClient{
		ipv4: net.IPv4(203, 0, 113, 1),
		ttl:  60,
	}
	proxyRes := &Resolver{
		serveStale: false,
		main:       []dnsClient{longClient},
		cache:      Config{CacheAlgorithm: "lru"}.newCache(),
		nowFn:      clockNow,
	}

	ips, err = proxyRes.LookupIPv4(t.Context(), "prefetch.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.1")}, ips)
	require.EqualValues(t, 1, longClient.queries.Load())

	// Rotate upstream IP while 30s remain: cache hit returns 203.0.113.1 with zero upstream traffic.
	longClient.mu.Lock()
	longClient.ipv4 = net.IPv4(203, 0, 113, 2)
	longClient.mu.Unlock()
	advanceClock(30 * time.Second)
	ips, err = proxyRes.LookupIPv4(t.Context(), "prefetch.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.1")}, ips)
	time.Sleep(25 * time.Millisecond)
	require.EqualValues(t, 1, longClient.queries.Load())

	// Advance into final 10s window (remaining = 8s): returns cached 203.0.113.1 immediately
	// AND refreshes cache to 203.0.113.2 in background before TTL expires!
	advanceClock(22 * time.Second)
	ips, err = proxyRes.LookupIPv4(t.Context(), "prefetch.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.1")}, ips)

	require.Eventually(t, func() bool {
		return longClient.queries.Load() == 2
	}, time.Second, 10*time.Millisecond)

	// Subsequent lookup (even 15s later, past original 60s expiry) hits the refreshed 203.0.113.2 with 0 cold-miss stall!
	advanceClock(15 * time.Second)
	ips, err = proxyRes.LookupIPv4(t.Context(), "prefetch.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.2")}, ips)
	require.EqualValues(t, 2, longClient.queries.Load())

	// 3) When background prefetch fails upstream, prefetchCacheEntry is bounded to a SINGLE
	//    upstream attempt (zero 3x retry amplification while caller already received cached IP).
	longClient.mu.Lock()
	longClient.err = errors.New("simulated transient DoH timeout")
	longClient.mu.Unlock()
	advanceClock(40 * time.Second) // remaining = 5s <= 10s prefetch window
	ips, err = proxyRes.LookupIPv4(t.Context(), "prefetch.example")
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.2")}, ips)

	require.Eventually(t, func() bool {
		return longClient.queries.Load() == 3
	}, time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 3, longClient.queries.Load(), "background prefetchCacheEntry must perform at most 1 upstream attempt without retry amplification")
}
