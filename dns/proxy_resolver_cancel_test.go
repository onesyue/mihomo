package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const (
	proxyCancelFixtureTTL = uint32(10)
	// TEST-NET-2 (RFC 5737). Never a routable host.
	testNetProxyHost = "proxy.example"
	testNetProxyV4   = "198.51.100.2"
)

// gatingDNSClient blocks the first exchange after gate is armed so a test can
// publish the singleflight result before the caller selects on it.
type gatingDNSClient struct {
	mutableDNSClient
	gate    atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *gatingDNSClient) ExchangeContext(ctx context.Context, req *D.Msg) (*D.Msg, error) {
	if c.gate.Load() {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.mutableDNSClient.ExchangeContext(ctx, req)
}

func TestProxyResolverCancelWinsWhenFlightIsReady(t *testing.T) {
	for _, algo := range []string{"lru", "arc"} {
		t.Run(algo, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ip := netip.MustParseAddr(testNetProxyV4)
				client := &gatingDNSClient{
					mutableDNSClient: mutableDNSClient{
						ipv4: net.IP(ip.AsSlice()),
						ttl:  proxyCancelFixtureTTL,
					},
					entered: make(chan struct{}),
					release: make(chan struct{}),
				}
				now := time.Unix(1_700_000_000, 0)
				proxyResolver := &Resolver{
					serveStale: false,
					main:       []dnsClient{client},
					cache:      Config{CacheAlgorithm: algo}.newCache(),
					nowFn: func() time.Time {
						return now
					},
				}

				primed, err := proxyResolver.LookupIPv4(t.Context(), testNetProxyHost)
				require.NoError(t, err)
				require.Equal(t, []netip.Addr{ip}, primed)

				now = now.Add(time.Duration(proxyCancelFixtureTTL+5) * time.Second)
				client.mu.Lock()
				client.err = errors.New("upstream DoH unreachable")
				client.mu.Unlock()
				client.gate.Store(true)

				// Wait until the refresh flight has entered the upstream client,
				// let it finish, and only then select. Cancellation and the
				// flight result are both ready; cancellation must win.
				var once sync.Once
				proxyResolver.beforeFlightSelect = func() {
					once.Do(func() {
						<-client.entered
						close(client.release)
						synctest.Wait()
					})
				}

				canceled, cancel := context.WithCancel(t.Context())
				cancel()
				_, err = proxyResolver.LookupIPv4(canceled, testNetProxyHost)
				require.ErrorIs(t, err, context.Canceled)
			})
		})
	}
}
