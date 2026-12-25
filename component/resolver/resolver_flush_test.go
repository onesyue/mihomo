package resolver

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type countingFlushResolver struct {
	clears atomic.Int32
	resets atomic.Int32
}

func (r *countingFlushResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return nil, nil
}
func (r *countingFlushResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	return nil, nil
}
func (r *countingFlushResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, ErrIPv6Disabled
}
func (r *countingFlushResolver) ResolveECH(context.Context, string) ([]byte, error) { return nil, nil }
func (r *countingFlushResolver) ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, nil
}
func (r *countingFlushResolver) Invalid() bool    { return true }
func (r *countingFlushResolver) ClearCache()      { r.clears.Add(1) }
func (r *countingFlushResolver) ResetConnection() { r.resets.Add(1) }

type nonComparableFlushResolver struct {
	tags   []string // makes value type non-comparable
	clears *atomic.Int32
	resets *atomic.Int32
}

func (r nonComparableFlushResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return nil, nil
}
func (r nonComparableFlushResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	return nil, nil
}
func (r nonComparableFlushResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	return nil, ErrIPv6Disabled
}
func (r nonComparableFlushResolver) ResolveECH(context.Context, string) ([]byte, error) {
	return nil, nil
}
func (r nonComparableFlushResolver) ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, nil
}
func (r nonComparableFlushResolver) Invalid() bool    { return true }
func (r nonComparableFlushResolver) ClearCache()      { r.clears.Add(1) }
func (r nonComparableFlushResolver) ResetConnection() { r.resets.Add(1) }

func saveAndRestoreResolvers(t *testing.T) {
	t.Helper()
	origDefault := DefaultResolver
	origProxy := ProxyServerHostResolver
	origDirect := DirectHostResolver
	origSystem := SystemResolver
	t.Cleanup(func() {
		DefaultResolver = origDefault
		ProxyServerHostResolver = origProxy
		DirectHostResolver = origDirect
		SystemResolver = origSystem
	})
}

func TestClearCacheAndResetConnectionCoverAllFourDistinctResolvers(t *testing.T) {
	saveAndRestoreResolvers(t)

	// Four distinct pointer instances with identical initial zero fields must
	// all be flushed and reset (never collapsed by DeepEqual on struct values).
	defRes := &countingFlushResolver{}
	proxyRes := &countingFlushResolver{}
	directRes := &countingFlushResolver{}
	sysRes := &countingFlushResolver{}

	DefaultResolver = defRes
	ProxyServerHostResolver = proxyRes
	DirectHostResolver = directRes
	SystemResolver = sysRes

	ClearCache()
	require.Equal(t, int32(1), defRes.clears.Load())
	require.Equal(t, int32(1), proxyRes.clears.Load(), "ProxyServerHostResolver cache must be flushed")
	require.Equal(t, int32(1), directRes.clears.Load(), "DirectHostResolver cache must be flushed")
	require.Equal(t, int32(1), sysRes.clears.Load())

	ResetConnection()
	require.Eventually(t, func() bool {
		return defRes.resets.Load() == 1 &&
			proxyRes.resets.Load() == 1 &&
			directRes.resets.Load() == 1 &&
			sysRes.resets.Load() == 1
	}, time.Second, 2*time.Millisecond)
}

func TestClearCacheAndResetConnectionDeduplicateAliasesAndSkipNil(t *testing.T) {
	saveAndRestoreResolvers(t)

	sharedPrimary := &countingFlushResolver{}
	var ncClears, ncResets atomic.Int32
	ncVal := nonComparableFlushResolver{
		tags:   []string{"proxy-ns"},
		clears: &ncClears,
		resets: &ncResets,
	}

	DefaultResolver = sharedPrimary
	ProxyServerHostResolver = ncVal
	DirectHostResolver = sharedPrimary // alias of DefaultResolver
	SystemResolver = nil               // nil safety in standalone/uninitialized contexts

	ClearCache()
	require.Equal(t, int32(1), sharedPrimary.clears.Load(), "aliased Default/Direct resolver must only flush once")
	require.Equal(t, int32(1), ncClears.Load())

	// Also test non-comparable duplicate value deduplication.
	DirectHostResolver = ncVal
	ClearCache()
	require.Equal(t, int32(2), sharedPrimary.clears.Load())
	require.Equal(t, int32(2), ncClears.Load(), "aliased non-comparable resolver must only flush once")

	ResetConnection()
	require.Eventually(t, func() bool {
		return sharedPrimary.resets.Load() == 1 && ncResets.Load() == 1
	}, time.Second, 2*time.Millisecond)
}
