package provider

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type countingRuleProviderTunnel struct {
	P.Tunnel
	mu        sync.RWMutex
	providers map[string]P.RuleProvider
	version   atomic.Uint64
	mapCalls  atomic.Int64
	cb        *utils.Callback[P.RuleProvider]
}

func newCountingRuleProviderTunnel(initial map[string]P.RuleProvider) *countingRuleProviderTunnel {
	t := &countingRuleProviderTunnel{
		providers: initial,
		cb:        utils.NewCallback[P.RuleProvider](),
	}
	t.version.Store(1)
	return t
}

func (t *countingRuleProviderTunnel) RuleProviders() map[string]P.RuleProvider {
	t.mapCalls.Add(1)
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.providers
}

func (t *countingRuleProviderTunnel) RuleProvidersVersion() uint64 {
	return t.version.Load()
}

func (t *countingRuleProviderTunnel) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return t.cb
}

func (t *countingRuleProviderTunnel) SwapProviders(next map[string]P.RuleProvider) {
	t.mu.Lock()
	t.providers = next
	t.version.Add(1)
	t.mu.Unlock()
}

func TestRuleSetAtomicProviderCacheAndConcurrentReloadInvalidation(t *testing.T) {
	prevTunnel := currentTunnel()
	t.Cleanup(func() { SetTunnel(prevTunnel) })

	p1 := NewInlineProvider("notcn", P.Domain, []string{"+.github.com", "+.openai.com"}, nil)
	p2 := NewInlineProvider("notcn", P.Domain, []string{"+.anthropic.com"}, nil)

	mockTunnel := newCountingRuleProviderTunnel(map[string]P.RuleProvider{"notcn": p1})
	SetTunnel(mockTunnel)

	rs, err := NewRuleSet("notcn", "PROXY", false, true)
	require.NoError(t, err)

	// First match resolves from map once; subsequent matches hit atomic pointer fast path (0 map lookups).
	matched, adapterName := rs.Match(&C.Metadata{Host: "api.openai.com"}, C.RuleMatchHelper{})
	require.True(t, matched)
	require.Equal(t, "PROXY", adapterName)
	require.Equal(t, int64(1), mockTunnel.mapCalls.Load())

	for range 200 {
		ok, _ := rs.Match(&C.Metadata{Host: "github.com"}, C.RuleMatchHelper{})
		require.True(t, ok)
	}
	require.Equal(t, int64(1), mockTunnel.mapCalls.Load(), "cached provider pointer must eliminate per-match RuleProviders() map lookups")

	// Hammer concurrent matches while swapping providers across versions to prove zero data races and instant invalidation.
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 300 {
				_, _ = rs.Match(&C.Metadata{Host: "claude.anthropic.com"}, C.RuleMatchHelper{})
				_, _ = rs.Match(&C.Metadata{Host: "api.openai.com"}, C.RuleMatchHelper{})
			}
		}()
	}
	mockTunnel.SwapProviders(map[string]P.RuleProvider{"notcn": p2})
	wg.Wait()

	// After swap to p2, anthropic.com matches and openai.com no longer matches.
	okNew, _ := rs.Match(&C.Metadata{Host: "claude.anthropic.com"}, C.RuleMatchHelper{})
	require.True(t, okNew)
	okOld, _ := rs.Match(&C.Metadata{Host: "api.openai.com"}, C.RuleMatchHelper{})
	require.False(t, okOld)
}
