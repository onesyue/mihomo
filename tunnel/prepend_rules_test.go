package tunnel

import (
	"net/netip"
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	R "github.com/metacubex/mihomo/rules"

	"github.com/stretchr/testify/require"
)

// fixedRule matches one host and names an adapter; it stands in for an
// embedder policy rule such as YueLink's challenge exit-affinity rule.
type fixedRule struct {
	host, adapter string
	calls         *int
}

func (r fixedRule) RuleType() C.RuleType { return C.Domain }
func (r fixedRule) Match(m *C.Metadata, _ C.RuleMatchHelper) (bool, string) {
	if r.calls != nil {
		*r.calls++
	}
	return m.RuleHost() == r.host, r.adapter
}
func (r fixedRule) Adapter() string         { return r.adapter }
func (r fixedRule) Payload() string         { return r.host }
func (r fixedRule) ProviderNames() []string { return nil }

type prependWitness struct {
	C.Proxy
	name string
	kind C.AdapterType
}

func (p *prependWitness) Name() string                     { return p.name }
func (p *prependWitness) Type() C.AdapterType              { return p.kind }
func (p *prependWitness) SupportUDP() bool                 { return true }
func (p *prependWitness) Unwrap(*C.Metadata, bool) C.Proxy { return nil }

func withPrependFixture(t *testing.T) {
	t.Helper()
	oldRules, oldPrepend, oldProxies, oldProviders, oldSubRules := rules, prependRules, proxies, ruleProviders, subRules
	t.Cleanup(func() {
		rules, prependRules, proxies, ruleProviders, subRules = oldRules, oldPrepend, oldProxies, oldProviders, oldSubRules
	})
	proxies = map[string]C.Proxy{
		"DIRECT": &prependWitness{name: "DIRECT", kind: C.Direct},
		"hk":     &prependWitness{name: "hk", kind: C.Socks5},
		"us-ai":  &prependWitness{name: "us-ai", kind: C.Socks5},
	}
	ruleProviders = map[string]P.RuleProvider{}
	subRules = nil
	final, err := R.ParseRule("MATCH", "", "hk", nil, nil)
	require.NoError(t, err)
	rules = []C.Rule{final}
	prependRules = nil
}

func challengeMeta() *C.Metadata {
	return &C.Metadata{NetWork: C.TCP, Host: "challenges.cloudflare.com", DstIP: netip.MustParseAddr("104.16.0.1"), DstPort: 443}
}

func TestPrependRulesWinBeforeConfiguredRules(t *testing.T) {
	withPrependFixture(t)
	SetPrependRules([]C.Rule{fixedRule{host: "challenges.cloudflare.com", adapter: "us-ai"}})
	selected, rule, err := match(challengeMeta(), C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "us-ai", selected.Name())
	require.Equal(t, "challenges.cloudflare.com", rule.Payload())
}

func TestPrependRulesFallThroughWhenUnmatchedOrAdapterMissing(t *testing.T) {
	withPrependFixture(t)
	SetPrependRules([]C.Rule{fixedRule{host: "other.example", adapter: "us-ai"}})
	selected, _, err := match(challengeMeta(), C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "hk", selected.Name())

	SetPrependRules([]C.Rule{fixedRule{host: "challenges.cloudflare.com", adapter: "gone-after-reload"}})
	selected, _, err = match(challengeMeta(), C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "hk", selected.Name())
}

func TestPrependRulesSurviveReloadAndStayOutOfRulesListing(t *testing.T) {
	withPrependFixture(t)
	calls := 0
	SetPrependRules([]C.Rule{fixedRule{host: "challenges.cloudflare.com", adapter: "us-ai", calls: &calls}})
	final, err := R.ParseRule("MATCH", "", "DIRECT", nil, nil)
	require.NoError(t, err)
	UpdateRules([]C.Rule{final}, nil, map[string]P.RuleProvider{})
	require.Len(t, Rules(), 1, "embedder rules are not part of the configured listing")
	require.Len(t, PrependRules(), 1)
	selected, _, err := match(challengeMeta(), C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "us-ai", selected.Name())
	require.Equal(t, 1, calls)

	ordinary := &C.Metadata{NetWork: C.TCP, Host: "example.com", DstIP: netip.MustParseAddr("93.184.216.34"), DstPort: 443}
	selected, _, err = match(ordinary, C.RuleMatchHelper{})
	require.NoError(t, err)
	require.Equal(t, "DIRECT", selected.Name())
}
