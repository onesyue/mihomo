package provider

import (
	"net/netip"
	"sync/atomic"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"
)

type versionedRuleProviderTunnel interface {
	RuleProvidersVersion() uint64
}

type cachedRuleProvider struct {
	provider     P.RuleProvider
	tunnelEpoch  uint64
	providersVer uint64
}

type RuleSet struct {
	common.Base
	ruleProviderName string
	adapter          string
	isSrc            bool
	noResolveIP      bool
	cached           atomic.Pointer[cachedRuleProvider]
}

func (rs *RuleSet) RuleType() C.RuleType {
	return C.RuleSet
}

func (rs *RuleSet) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if provider, ok := rs.getProvider(); ok {
		if rs.isSrc {
			metadata.SwapSrcDst()
			defer metadata.SwapSrcDst()

			helper.ResolveIP = nil // src mode should not resolve ip
		} else if rs.noResolveIP {
			helper.ResolveIP = nil
		}
		return provider.Match(metadata, helper), rs.adapter
	}
	return false, ""
}

// MatchDomain implements C.DomainMatcher
func (rs *RuleSet) MatchDomain(domain string) bool {
	ok, _ := rs.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
	return ok
}

// MatchIp implements C.IpMatcher
func (rs *RuleSet) MatchIp(ip netip.Addr) bool {
	ok, _ := rs.Match(&C.Metadata{DstIP: ip}, C.RuleMatchHelper{})
	return ok
}

func (rs *RuleSet) Adapter() string {
	return rs.adapter
}

func (rs *RuleSet) Payload() string {
	return rs.ruleProviderName
}

func (rs *RuleSet) ProviderNames() []string {
	return []string{rs.ruleProviderName}
}

func (rs *RuleSet) getProvider() (P.RuleProvider, bool) {
	t := currentTunnel()
	if t == nil {
		return nil, false
	}
	epoch := tunnelBindingEpoch.Load()
	var ver uint64
	if vt, ok := t.(versionedRuleProviderTunnel); ok {
		ver = vt.RuleProvidersVersion()
	}
	if c := rs.cached.Load(); c != nil && c.tunnelEpoch == epoch && c.providersVer == ver {
		return c.provider, true
	}
	providers := t.RuleProviders()
	if providers == nil {
		return nil, false
	}
	pp, ok := providers[rs.ruleProviderName]
	if ok && pp != nil {
		rs.cached.Store(&cachedRuleProvider{
			provider:     pp,
			tunnelEpoch:  epoch,
			providersVer: ver,
		})
	}
	return pp, ok
}

func NewRuleSet(ruleProviderName string, adapter string, isSrc bool, noResolveIP bool) (*RuleSet, error) {
	rs := &RuleSet{
		Base:             common.Base{},
		ruleProviderName: ruleProviderName,
		adapter:          adapter,
		isSrc:            isSrc,
		noResolveIP:      noResolveIP,
	}
	return rs, nil
}

var _ C.Rule = (*RuleSet)(nil)
