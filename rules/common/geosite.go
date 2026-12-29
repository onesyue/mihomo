package common

import (
	"fmt"

	"github.com/metacubex/mihomo/component/geodata"
	_ "github.com/metacubex/mihomo/component/geodata/memconservative"
	"github.com/metacubex/mihomo/component/geodata/router"
	_ "github.com/metacubex/mihomo/component/geodata/standard"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type GEOSITE struct {
	Base
	country    string
	adapter    string
	recodeSize int
	dnsSource  dnsGeoSource
}

func (gs *GEOSITE) RuleType() C.RuleType {
	return C.GEOSITE
}

func (gs *GEOSITE) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	return gs.MatchDomain(helper.LowerRuleHost(metadata)), gs.adapter
}

// MatchDomain implements C.DomainMatcher
func (gs *GEOSITE) MatchDomain(domain string) bool {
	if len(domain) == 0 {
		return false
	}
	matcher, err := gs.GetDomainMatcher()
	if err != nil {
		return false
	}
	return matcher.ApplyDomain(domain)
}

func (gs *GEOSITE) Adapter() string {
	return gs.adapter
}

func (gs *GEOSITE) Payload() string {
	return gs.country
}

func (gs *GEOSITE) GetDomainMatcher() (router.DomainMatcher, error) {
	source := &gs.dnsSource
	if live := source.live.Load(); live != nil {
		return geodata.LoadDNSGeoSiteMatcher(gs.country, false, *live)
	}
	if actual := source.probe("GeoSite.dat"); actual != "" {
		if current, err := geodata.LoadDNSGeoSiteMatcher(gs.country, false, actual); err == nil {
			source.live.Store(&actual)
			return current, nil
		}
	}
	matcher, err := geodata.LoadDNSGeoSiteMatcher(gs.country, source.seed, "")
	if err != nil {
		return nil, fmt.Errorf("load GeoSite data error, %w", err)
	}
	return matcher, nil
}

func (gs *GEOSITE) GetRecodeSize() int {
	if matcher, err := gs.GetDomainMatcher(); err == nil {
		return matcher.Count()
	}
	return 0
}

func NewGEOSITE(country string, adapter string) (*GEOSITE, error) {
	return NewDNSGEOSITE(country, adapter, true)
}

// NewDNSGEOSITE preserves normal geosite behavior unless the first-use DNS seed is eligible.
func NewDNSGEOSITE(country, adapter string, allowSeed bool) (*GEOSITE, error) {
	seed := allowSeed && geodata.UseDNSGeoSiteSeed(country)
	if err := geodata.InitGeoSiteWithDNSSeed(seed); err != nil {
		if !seed && allowSeed && geodata.UseDNSGeoSiteSeed(country) {
			seed = true
			err = geodata.InitGeoSiteWithDNSSeed(true)
		}
		if err != nil {
			log.Errorln("can't initial GeoSite: %s", err)
			return nil, err
		}
	}

	geoSite := &GEOSITE{
		Base:      Base{},
		country:   country,
		adapter:   adapter,
		dnsSource: dnsGeoSource{seed: seed},
	}

	matcher, err := geoSite.GetDomainMatcher() // test load
	if err != nil {
		return nil, err
	}

	log.Infoln("Finished initial GeoSite rule %s => %s, records: %d", country, adapter, matcher.Count())

	return geoSite, nil
}

var _ C.Rule = (*GEOSITE)(nil)
