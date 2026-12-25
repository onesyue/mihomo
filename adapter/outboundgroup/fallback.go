package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type FallbackOption struct{}

type Fallback struct {
	*GroupBase
	disableUDP bool
	testUrl    string
	automaticSelection
	expectedStatus string
}

func (f *Fallback) Now() string {
	proxy := f.findAliveProxy(false)
	return proxy.Name()
}

func (f *Fallback) resetIncumbent() {
	f.automaticSelection.mu.Lock()
	f.automaticSelection.incumbent = nil
	f.automaticSelection.mu.Unlock()
}

func (f *Fallback) dialHooks() groupDialHooks {
	return groupDialHooks{
		groupAdapter:   f,
		testURL:        f.testUrl,
		breaker:        &f.breaker,
		resetSelection: f.resetIncumbent,
		probeQuarantined: func(candidate C.Proxy) {
			f.probeQuarantinedCandidate(candidate, f.testUrl, f.expectedStatus, f.resetIncumbent)
		},
		onGroupFailed: func(tp C.AdapterType, err error) {
			f.onDialFailed(tp, err, f.healthCheck)
		},
		onGroupSucceeded: f.onDialSuccess,
	}
}

func (f *Fallback) RetireAdvisory() {
	f.automaticSelection.RetireAdvisory()
	f.cancelQuarantineProbes()
}

func (f *Fallback) hasLiveManualSelection(proxies []C.Proxy) bool {
	selected := f.automaticSelection.selectedName()
	if selected == "" {
		return false
	}
	for _, proxy := range proxies {
		if proxy.Name() == selected && proxy.AliveForTestUrl(f.testUrl) {
			return true
		}
	}
	return false
}

func (f *Fallback) pickSecondary(primary C.Proxy, requireUDP bool) C.Proxy {
	if primary == nil {
		return nil
	}
	proxies := f.GetProxies(false)
	if len(proxies) <= 1 || f.hasLiveManualSelection(proxies) {
		return nil
	}
	now := time.Now()
	ignoreQuarantine := !f.breaker.anyNonQuarantinedAlive(proxies, f.testUrl, now)

	eligible := func(proxy C.Proxy) bool {
		if proxy == nil || proxy == primary || proxy.Name() == primary.Name() {
			return false
		}
		if !proxy.AliveForTestUrl(f.testUrl) {
			return false
		}
		if requireUDP && !proxySupportsUDP(proxy) {
			return false
		}
		if !requireUDP && !supportsSafeDialRetry(proxy) {
			return false
		}
		return true
	}

	// Tier 0: clean alive (neither penalized nor quarantined)
	for _, proxy := range proxies {
		if !eligible(proxy) {
			continue
		}
		penalized, quarantined := f.breaker.stateFor(proxy, f.testUrl, now)
		if !penalized && !quarantined {
			return proxy
		}
	}
	// Tier 1: non-quarantined alive (1-strike penalty only)
	for _, proxy := range proxies {
		if !eligible(proxy) {
			continue
		}
		_, quarantined := f.breaker.stateFor(proxy, f.testUrl, now)
		if !quarantined {
			return proxy
		}
	}
	// Tier 2: Fail-Open when all alive candidates are soft-quarantined
	if ignoreQuarantine {
		for _, proxy := range proxies {
			if eligible(proxy) {
				return proxy
			}
		}
	}
	return nil
}

// DialContext implements C.ProxyAdapter
func (f *Fallback) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	proxy := f.findAliveProxy(true)
	if f.automaticSelection.hasActiveRetryLease() {
		c, err, proxy := f.automaticSelection.dialWithRecovery(ctx, metadata, proxy, func() []C.Proxy { return f.GetProxies(false) }, f.testUrl)
		if err == nil {
			c.AppendToChains(f)
		} else if !errors.Is(err, errRecoveryInterrupted) {
			f.onDialFailed(proxyAdapterType(proxy), err, f.healthCheck)
		}

		if N.NeedHandshake(c) {
			hooks := f.dialHooks()
			c = callback.NewHandshakeCallBackConn(c, func(err error) {
				if err == nil || isHY2RemoteTargetError(err) {
					f.breaker.recordSuccess(proxy)
					f.onDialSuccess()
				} else {
					hooks.onCandidateFailure(proxy, nil, err)
					f.onDialFailed(proxyAdapterType(proxy), err, f.healthCheck)
				}
			})
		}

		return c, err
	}

	secondary := f.pickSecondary(proxy, false)
	return dialStaggeredHedged(ctx, metadata, proxy, secondary, f.dialHooks())
}

// ListenPacketContext implements C.ProxyAdapter
func (f *Fallback) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := f.findAliveProxy(true)
	secondary := f.pickSecondary(proxy, true)
	return listenPacketFastFailover(ctx, metadata, proxy, secondary, f.dialHooks())
}

// SupportUDP implements C.ProxyAdapter
func (f *Fallback) SupportUDP() bool {
	if f.disableUDP {
		return false
	}

	proxy := f.findAliveProxy(false)
	if proxySupportsUDP(proxy) {
		return true
	}
	proxies := f.GetProxies(false)
	if f.hasLiveManualSelection(proxies) {
		return false
	}
	for _, candidate := range proxies {
		if candidate != nil && candidate.AliveForTestUrl(f.testUrl) && proxySupportsUDP(candidate) {
			return true
		}
	}
	return false
}

// IsL3Protocol implements C.ProxyAdapter
func (f *Fallback) IsL3Protocol(metadata *C.Metadata) bool {
	return f.findAliveProxy(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (f *Fallback) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range f.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           f.Type().String(),
		"now":            f.Now(),
		"all":            all,
		"testUrl":        f.testUrl,
		"expectedStatus": f.expectedStatus,
		"fixed":          f.automaticSelection.selectedName(),
		"hidden":         f.Hidden(),
		"icon":           f.Icon(),
		"emptyFallback":  f.EmptyFallback().Name(),
	})
}

// Unwrap implements C.ProxyAdapter
func (f *Fallback) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxy := f.findAliveProxy(touch)
	return proxy
}

func (f *Fallback) findAliveProxy(touch bool) C.Proxy {
	f.automaticSelection.mu.Lock()
	defer f.automaticSelection.mu.Unlock()
	proxies := f.GetProxies(touch)
	if f.selected != "" {
		for _, proxy := range proxies {
			if proxy.Name() == f.selected {
				if proxy.AliveForTestUrl(f.testUrl) {
					return proxy
				}
				break
			}
		}
		f.selected = ""
	}
	now := time.Now()
	ignoreQuarantine := !f.breaker.anyNonQuarantinedAlive(proxies, f.testUrl, now)
	if f.automaticSelection.active(now) {
		incumbent := f.automaticSelection.incumbent
		if incumbent == nil && proxies[0].AliveForTestUrl(f.testUrl) {
			penalized, quarantined := f.breaker.stateFor(proxies[0], f.testUrl, now)
			if !penalized && (!quarantined || ignoreQuarantine) {
				f.automaticSelection.incumbent = proxies[0]
				return proxies[0]
			}
		}
		if incumbent != nil && proxyPresent(proxies, incumbent) && incumbent.AliveForTestUrl(f.testUrl) {
			penalized, quarantined := f.breaker.stateFor(incumbent, f.testUrl, now)
			if !penalized && (!quarantined || ignoreQuarantine) {
				return incumbent
			}
		}
		if advised := f.automaticSelection.advised(proxies, f.testUrl); advised != nil {
			_, quarantined := f.breaker.stateFor(advised, f.testUrl, now)
			if !quarantined || ignoreQuarantine {
				f.automaticSelection.incumbent = advised
				return advised
			}
		}
	}
	// Tier 0: clean alive (neither penalized nor quarantined)
	for _, proxy := range proxies {
		if !proxy.AliveForTestUrl(f.testUrl) {
			continue
		}
		penalized, quarantined := f.breaker.stateFor(proxy, f.testUrl, now)
		if !penalized && !quarantined {
			f.automaticSelection.incumbent = proxy
			return proxy
		}
	}
	// Tier 1: 1-strike penalized alive (not quarantined)
	for _, proxy := range proxies {
		if !proxy.AliveForTestUrl(f.testUrl) {
			continue
		}
		_, quarantined := f.breaker.stateFor(proxy, f.testUrl, now)
		if !quarantined {
			f.automaticSelection.incumbent = proxy
			return proxy
		}
	}
	// Tier 2: Fail-Open when all alive members are soft-quarantined
	for _, proxy := range proxies {
		if proxy.AliveForTestUrl(f.testUrl) {
			f.automaticSelection.incumbent = proxy
			return proxy
		}
	}

	return proxies[0]
}

func (f *Fallback) Set(name string) error {
	var p C.Proxy
	for _, proxy := range f.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}

	if p == nil {
		return errors.New("proxy not exist")
	}

	f.automaticSelection.setSelected(name)
	if !p.AliveForTestUrl(f.testUrl) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(5000))
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](f.expectedStatus)
		_, _ = p.URLTest(ctx, f.testUrl, expectedStatus)
	}

	return nil
}

func (f *Fallback) ForceSet(name string) {
	f.automaticSelection.setSelected(name)
}

func (f *Fallback) Providers() []P.ProxyProvider {
	return f.providers
}

func (f *Fallback) Proxies() []C.Proxy {
	return f.GetProxies(false)
}

func (f *Fallback) TestURL() string        { return f.testUrl }
func (f *Fallback) ExpectedStatus() string { return f.expectedStatus }
func (f *Fallback) Fixed() string          { return f.automaticSelection.selectedName() }

func (f *Fallback) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	targetURL := url
	if f.testUrl != "" {
		targetURL = f.testUrl
	}
	if len(expectedStatus) == 0 && f.expectedStatus != "" {
		expectedStatus, _ = utils.NewUnsignedRanges[uint16](f.expectedStatus)
	}
	return f.GroupBase.URLTest(ctx, targetURL, expectedStatus)
}

func NewFallback(option GroupCommonOption, fallbackOption FallbackOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Fallback, error) {
	return &Fallback{
		automaticSelection: newAutomaticSelection(option.AdvisoryRetry),
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.Fallback,
			Hidden:         option.Hidden,
			Icon:           option.Icon,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			EmptyFallback:  emptyFallback,
			Providers:      providers,
		}),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
	}, nil
}
