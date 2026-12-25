package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

const defaultURLTestToleranceMS uint16 = 50

type URLTestOption struct {
	Tolerance uint16 `group:"tolerance,omitempty"`
}

type URLTest struct {
	*GroupBase
	automaticSelection
	testUrl        string
	expectedStatus string
	tolerance      uint16
	disableUDP     bool
	fastNode       C.Proxy
	fastSingle     *singledo.Single[C.Proxy]
}

func (u *URLTest) Now() string {
	return u.fast(false).Name()
}

func (u *URLTest) Set(name string) error {
	var p C.Proxy
	for _, proxy := range u.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}
	if p == nil {
		return errors.New("proxy not exist")
	}
	u.ForceSet(name)
	return nil
}

func (u *URLTest) ForceSet(name string) {
	u.automaticSelection.setSelected(name)
	u.fastSingle.Reset()
}

func (u *URLTest) dialHooks() groupDialHooks {
	return groupDialHooks{
		groupAdapter:   u,
		testURL:        u.testUrl,
		breaker:        &u.breaker,
		resetSelection: u.fastSingle.Reset,
		probeQuarantined: func(candidate C.Proxy) {
			u.probeQuarantinedCandidate(candidate, u.testUrl, u.expectedStatus, u.fastSingle.Reset)
		},
		onGroupFailed: func(tp C.AdapterType, err error) {
			u.onDialFailed(tp, err, u.healthCheck)
		},
		onGroupSucceeded: u.onDialSuccess,
	}
}

func (u *URLTest) RetireAdvisory() {
	u.automaticSelection.RetireAdvisory()
	u.cancelQuarantineProbes()
}

func (u *URLTest) hasLiveManualSelection(proxies []C.Proxy) bool {
	selected := u.automaticSelection.selectedName()
	if selected == "" {
		return false
	}
	for _, proxy := range proxies {
		if proxy.Name() == selected && proxy.AliveForTestUrl(u.testUrl) {
			return true
		}
	}
	return false
}

func (u *URLTest) pickSecondary(primary C.Proxy, requireUDP bool) C.Proxy {
	if primary == nil {
		return nil
	}
	proxies := u.GetProxies(false)
	if len(proxies) <= 1 || u.hasLiveManualSelection(proxies) {
		return nil
	}
	now := time.Now()
	ignoreQuarantine := !u.breaker.anyNonQuarantinedAlive(proxies, u.testUrl, now)
	var best C.Proxy
	bestDelay := uint32(urlTestDeadDelay)
	for _, proxy := range proxies {
		if proxy == nil || proxy == primary || proxy.Name() == primary.Name() {
			continue
		}
		if !proxy.AliveForTestUrl(u.testUrl) {
			continue
		}
		if requireUDP && !proxySupportsUDP(proxy) {
			continue
		}
		if !requireUDP && !supportsSafeDialRetry(proxy) {
			continue
		}
		delay := u.scoredDelay(proxy, now, ignoreQuarantine)
		if best == nil || delay < bestDelay {
			best = proxy
			bestDelay = delay
		}
	}
	return best
}

// DialContext implements C.ProxyAdapter
func (u *URLTest) DialContext(ctx context.Context, metadata *C.Metadata) (c C.Conn, err error) {
	proxy := u.fast(true)
	if u.automaticSelection.hasActiveRetryLease() {
		c, err, proxy = u.automaticSelection.dialWithRecovery(ctx, metadata, proxy, func() []C.Proxy { return u.GetProxies(false) }, u.testUrl)
		if err == nil {
			c.AppendToChains(u)
		} else if !errors.Is(err, errRecoveryInterrupted) {
			u.onDialFailed(proxyAdapterType(proxy), err, u.healthCheck)
		}

		if N.NeedHandshake(c) {
			hooks := u.dialHooks()
			c = callback.NewHandshakeCallBackConn(c, func(err error) {
				if err == nil || isHY2RemoteTargetError(err) {
					u.breaker.recordSuccess(proxy)
					u.onDialSuccess()
				} else {
					hooks.onCandidateFailure(proxy, nil, err)
					u.onDialFailed(proxyAdapterType(proxy), err, u.healthCheck)
				}
			})
		}
		return c, err
	}

	secondary := u.pickSecondary(proxy, false)
	return dialStaggeredHedged(ctx, metadata, proxy, secondary, u.dialHooks())
}

// ListenPacketContext implements C.ProxyAdapter
func (u *URLTest) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := u.fast(true)
	secondary := u.pickSecondary(proxy, true)
	return listenPacketFastFailover(ctx, metadata, proxy, secondary, u.dialHooks())
}

// Unwrap implements C.ProxyAdapter
func (u *URLTest) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	return u.fast(touch)
}

func (u *URLTest) healthCheck() {
	u.fastSingle.Reset()
	u.GroupBase.healthCheck()
	u.fastSingle.Reset()
}

const (
	urlTestFailPenaltyMS uint32 = 180
	urlTestHistoryWindow        = 4
	// urlTestHysteria2BiasMS penalizes a probed Hysteria2 sample. Its UDP
	// 0/1-RTT generate_204 RTT reads lower than relay success, so close samples
	// prefer other transports. 40ms still leaves a clearly faster HY2 selected.
	urlTestHysteria2BiasMS      uint32 = 40
	urlTestMaxMeasuredDelay     uint32 = 0xfffe
	urlTestUntestedDelay        uint32 = 0xffff
	urlTestQuarantinedDelayBase uint32 = 0x100000
	urlTestDeadDelay            uint32 = 0x7fffffff
)

type testUrlDelayHistoryProvider interface {
	DelayHistoryForTestUrl(url string) []C.DelayHistory
}

func (u *URLTest) effectiveDelay(proxy C.Proxy) uint32 {
	if proxy == nil || !proxy.AliveForTestUrl(u.testUrl) {
		return urlTestDeadDelay
	}
	latest := proxy.LastDelayForTestUrl(u.testUrl)
	if latest == 0 || latest == 0xffff {
		return urlTestUntestedDelay
	}

	var recentFailCount uint32
	minDelay := latest
	maxDelay := latest
	// Real probes commit delay history with LastDelay. A Hysteria2 type label
	// with no history is not a completed sample and keeps its raw RTT.
	sawProbeHistory := false

	if hp, ok := proxy.(testUrlDelayHistoryProvider); ok {
		history := hp.DelayHistoryForTestUrl(u.testUrl)
		if len(history) > urlTestHistoryWindow {
			history = history[len(history)-urlTestHistoryWindow:]
		}
		if len(history) > 0 {
			sawProbeHistory = true
			haveSample := false
			for _, entry := range history {
				if entry.Delay == 0 || entry.Delay == 0xffff {
					recentFailCount++
					continue
				}
				if !haveSample {
					minDelay = entry.Delay
					maxDelay = entry.Delay
					haveSample = true
					continue
				}
				if entry.Delay < minDelay {
					minDelay = entry.Delay
				}
				if entry.Delay > maxDelay {
					maxDelay = entry.Delay
				}
			}
		}
	}

	effective := uint32(latest) + recentFailCount*urlTestFailPenaltyMS + uint32(maxDelay-minDelay)/2
	if sawProbeHistory && proxyAdapterType(proxy) == C.Hysteria2 && effective <= urlTestMaxMeasuredDelay-urlTestHysteria2BiasMS {
		effective += urlTestHysteria2BiasMS
	}
	if effective > urlTestMaxMeasuredDelay {
		return urlTestMaxMeasuredDelay
	}
	return effective
}

func (u *URLTest) scoredDelay(proxy C.Proxy, now time.Time, ignoreQuarantine bool) uint32 {
	base := u.effectiveDelay(proxy)
	if base >= urlTestDeadDelay {
		return urlTestDeadDelay
	}
	penalized, quarantined := u.breaker.stateFor(proxy, u.testUrl, now)
	if quarantined && !ignoreQuarantine {
		return urlTestQuarantinedDelayBase + base
	}
	if penalized {
		if base < urlTestUntestedDelay {
			return min(urlTestUntestedDelay-1, base+softBreakerSingleFailPenaltyMS)
		}
		return base + softBreakerSingleFailPenaltyMS
	}
	return base
}

func (u *URLTest) fast(touch bool) C.Proxy {
	elm, _, shared := u.fastSingle.Do(func() (C.Proxy, error) {
		u.automaticSelection.mu.Lock()
		defer u.automaticSelection.mu.Unlock()
		proxies := u.GetProxies(touch)
		if u.selected != "" {
			for _, proxy := range proxies {
				if !proxy.AliveForTestUrl(u.testUrl) {
					continue
				}
				if proxy.Name() == u.selected {
					u.fastNode = proxy
					return proxy, nil
				}
			}
		}

		now := time.Now()
		ignoreQuarantine := !u.breaker.anyNonQuarantinedAlive(proxies, u.testUrl, now)

		fastQuarantined := false
		if u.fastNode != nil && !ignoreQuarantine {
			_, fastQuarantined = u.breaker.stateFor(u.fastNode, u.testUrl, now)
		}
		if u.fastNode == nil || !proxyPresent(proxies, u.fastNode) || !u.fastNode.AliveForTestUrl(u.testUrl) || fastQuarantined {
			if advised := u.automaticSelection.advised(proxies, u.testUrl); advised != nil {
				_, advQuarantined := u.breaker.stateFor(advised, u.testUrl, now)
				if ignoreQuarantine || !advQuarantined {
					u.fastNode = advised
					return advised, nil
				}
			}
		}

		fast := proxies[0]
		minDelay := u.scoredDelay(fast, now, ignoreQuarantine)
		fastNotExist := u.fastNode == nil || u.fastNode.Name() != fast.Name()

		for _, proxy := range proxies[1:] {
			if u.fastNode != nil && proxy.Name() == u.fastNode.Name() {
				fastNotExist = false
			}

			if !proxy.AliveForTestUrl(u.testUrl) {
				continue
			}

			delay := u.scoredDelay(proxy, now, ignoreQuarantine)
			if delay < minDelay {
				fast = proxy
				minDelay = delay
			}

		}
		// tolerance
		if u.fastNode == nil || fastNotExist || !u.fastNode.AliveForTestUrl(u.testUrl) || u.scoredDelay(u.fastNode, now, ignoreQuarantine) > minDelay+uint32(u.tolerance) {
			u.fastNode = fast
		}
		return u.fastNode, nil
	})
	if shared && touch { // a shared fastSingle.Do() may cause providers untouched, so we touch them again
		u.Touch()
	}

	return elm
}

// SupportUDP implements C.ProxyAdapter
func (u *URLTest) SupportUDP() bool {
	if u.disableUDP {
		return false
	}
	if proxySupportsUDP(u.fast(false)) {
		return true
	}
	proxies := u.GetProxies(false)
	if u.hasLiveManualSelection(proxies) {
		return false
	}
	for _, proxy := range proxies {
		if proxy != nil && proxy.AliveForTestUrl(u.testUrl) && proxySupportsUDP(proxy) {
			return true
		}
	}
	return false
}

// IsL3Protocol implements C.ProxyAdapter
func (u *URLTest) IsL3Protocol(metadata *C.Metadata) bool {
	return u.fast(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (u *URLTest) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range u.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	return json.Marshal(map[string]any{
		"type":           u.Type().String(),
		"now":            u.Now(),
		"all":            all,
		"testUrl":        u.testUrl,
		"expectedStatus": u.expectedStatus,
		"fixed":          u.automaticSelection.selectedName(),
		"hidden":         u.Hidden(),
		"icon":           u.Icon(),
		"emptyFallback":  u.EmptyFallback().Name(),
	})
}

func (u *URLTest) Providers() []P.ProxyProvider {
	return u.providers
}

func (u *URLTest) Proxies() []C.Proxy {
	return u.GetProxies(false)
}

func (u *URLTest) TestURL() string        { return u.testUrl }
func (u *URLTest) ExpectedStatus() string { return u.expectedStatus }
func (u *URLTest) Fixed() string          { return u.automaticSelection.selectedName() }

func (u *URLTest) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	targetURL := url
	if u.testUrl != "" {
		targetURL = u.testUrl
	}
	if len(expectedStatus) == 0 && u.expectedStatus != "" {
		expectedStatus, _ = utils.NewUnsignedRanges[uint16](u.expectedStatus)
	}
	mp, err := u.GroupBase.URLTest(ctx, targetURL, expectedStatus)
	u.fastSingle.Reset()
	return mp, err
}

func NewURLTest(option GroupCommonOption, urlTestOption URLTestOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*URLTest, error) {
	if emptyFallback == nil {
		return nil, errors.New("empty fallback proxy not exist")
	}
	tolerance := urlTestOption.Tolerance
	if tolerance == 0 {
		tolerance = defaultURLTestToleranceMS
	}
	urlTest := &URLTest{
		automaticSelection: newAutomaticSelection(option.AdvisoryRetry),
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.URLTest,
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
		fastSingle:     singledo.NewSingle[C.Proxy](time.Second * 2),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
		tolerance:      tolerance,
	}

	return urlTest, nil
}
