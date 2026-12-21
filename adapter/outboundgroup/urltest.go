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

// DialContext implements C.ProxyAdapter
func (u *URLTest) DialContext(ctx context.Context, metadata *C.Metadata) (c C.Conn, err error) {
	proxy := u.fast(true)
	c, err, proxy = u.automaticSelection.dialWithRecovery(ctx, metadata, proxy, func() []C.Proxy { return u.GetProxies(false) }, u.testUrl)
	if err == nil {
		c.AppendToChains(u)
	} else if !errors.Is(err, errRecoveryInterrupted) {
		u.onDialFailed(proxy.Type(), err, u.healthCheck)
	}

	if N.NeedHandshake(c) {
		c = callback.NewHandshakeCallBackConn(c, func(err error) {
			if err == nil {
				u.onDialSuccess()
			} else {
				u.onDialFailed(proxy.Type(), err, u.healthCheck)
			}
		})
	}

	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (u *URLTest) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy := u.fast(true)
	pc, err := proxy.ListenPacketContext(ctx, metadata)
	if err == nil {
		pc.AppendToChains(u)
	} else {
		u.onDialFailed(proxy.Type(), err, u.healthCheck)
	}

	return pc, err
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
	urlTestFailPenaltyMS    uint32 = 180
	urlTestHistoryWindow           = 4
	urlTestMaxMeasuredDelay uint32 = 0xfffe
	urlTestUntestedDelay    uint32 = 0xffff
	urlTestDeadDelay        uint32 = 0x7fffffff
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

	if hp, ok := proxy.(testUrlDelayHistoryProvider); ok {
		history := hp.DelayHistoryForTestUrl(u.testUrl)
		if len(history) > urlTestHistoryWindow {
			history = history[len(history)-urlTestHistoryWindow:]
		}
		if len(history) > 0 {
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
	if effective > urlTestMaxMeasuredDelay {
		return urlTestMaxMeasuredDelay
	}
	return effective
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

		if u.fastNode == nil || !proxyPresent(proxies, u.fastNode) || !u.fastNode.AliveForTestUrl(u.testUrl) {
			if advised := u.automaticSelection.advised(proxies, u.testUrl); advised != nil {
				u.fastNode = advised
				return advised, nil
			}
		}

		fast := proxies[0]
		minDelay := u.effectiveDelay(fast)
		fastNotExist := u.fastNode == nil || u.fastNode.Name() != fast.Name()

		for _, proxy := range proxies[1:] {
			if u.fastNode != nil && proxy.Name() == u.fastNode.Name() {
				fastNotExist = false
			}

			if !proxy.AliveForTestUrl(u.testUrl) {
				continue
			}

			delay := u.effectiveDelay(proxy)
			if delay < minDelay {
				fast = proxy
				minDelay = delay
			}

		}
		// tolerance
		if u.fastNode == nil || fastNotExist || !u.fastNode.AliveForTestUrl(u.testUrl) || u.effectiveDelay(u.fastNode) > minDelay+uint32(u.tolerance) {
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
	return u.fast(false).SupportUDP()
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
		fastSingle:     singledo.NewSingle[C.Proxy](time.Second * 10),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
		tolerance:      urlTestOption.Tolerance,
	}

	return urlTest, nil
}
