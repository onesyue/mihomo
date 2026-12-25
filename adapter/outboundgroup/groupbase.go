package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/exp/slices"
)

type GroupBase struct {
	*outbound.Base
	hidden            bool
	icon              string
	filterRegs        []*regexp2.Regexp
	excludeFilterRegs []*regexp2.Regexp
	excludeTypeArray  []string
	providers         []P.ProxyProvider
	failedTestMux     sync.Mutex
	failedTimes       atomic.Int64
	failedTime        time.Time
	failedTesting     atomic.Bool
	testTimeout       int
	maxFailedTimes    int
	emptyFallback     C.Proxy

	// for GetProxies
	getProxiesMutex  sync.Mutex
	providerVersions []uint32
	providerProxies  []C.Proxy

	breaker      passiveCircuitBreaker
	probeMu      sync.Mutex
	probeCtx     context.Context
	cancelProbes context.CancelFunc
	probeWG      sync.WaitGroup
	probesClosed bool
}

type GroupBaseOption struct {
	Name           string
	Type           C.AdapterType
	Hidden         bool
	Icon           string
	Filter         string
	ExcludeFilter  string
	ExcludeType    string
	TestTimeout    int
	MaxFailedTimes int
	EmptyFallback  C.Proxy
	Providers      []P.ProxyProvider
}

func NewGroupBase(opt GroupBaseOption) *GroupBase {
	var excludeTypeArray []string
	if opt.ExcludeType != "" {
		excludeTypeArray = strings.Split(opt.ExcludeType, "|")
	}

	var excludeFilterRegs []*regexp2.Regexp
	if opt.ExcludeFilter != "" {
		for _, excludeFilter := range strings.Split(opt.ExcludeFilter, "`") {
			excludeFilterReg := regexp2.MustCompile(excludeFilter, regexp2.None)
			excludeFilterRegs = append(excludeFilterRegs, excludeFilterReg)
		}
	}

	var filterRegs []*regexp2.Regexp
	if opt.Filter != "" {
		for _, filter := range strings.Split(opt.Filter, "`") {
			filterReg := regexp2.MustCompile(filter, regexp2.None)
			filterRegs = append(filterRegs, filterReg)
		}
	}

	probeCtx, cancelProbes := context.WithCancel(context.Background())
	gb := &GroupBase{
		Base:              outbound.NewBase(outbound.BaseOption{Name: opt.Name, Type: opt.Type}),
		hidden:            opt.Hidden,
		icon:              opt.Icon,
		filterRegs:        filterRegs,
		excludeFilterRegs: excludeFilterRegs,
		excludeTypeArray:  excludeTypeArray,
		providers:         opt.Providers,
		failedTesting:     atomic.NewBool(false),
		testTimeout:       opt.TestTimeout,
		maxFailedTimes:    opt.MaxFailedTimes,
		emptyFallback:     opt.EmptyFallback,
		probeCtx:          probeCtx,
		cancelProbes:      cancelProbes,
	}

	if gb.testTimeout == 0 {
		gb.testTimeout = 5000
	}
	if gb.maxFailedTimes == 0 {
		gb.maxFailedTimes = 5
	}

	return gb
}

func (gb *GroupBase) Hidden() bool {
	return gb.hidden
}

func (gb *GroupBase) Icon() string {
	return gb.icon
}

func (gb *GroupBase) EmptyFallback() C.Proxy {
	return gb.emptyFallback
}

func (gb *GroupBase) Touch() {
	for _, pd := range gb.providers {
		pd.Touch()
	}
}

func (gb *GroupBase) GetProxies(touch bool) []C.Proxy {
	providerVersions := make([]uint32, len(gb.providers))
	for i, pd := range gb.providers {
		if touch { // touch first
			pd.Touch()
		}
		providerVersions[i] = pd.Version()
	}

	// thread safe
	gb.getProxiesMutex.Lock()
	defer gb.getProxiesMutex.Unlock()

	// return the cached proxies if version not changed
	if slices.Equal(providerVersions, gb.providerVersions) {
		return gb.providerProxies
	}

	var proxies []C.Proxy
	if len(gb.filterRegs) == 0 {
		for _, pd := range gb.providers {
			proxies = append(proxies, pd.Proxies()...)
		}
	} else {
		for _, pd := range gb.providers {
			if pd.VehicleType() == P.Compatible { // compatible provider unneeded filter
				proxies = append(proxies, pd.Proxies()...)
				continue
			}

			var newProxies []C.Proxy
			proxiesSet := map[string]struct{}{}
			for _, filterReg := range gb.filterRegs {
				for _, p := range pd.Proxies() {
					name := p.Name()
					if mat, _ := filterReg.MatchString(name); mat {
						if _, ok := proxiesSet[name]; !ok {
							proxiesSet[name] = struct{}{}
							newProxies = append(newProxies, p)
						}
					}
				}
			}
			proxies = append(proxies, newProxies...)
		}
	}

	// Multiple filers means that proxies are sorted in the order in which the filers appear.
	// Although the filter has been performed once in the previous process,
	// when there are multiple providers, the array needs to be reordered as a whole.
	if len(gb.providers) > 1 && len(gb.filterRegs) > 1 {
		var newProxies []C.Proxy
		proxiesSet := map[string]struct{}{}
		for _, filterReg := range gb.filterRegs {
			for _, p := range proxies {
				name := p.Name()
				if mat, _ := filterReg.MatchString(name); mat {
					if _, ok := proxiesSet[name]; !ok {
						proxiesSet[name] = struct{}{}
						newProxies = append(newProxies, p)
					}
				}
			}
		}
		for _, p := range proxies { // add not matched proxies at the end
			name := p.Name()
			if _, ok := proxiesSet[name]; !ok {
				proxiesSet[name] = struct{}{}
				newProxies = append(newProxies, p)
			}
		}
		proxies = newProxies
	}

	if len(gb.excludeFilterRegs) > 0 {
		var newProxies []C.Proxy
	LOOP1:
		for _, p := range proxies {
			name := p.Name()
			for _, excludeFilterReg := range gb.excludeFilterRegs {
				if mat, _ := excludeFilterReg.MatchString(name); mat {
					continue LOOP1
				}
			}
			newProxies = append(newProxies, p)
		}
		proxies = newProxies
	}

	if gb.excludeTypeArray != nil {
		var newProxies []C.Proxy
	LOOP2:
		for _, p := range proxies {
			mType := p.Type().String()
			for _, excludeType := range gb.excludeTypeArray {
				if strings.EqualFold(mType, excludeType) {
					continue LOOP2
				}
			}
			newProxies = append(newProxies, p)
		}
		proxies = newProxies
	}

	if len(proxies) == 0 {
		return []C.Proxy{gb.EmptyFallback()}
	}

	// only cache when proxies not empty
	gb.providerVersions = providerVersions
	gb.providerProxies = proxies

	return proxies
}

func (gb *GroupBase) URLTest(ctx context.Context, url string, expectedStatus utils.IntRanges[uint16]) (map[string]uint16, error) {
	var wg sync.WaitGroup
	var lock sync.Mutex
	mp := map[string]uint16{}
	proxies := gb.GetProxies(false)
	for _, proxy := range proxies {
		proxy := proxy
		wg.Add(1)
		go func() {
			delay, err := proxy.URLTest(ctx, url, expectedStatus)
			if err == nil {
				gb.breaker.recordSuccess(proxy)
				lock.Lock()
				mp[proxy.Name()] = delay
				lock.Unlock()
			}

			wg.Done()
		}()
	}
	wg.Wait()

	if len(mp) == 0 {
		return mp, fmt.Errorf("get delay: all proxies timeout")
	} else {
		return mp, nil
	}
}

func (gb *GroupBase) failedWindow() time.Duration {
	return max(30*time.Second, time.Duration(gb.testTimeout)*6*time.Millisecond)
}

func (gb *GroupBase) onDialFailed(adapterType C.AdapterType, err error, fn func()) {
	if adapterType == C.Direct || adapterType == C.Compatible || adapterType == C.Reject || adapterType == C.Pass || adapterType == C.RejectDrop {
		return
	}

	if errors.Is(err, C.ErrNotSupport) {
		return
	}

	if isHY2RemoteTargetError(err) {
		gb.onDialSuccess()
		return
	}

	go func() {
		if strings.Contains(err.Error(), "connection refused") {
			fn()
			return
		}

		gb.failedTestMux.Lock()
		defer gb.failedTestMux.Unlock()

		now := time.Now()
		failures := gb.failedTimes.Add(1)
		if failures == 1 {
			log.Debugln("ProxyGroup: %s first failed", gb.Name())
			gb.failedTime = now
		} else if time.Since(gb.failedTime) > gb.failedWindow() {
			log.Debugln("ProxyGroup: %s failure window expired, restarting failed count at 1", gb.Name())
			gb.failedTimes.Store(1)
			gb.failedTime = now
			failures = 1
		} else {
			log.Debugln("ProxyGroup: %s failed count: %d", gb.Name(), failures)
		}

		if failures >= int64(gb.maxFailedTimes) {
			log.Warnln("because %s failed multiple times, activate health check", gb.Name())
			fn()
		}
	}()
}

func (gb *GroupBase) healthCheck() {
	if !gb.failedTesting.CompareAndSwap(false, true) {
		return
	}
	wg := sync.WaitGroup{}
	for _, proxyProvider := range gb.providers {
		wg.Add(1)
		proxyProvider := proxyProvider
		go func() {
			defer wg.Done()
			proxyProvider.HealthCheck()
		}()
	}

	wg.Wait()
	gb.failedTimes.Store(0)
	gb.failedTesting.Store(false)
}

func (gb *GroupBase) onDialSuccess() {
	if !gb.failedTesting.Load() {
		gb.failedTimes.Store(0)
	}
}

func (gb *GroupBase) cancelQuarantineProbes() {
	if gb == nil {
		return
	}
	gb.probeMu.Lock()
	gb.probesClosed = true
	cancel := gb.cancelProbes
	gb.probeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	gb.probeWG.Wait()
}

func (gb *GroupBase) Close() error {
	gb.cancelQuarantineProbes()
	return gb.Base.Close()
}

// probeQuarantinedCandidate triggers a bounded singleflight single-proxy async
// URLTest when candidate enters passive quarantine while at least one healthy
// non-quarantined peer remains available to carry group traffic. This flips a
// blackholed primary's AliveForTestUrl to false without waiting for the 180s
// periodic sweep or re-probing healthy peers.
func (gb *GroupBase) probeQuarantinedCandidate(candidate C.Proxy, testURL, expectedStatusStr string, onComplete func()) {
	if gb == nil || candidate == nil || testURL == "" {
		return
	}
	if isNonProxyAdapterType(proxyAdapterType(candidate)) || hasNilEmbeddedCProxy(candidate) {
		return
	}
	if !candidate.AliveForTestUrl(testURL) {
		return
	}
	proxies := gb.GetProxies(false)
	if len(proxies) <= 1 || !gb.breaker.anyNonQuarantinedAlive(proxies, testURL, time.Now()) {
		return
	}
	if !gb.breaker.tryAcquireProbe(candidate) {
		return
	}

	gb.probeMu.Lock()
	if gb.probesClosed || gb.probeCtx == nil || gb.probeCtx.Err() != nil {
		gb.probeMu.Unlock()
		gb.breaker.releaseProbe(candidate)
		return
	}
	baseCtx := gb.probeCtx
	gb.probeWG.Add(1)
	gb.probeMu.Unlock()

	timeout := maxQuarantineSingleProbeTimeout
	if gb.testTimeout > 0 {
		if configured := time.Duration(gb.testTimeout) * time.Millisecond; configured < timeout {
			timeout = configured
		}
	}
	var expectedStatus utils.IntRanges[uint16]
	if expectedStatusStr != "" {
		expectedStatus, _ = utils.NewUnsignedRanges[uint16](expectedStatusStr)
	}

	go func() {
		defer gb.probeWG.Done()
		defer gb.breaker.releaseProbe(candidate)
		defer func() {
			_ = recover()
		}()

		ctx, cancel := context.WithTimeout(baseCtx, timeout)
		defer cancel()

		delay, err := candidate.URLTest(ctx, testURL, expectedStatus)
		if baseCtx.Err() != nil {
			return
		}
		if err == nil && delay > 0 {
			gb.breaker.recordSuccess(candidate)
		}
		if onComplete != nil {
			onComplete()
		}
	}()
}
