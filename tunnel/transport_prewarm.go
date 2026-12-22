package tunnel

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const (
	maxPreWarmPrimaryLeaves      = 1
	maxPreWarmSecondaryDNSLeaves = 2
	maxPreWarmActiveLeaves       = maxPreWarmPrimaryLeaves + maxPreWarmSecondaryDNSLeaves
	maxPreWarmUnwrapDepth        = 16
	preWarmTimeout               = 4 * time.Second
	preWarmDNSTimeout            = 3 * time.Second
	preWarmActiveBurstWindow     = 200 * time.Millisecond
)

var (
	preWarmMu                 sync.Mutex
	preWarmCtx                context.Context
	preWarmCancel             context.CancelFunc
	preWarmInFlight           sync.Map // map[string]struct{}
	preWarmSem                = make(chan struct{}, 4)
	preWarmWG                 sync.WaitGroup
	lastActivePreWarmUnixNano atomic.Int64
)

// CancelPreWarm aborts any in-flight background outbound pre-warm tasks.
func CancelPreWarm() {
	preWarmMu.Lock()
	cancel := preWarmCancel
	preWarmCtx = nil
	preWarmCancel = nil
	lastActivePreWarmUnixNano.Store(0)
	preWarmMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func activePreWarmContext() context.Context {
	if Status() != Running {
		return nil
	}
	preWarmMu.Lock()
	defer preWarmMu.Unlock()
	if Status() != Running {
		return nil
	}
	if preWarmCtx == nil || preWarmCtx.Err() != nil {
		preWarmCtx, preWarmCancel = context.WithCancel(context.Background())
	}
	return preWarmCtx
}

func isOutboundLeafType(tp C.AdapterType) bool {
	switch tp {
	case C.Direct, C.Reject, C.RejectDrop, C.Compatible, C.Pass, C.PassRule, C.Rematch, C.Dns,
		C.Relay, C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
		return false
	default:
		return true
	}
}

func isPreWarmableLeaf(p C.Proxy) (C.TransportPrewarmer, bool) {
	if p == nil || !isOutboundLeafType(p.Type()) {
		return nil, false
	}
	adapter := p.Adapter()
	if adapter != nil {
		if probe, ok := adapter.(interface{ SupportsTransportPreWarm() bool }); ok {
			if !probe.SupportsTransportPreWarm() {
				return nil, false
			}
		}
		if pw, ok := adapter.(C.TransportPrewarmer); ok {
			return pw, true
		}
		return nil, false
	}
	pw, ok := p.(C.TransportPrewarmer)
	return pw, ok
}

func extractProxyServerDomainHost(p C.Proxy) string {
	if p == nil || p.ProxyInfo().DialerProxy != "" {
		return ""
	}
	rawAddr := strings.TrimSpace(p.Addr())
	if rawAddr == "" {
		return ""
	}
	host := rawAddr
	if h, _, err := net.SplitHostPort(rawAddr); err == nil {
		host = h
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

func preResolveProxyServerHost(ctx context.Context, host string) error {
	if host == "" || resolver.ProxyServerHostResolver == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dnsCtx, cancel := context.WithTimeout(ctx, preWarmDNSTimeout)
	defer cancel()
	_, err := resolver.LookupIPWithResolver(dnsCtx, host, resolver.ProxyServerHostResolver)
	return err
}

func unwrapActiveOutboundLeaf(p C.Proxy) (string, C.ProxyAdapter, C.TransportPrewarmer, string, bool) {
	current := p
	for range maxPreWarmUnwrapDepth {
		if current == nil {
			return "", nil, nil, "", false
		}
		next := current.Unwrap(nil, false)
		if next == nil {
			if !isOutboundLeafType(current.Type()) {
				return "", nil, nil, "", false
			}
			pw, _ := isPreWarmableLeaf(current)
			host := extractProxyServerDomainHost(current)
			return current.Name(), current.Adapter(), pw, host, true
		}
		current = next
	}
	return "", nil, nil, "", false
}

func unwrapPreWarmLeaf(p C.Proxy) (string, C.ProxyAdapter, C.TransportPrewarmer, bool) {
	name, adapter, pw, _, ok := unwrapActiveOutboundLeaf(p)
	if !ok || pw == nil {
		return "", nil, nil, false
	}
	return name, adapter, pw, true
}

type preWarmTarget struct {
	name       string
	prewarmer  C.TransportPrewarmer
	serverHost string
	dnsOnly    bool
}

func collectActivePreWarmTargets() []preWarmTarget {
	configMux.RLock()
	currentMode := Mode()
	if currentMode == Direct || len(proxies) == 0 {
		configMux.RUnlock()
		return nil
	}
	proxiesSnap := make(map[string]C.Proxy, len(proxies))
	for k, v := range proxies {
		if v != nil {
			proxiesSnap[k] = v
		}
	}
	prependSnap := append([]C.Rule(nil), prependRules...)
	rulesSnap := append([]C.Rule(nil), rules...)
	configMux.RUnlock()

	targets := make([]preWarmTarget, 0, maxPreWarmActiveLeaves)
	seenNames := make(map[string]struct{}, maxPreWarmActiveLeaves)
	seenAdapters := make(map[C.ProxyAdapter]struct{}, maxPreWarmActiveLeaves)

	tryAdd := func(p C.Proxy) {
		if len(targets) >= maxPreWarmActiveLeaves || p == nil {
			return
		}
		name, adapter, pw, host, ok := unwrapActiveOutboundLeaf(p)
		if !ok {
			return
		}
		if name != "" {
			if _, exists := seenNames[name]; exists {
				return
			}
		}
		if adapter != nil && reflect.TypeOf(adapter).Comparable() {
			if _, exists := seenAdapters[adapter]; exists {
				return
			}
			seenAdapters[adapter] = struct{}{}
		}
		if name != "" {
			seenNames[name] = struct{}{}
		}
		dnsOnly := len(targets) >= maxPreWarmPrimaryLeaves
		targets = append(targets, preWarmTarget{
			name:       name,
			prewarmer:  pw,
			serverHost: host,
			dnsOnly:    dnsOnly,
		})
	}

	if currentMode == Global {
		tryAdd(proxiesSnap["GLOBAL"])
		return targets
	}

	// Rule mode: prioritize tail MATCH rule(s) first so the primary default
	// proxy group always claims slot #1, then scan active rules, then top-level
	// groups in deterministic name order.
	for i := len(rulesSnap) - 1; i >= 0 && len(targets) < maxPreWarmActiveLeaves; i-- {
		r := rulesSnap[i]
		if r != nil && r.RuleType() == C.MATCH {
			tryAdd(proxiesSnap[r.Adapter()])
		}
	}
	for _, r := range prependSnap {
		if len(targets) >= maxPreWarmActiveLeaves {
			break
		}
		if r != nil {
			tryAdd(proxiesSnap[r.Adapter()])
		}
	}
	for _, r := range rulesSnap {
		if len(targets) >= maxPreWarmActiveLeaves {
			break
		}
		if r != nil {
			tryAdd(proxiesSnap[r.Adapter()])
		}
	}
	if len(targets) < maxPreWarmActiveLeaves {
		groupNames := make([]string, 0, len(proxiesSnap))
		for name, p := range proxiesSnap {
			if name == "GLOBAL" {
				continue
			}
			switch p.Type() {
			case C.Selector, C.URLTest, C.Fallback:
				groupNames = append(groupNames, name)
			}
		}
		sort.Strings(groupNames)
		for _, name := range groupNames {
			if len(targets) >= maxPreWarmActiveLeaves {
				break
			}
			tryAdd(proxiesSnap[name])
		}
	}
	if len(targets) == 0 {
		tryAdd(proxiesSnap["GLOBAL"])
	}
	return targets
}

func schedulePreWarmTarget(baseCtx context.Context, target preWarmTarget) {
	if baseCtx == nil || baseCtx.Err() != nil {
		return
	}
	if target.dnsOnly {
		if target.serverHost == "" || resolver.ProxyServerHostResolver == nil {
			return
		}
	} else if target.prewarmer == nil && (target.serverHost == "" || resolver.ProxyServerHostResolver == nil) {
		return
	}

	flightKey := ""
	if target.name != "" {
		if target.dnsOnly {
			flightKey = "dns:" + target.name
		} else {
			flightKey = "full:" + target.name
		}
		if _, loaded := preWarmInFlight.LoadOrStore(flightKey, struct{}{}); loaded {
			return
		}
	}
	select {
	case preWarmSem <- struct{}{}:
	default:
		if flightKey != "" {
			preWarmInFlight.Delete(flightKey)
		}
		return
	}

	preWarmWG.Add(1)
	go func() {
		defer preWarmWG.Done()
		defer func() { <-preWarmSem }()
		if flightKey != "" {
			defer preWarmInFlight.Delete(flightKey)
		}
		if baseCtx.Err() != nil || Status() != Running {
			return
		}
		if target.dnsOnly || target.prewarmer == nil {
			if err := preResolveProxyServerHost(baseCtx, target.serverHost); err != nil {
				log.Debugln("[PreWarm] DNS %s (%s) skipped/failed: %v", target.name, target.serverHost, err)
			}
			return
		}
		ctx, cancel := context.WithTimeout(baseCtx, preWarmTimeout)
		defer cancel()
		if err := target.prewarmer.PreWarmTransport(ctx); err != nil {
			log.Debugln("[PreWarm] %s skipped/failed: %v", target.name, err)
		}
	}()
}

// PreWarmActiveOutbounds asynchronously performs full PreWarmTransport on ONLY
// the 1 primary active outbound leaf (MATCH / top selector) and pre-resolves
// proxy server hostname DNS (without opening idle QUIC sessions) for up to 2
// secondary rule-group leaves when the tunnel is in Running state.
func PreWarmActiveOutbounds() {
	baseCtx := activePreWarmContext()
	if baseCtx == nil {
		return
	}
	nowNano := time.Now().UnixNano()
	windowNano := preWarmActiveBurstWindow.Nanoseconds()
	for {
		prev := lastActivePreWarmUnixNano.Load()
		if prev > 0 && nowNano-prev < windowNano {
			return
		}
		if lastActivePreWarmUnixNano.CompareAndSwap(prev, nowNano) {
			break
		}
	}
	for _, target := range collectActivePreWarmTargets() {
		schedulePreWarmTarget(baseCtx, target)
	}
}

// PreWarmProxy asynchronously unwraps p to its currently selected leaf outbound
// and pre-warms its transport when the tunnel is in Running state.
func PreWarmProxy(p C.Proxy) {
	if p == nil {
		return
	}
	baseCtx := activePreWarmContext()
	if baseCtx == nil {
		return
	}
	name, _, pw, ok := unwrapPreWarmLeaf(p)
	if !ok {
		return
	}
	schedulePreWarmTarget(baseCtx, preWarmTarget{name: name, prewarmer: pw})
}
