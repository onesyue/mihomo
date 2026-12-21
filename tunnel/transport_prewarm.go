package tunnel

import (
	"context"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const (
	maxPreWarmActiveLeaves   = 3
	maxPreWarmUnwrapDepth    = 16
	preWarmTimeout           = 4 * time.Second
	preWarmActiveBurstWindow = 200 * time.Millisecond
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

func isPreWarmableLeaf(p C.Proxy) (C.TransportPrewarmer, bool) {
	if p == nil {
		return nil, false
	}
	switch p.Type() {
	case C.Direct, C.Reject, C.RejectDrop, C.Compatible, C.Pass, C.PassRule, C.Rematch, C.Dns,
		C.Relay, C.Selector, C.Fallback, C.URLTest, C.LoadBalance:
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

func unwrapPreWarmLeaf(p C.Proxy) (string, C.ProxyAdapter, C.TransportPrewarmer, bool) {
	current := p
	for range maxPreWarmUnwrapDepth {
		if current == nil {
			return "", nil, nil, false
		}
		next := current.Unwrap(nil, false)
		if next == nil {
			pw, ok := isPreWarmableLeaf(current)
			if !ok {
				return "", nil, nil, false
			}
			return current.Name(), current.Adapter(), pw, true
		}
		current = next
	}
	return "", nil, nil, false
}

type preWarmTarget struct {
	name      string
	prewarmer C.TransportPrewarmer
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
		name, adapter, pw, ok := unwrapPreWarmLeaf(p)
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
		targets = append(targets, preWarmTarget{name: name, prewarmer: pw})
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
	if baseCtx == nil || baseCtx.Err() != nil || target.prewarmer == nil {
		return
	}
	flightKey := target.name
	if flightKey != "" {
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
		ctx, cancel := context.WithTimeout(baseCtx, preWarmTimeout)
		defer cancel()
		if err := target.prewarmer.PreWarmTransport(ctx); err != nil {
			log.Debugln("[PreWarm] %s skipped/failed: %v", target.name, err)
		}
	}()
}

// PreWarmActiveOutbounds asynchronously pre-warms up to 3 unique active leaf
// outbounds when the tunnel is in Running state. Rapid bursts are coalesced.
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
