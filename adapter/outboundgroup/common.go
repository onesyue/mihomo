package outboundgroup

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/callback"
	"github.com/metacubex/mihomo/common/dialattempt"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

const (
	hedgeMinDelay      = 1200 * time.Millisecond
	hedgeMaxDelay      = 2400 * time.Millisecond
	hedgeDefaultDelay  = 1500 * time.Millisecond
	hedgeRTTMultiplier = 4

	softBreakerSingleFailPenaltyMS uint32 = 600
	softBreakerPenaltyTTL                 = 8 * time.Second
	softBreakerQuarantineThreshold        = 2
	softBreakerQuarantineTTL              = 20 * time.Second
	softBreakerFailureWindow              = 30 * time.Second

	udpFastFailoverMaxPrimaryWait = 2500 * time.Millisecond
	udpFastFailoverMinSplitBudget = 800 * time.Millisecond
)

// GroupFastFailovers returns the cumulative lock-free count of automatic
// group staggered hedged wins and fast TCP/UDP dial failovers.
func GroupFastFailovers() uint64 {
	return statistic.GroupFastFailovers()
}

func adaptiveHedgeDelay(rttMS uint16) time.Duration {
	if rttMS == 0 || rttMS == 0xffff {
		return hedgeDefaultDelay
	}
	d := hedgeRTTMultiplier * time.Duration(rttMS) * time.Millisecond
	if d < hedgeMinDelay {
		return hedgeMinDelay
	}
	if d > hedgeMaxDelay {
		return hedgeMaxDelay
	}
	return d
}

// isHY2RemoteTargetError reports whether err is an authenticated Hysteria
// TCPResponse target-dial error ("remote error: <target failure>") delivered by
// the proxy server over a live QUIC session. Go TLS alert OpErrors
// ("remote error: tls: ...") are excluded because they represent proxy-tunnel
// TLS handshake failures rather than target-side refusals.
func isHY2RemoteTargetError(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" {
		return false
	}
	msg := err.Error()
	const prefix = "remote error:"
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return false
	}
	rest := strings.TrimSpace(msg[idx+len(prefix):])
	return !strings.HasPrefix(rest, "tls:")
}

func isLocalAbortError(callerCtx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if isHY2RemoteTargetError(err) || errors.Is(err, net.ErrClosed) {
		return true
	}
	return callerCtx != nil && errors.Is(callerCtx.Err(), context.Canceled) && errors.Is(err, context.Canceled)
}

func supportsSafeDialRetry(proxy C.Proxy) bool {
	if proxy == nil {
		return false
	}
	if r, ok := proxy.(C.SafeDialRetryer); ok {
		return r.SupportsSafeDialRetry()
	}
	return adapterSafeDialRetryFallback(proxy)
}

func adapterSafeDialRetryFallback(proxy C.Proxy) (safe bool) {
	defer func() {
		if recover() != nil {
			safe = false
		}
	}()
	adapter := proxy.Adapter()
	if adapter == nil {
		return false
	}
	r, ok := adapter.(C.SafeDialRetryer)
	return ok && r.SupportsSafeDialRetry()
}

func proxyAdapterType(proxy C.Proxy) (tp C.AdapterType) {
	if proxy == nil {
		return C.AdapterType(-1)
	}
	defer func() {
		if recover() != nil {
			tp = C.AdapterType(-1)
		}
	}()
	return proxy.Type()
}

func proxySupportsUDP(proxy C.Proxy) (supported bool) {
	if proxy == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			supported = true
		}
	}()
	return proxy.SupportUDP()
}

func isNonProxyAdapterType(adapterType C.AdapterType) bool {
	return adapterType == C.Direct ||
		adapterType == C.Compatible ||
		adapterType == C.Reject ||
		adapterType == C.Pass ||
		adapterType == C.RejectDrop
}

type breakerEntry struct {
	consecutiveFailures int
	lastFailAt          time.Time
	penaltyUntil        time.Time
	quarantineUntil     time.Time
}

type passiveCircuitBreaker struct {
	mu             sync.RWMutex
	entries        map[string]breakerEntry
	inFlightHedges sync.Map // map[string]*atomic.Bool keyed by primary proxy name
}

func (b *passiveCircuitBreaker) tryAcquireHedge(primary C.Proxy) bool {
	if b == nil || primary == nil {
		return true
	}
	name := primary.Name()
	if name == "" {
		return true
	}
	val, _ := b.inFlightHedges.LoadOrStore(name, &atomic.Bool{})
	return val.(*atomic.Bool).CompareAndSwap(false, true)
}

func (b *passiveCircuitBreaker) releaseHedge(primary C.Proxy) {
	if b == nil || primary == nil {
		return
	}
	name := primary.Name()
	if name == "" {
		return
	}
	if val, ok := b.inFlightHedges.Load(name); ok {
		val.(*atomic.Bool).Store(false)
	}
}

func (b *passiveCircuitBreaker) recordSuccess(proxy C.Proxy) {
	if b == nil || proxy == nil {
		return
	}
	b.recordSuccessByName(proxy.Name())
}

func (b *passiveCircuitBreaker) recordSuccessByName(name string) {
	if b == nil || name == "" {
		return
	}
	b.mu.RLock()
	_, exists := b.entries[name]
	b.mu.RUnlock()
	if !exists {
		return
	}
	b.mu.Lock()
	delete(b.entries, name)
	b.mu.Unlock()
}

func (b *passiveCircuitBreaker) recordFailure(proxy C.Proxy, callerCtx context.Context, err error, now time.Time) bool {
	if b == nil || proxy == nil || err == nil {
		return false
	}
	if errors.Is(err, C.ErrNotSupport) || errors.Is(err, errRecoveryInterrupted) {
		return false
	}
	if isNonProxyAdapterType(proxyAdapterType(proxy)) {
		return false
	}
	if isLocalAbortError(callerCtx, err) {
		return false
	}

	name := proxy.Name()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[string]breakerEntry)
	}
	e := b.entries[name]
	if !e.lastFailAt.IsZero() &&
		now.Sub(e.lastFailAt) > softBreakerFailureWindow &&
		!now.Before(e.penaltyUntil) &&
		!now.Before(e.quarantineUntil) {
		e.consecutiveFailures = 0
	}
	e.consecutiveFailures++
	e.lastFailAt = now
	if e.consecutiveFailures >= softBreakerQuarantineThreshold {
		until := now.Add(softBreakerQuarantineTTL)
		e.quarantineUntil = until
		e.penaltyUntil = until
	} else {
		until := now.Add(softBreakerPenaltyTTL)
		if until.After(e.penaltyUntil) {
			e.penaltyUntil = until
		}
	}
	b.entries[name] = e
	return true
}

func (b *passiveCircuitBreaker) recordHedgeStall(proxy C.Proxy, now time.Time) bool {
	if b == nil || proxy == nil || isNonProxyAdapterType(proxyAdapterType(proxy)) {
		return false
	}
	name := proxy.Name()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = make(map[string]breakerEntry)
	}
	e := b.entries[name]
	until := now.Add(softBreakerPenaltyTTL)
	if until.After(e.penaltyUntil) {
		e.penaltyUntil = until
	}
	if e.lastFailAt.IsZero() {
		e.lastFailAt = now
	}
	b.entries[name] = e
	return true
}

func hasProbeSuccessAfter(proxy C.Proxy, testURL string, since time.Time) bool {
	if proxy == nil || since.IsZero() {
		return false
	}
	hp, ok := proxy.(testUrlDelayHistoryProvider)
	if !ok {
		return false
	}
	history := hp.DelayHistoryForTestUrl(testURL)
	if len(history) == 0 {
		return false
	}
	last := history[len(history)-1]
	return last.Delay > 0 && last.Delay < 0xffff && last.Time.After(since)
}

func (b *passiveCircuitBreaker) stateFor(proxy C.Proxy, testURL string, now time.Time) (penalized bool, quarantined bool) {
	if b == nil || proxy == nil {
		return false, false
	}
	name := proxy.Name()
	b.mu.RLock()
	e, ok := b.entries[name]
	b.mu.RUnlock()
	if !ok {
		return false, false
	}
	penalized = now.Before(e.penaltyUntil)
	quarantined = now.Before(e.quarantineUntil)
	if !penalized && !quarantined {
		return false, false
	}
	if hasProbeSuccessAfter(proxy, testURL, e.lastFailAt) {
		b.recordSuccessByName(name)
		return false, false
	}
	return penalized, quarantined
}

// anyNonQuarantinedAlive reports whether at least one alive candidate is
// outside passive soft quarantine. When false, callers MUST Fail-Open and
// ignore quarantine so all candidates remain eligible without deadlock.
func (b *passiveCircuitBreaker) anyNonQuarantinedAlive(proxies []C.Proxy, testURL string, now time.Time) bool {
	for _, p := range proxies {
		if p == nil || !p.AliveForTestUrl(testURL) {
			continue
		}
		if _, quarantined := b.stateFor(p, testURL, now); !quarantined {
			return true
		}
	}
	return false
}

type groupDialHooks struct {
	groupAdapter     C.ProxyAdapter
	testURL          string
	breaker          *passiveCircuitBreaker
	resetSelection   func()
	onGroupFailed    func(C.AdapterType, error)
	onGroupSucceeded func()
}

func (h groupDialHooks) finalizeConn(c C.Conn, chosen C.Proxy) C.Conn {
	c.AppendToChains(h.groupAdapter)
	if N.NeedHandshake(c) {
		return callback.NewHandshakeCallBackConn(c, func(err error) {
			if err == nil || isHY2RemoteTargetError(err) {
				h.breaker.recordSuccess(chosen)
				h.onGroupSucceeded()
			} else {
				if h.breaker.recordFailure(chosen, nil, err, time.Now()) && h.resetSelection != nil {
					h.resetSelection()
				}
				h.onGroupFailed(proxyAdapterType(chosen), err)
			}
		})
	}
	h.breaker.recordSuccess(chosen)
	h.onGroupSucceeded()
	return c
}

type hedgedDialOutcome struct {
	idx   int
	proxy C.Proxy
	conn  C.Conn
	err   error
}

func dialStaggeredHedged(
	ctx context.Context,
	metadata *C.Metadata,
	primary C.Proxy,
	secondary C.Proxy,
	hooks groupDialHooks,
) (C.Conn, error) {
	canSecondary := secondary != nil &&
		secondary != primary &&
		secondary.Name() != primary.Name() &&
		metadata != nil &&
		metadata.NetWork == C.TCP &&
		ctx.Err() == nil &&
		supportsSafeDialRetry(secondary)

	if !canSecondary {
		c, err := primary.DialContext(ctx, metadata)
		if err != nil {
			if hooks.breaker.recordFailure(primary, ctx, err, time.Now()) && hooks.resetSelection != nil {
				hooks.resetSelection()
			}
			hooks.onGroupFailed(proxyAdapterType(primary), err)
			return nil, err
		}
		return hooks.finalizeConn(c, primary), nil
	}

	// If primary does not support concurrent safe retry, dial primary alone
	// first and only fast-failover to secondary if primary proves failure before
	// sending application data.
	if !supportsSafeDialRetry(primary) {
		c1, err1 := primary.DialContext(ctx, metadata.Clone())
		if err1 == nil {
			return hooks.finalizeConn(c1, primary), nil
		}
		if c1 != nil {
			_ = c1.Close()
		}
		if hooks.breaker.recordFailure(primary, ctx, err1, time.Now()) && hooks.resetSelection != nil {
			hooks.resetSelection()
		}
		if ctx.Err() != nil || !dialattempt.ProvenBeforeApplicationData(err1) {
			hooks.onGroupFailed(proxyAdapterType(primary), err1)
			return nil, err1
		}
		c2, err2 := secondary.DialContext(ctx, metadata.Clone())
		if err2 == nil {
			statistic.RecordGroupFastFailover()
			return hooks.finalizeConn(c2, secondary), nil
		}
		if c2 != nil {
			_ = c2.Close()
		}
		if hooks.breaker.recordFailure(secondary, ctx, err2, time.Now()) && hooks.resetSelection != nil {
			hooks.resetSelection()
		}
		hooks.onGroupFailed(proxyAdapterType(secondary), err2)
		return nil, err1
	}

	hedgeDelay := adaptiveHedgeDelay(primary.LastDelayForTestUrl(hooks.testURL))
	resCh := make(chan hedgedDialOutcome, 2)

	ctx1, cancel1 := context.WithCancel(ctx)
	meta1 := metadata.Clone()
	go func() {
		c, err := primary.DialContext(ctx1, meta1)
		resCh <- hedgedDialOutcome{idx: 1, proxy: primary, conn: c, err: err}
	}()

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()

	select {
	case r1 := <-resCh:
		cancel1()
		if r1.err == nil {
			return hooks.finalizeConn(r1.conn, primary), nil
		}
		if r1.conn != nil {
			_ = r1.conn.Close()
		}
		if hooks.breaker.recordFailure(primary, ctx, r1.err, time.Now()) && hooks.resetSelection != nil {
			hooks.resetSelection()
		}
		if ctx.Err() != nil {
			hooks.onGroupFailed(proxyAdapterType(primary), r1.err)
			return nil, r1.err
		}
		// Primary failed fast before hedge timer fired: immediately failover to secondary.
		c2, err2 := secondary.DialContext(ctx, metadata.Clone())
		if err2 == nil {
			statistic.RecordGroupFastFailover()
			return hooks.finalizeConn(c2, secondary), nil
		}
		if c2 != nil {
			_ = c2.Close()
		}
		if hooks.breaker.recordFailure(secondary, ctx, err2, time.Now()) && hooks.resetSelection != nil {
			hooks.resetSelection()
		}
		hooks.onGroupFailed(proxyAdapterType(secondary), err2)
		return nil, err2

	case <-ctx.Done():
		cancel1()
		r1 := <-resCh
		if r1.conn != nil {
			_ = r1.conn.Close()
		}
		err := r1.err
		if err == nil {
			err = ctx.Err()
		}
		hooks.onGroupFailed(proxyAdapterType(primary), err)
		return nil, err

	case <-timer.C:
		if ctx.Err() != nil {
			cancel1()
			r1 := <-resCh
			if r1.conn != nil {
				_ = r1.conn.Close()
			}
			err := r1.err
			if err == nil {
				err = ctx.Err()
			}
			hooks.onGroupFailed(proxyAdapterType(primary), err)
			return nil, err
		}
	}

	// Primary exceeded hedgeDelay: allow at most 1 concurrent exploratory
	// secondary hedge dial per (group, primary) so parallel browser bursts
	// never fire N simultaneous multi-destination TLS/QUIC handshakes.
	if !hooks.breaker.tryAcquireHedge(primary) {
		select {
		case r1 := <-resCh:
			cancel1()
			if r1.err == nil {
				return hooks.finalizeConn(r1.conn, primary), nil
			}
			if r1.conn != nil {
				_ = r1.conn.Close()
			}
			if hooks.breaker.recordFailure(primary, ctx, r1.err, time.Now()) && hooks.resetSelection != nil {
				hooks.resetSelection()
			}
			if ctx.Err() != nil {
				hooks.onGroupFailed(proxyAdapterType(primary), r1.err)
				return nil, r1.err
			}
			c2, err2 := secondary.DialContext(ctx, metadata.Clone())
			if err2 == nil {
				statistic.RecordGroupFastFailover()
				return hooks.finalizeConn(c2, secondary), nil
			}
			if c2 != nil {
				_ = c2.Close()
			}
			if hooks.breaker.recordFailure(secondary, ctx, err2, time.Now()) && hooks.resetSelection != nil {
				hooks.resetSelection()
			}
			hooks.onGroupFailed(proxyAdapterType(secondary), err2)
			return nil, err2
		case <-ctx.Done():
			cancel1()
			r1 := <-resCh
			if r1.conn != nil {
				_ = r1.conn.Close()
			}
			err := r1.err
			if err == nil {
				err = ctx.Err()
			}
			hooks.onGroupFailed(proxyAdapterType(primary), err)
			return nil, err
		}
	}

	ctx2, cancel2 := context.WithCancel(ctx)
	meta2 := metadata.Clone()
	go func() {
		defer hooks.breaker.releaseHedge(primary)
		c, err := secondary.DialContext(ctx2, meta2)
		resCh <- hedgedDialOutcome{idx: 2, proxy: secondary, conn: c, err: err}
	}()

	first := <-resCh
	if first.err == nil {
		if first.idx == 1 {
			cancel2()
			cancel1()
		} else {
			cancel1()
			cancel2()
			if hooks.breaker.recordHedgeStall(primary, time.Now()) && hooks.resetSelection != nil {
				hooks.resetSelection()
			}
			statistic.RecordGroupFastFailover()
		}
		go func() {
			late := <-resCh
			if late.conn != nil {
				_ = late.conn.Close()
			}
		}()
		return hooks.finalizeConn(first.conn, first.proxy), nil
	}

	if first.conn != nil {
		_ = first.conn.Close()
	}
	if hooks.breaker.recordFailure(first.proxy, ctx, first.err, time.Now()) && hooks.resetSelection != nil {
		hooks.resetSelection()
	}

	// First finisher failed; wait for the remaining in-flight candidate.
	second := <-resCh
	cancel1()
	cancel2()
	if second.err == nil {
		if second.idx == 2 {
			statistic.RecordGroupFastFailover()
		}
		return hooks.finalizeConn(second.conn, second.proxy), nil
	}
	if second.conn != nil {
		_ = second.conn.Close()
	}
	if hooks.breaker.recordFailure(second.proxy, ctx, second.err, time.Now()) && hooks.resetSelection != nil {
		hooks.resetSelection()
	}
	hooks.onGroupFailed(proxyAdapterType(second.proxy), second.err)
	return nil, first.err
}

func listenPacketFastFailover(
	ctx context.Context,
	metadata *C.Metadata,
	primary C.Proxy,
	secondary C.Proxy,
	hooks groupDialHooks,
) (C.PacketConn, error) {
	hasSecondary := secondary != nil &&
		secondary != primary &&
		secondary.Name() != primary.Name() &&
		proxySupportsUDP(secondary) &&
		ctx.Err() == nil

	if !proxySupportsUDP(primary) {
		if !hasSecondary {
			pc, err := primary.ListenPacketContext(ctx, metadata)
			if err == nil {
				hooks.breaker.recordSuccess(primary)
				hooks.onGroupSucceeded()
				pc.AppendToChains(hooks.groupAdapter)
				return pc, nil
			}
			hooks.onGroupFailed(proxyAdapterType(primary), err)
			return nil, err
		}
		pc2, err2 := secondary.ListenPacketContext(ctx, metadata)
		if err2 == nil {
			hooks.breaker.recordSuccess(secondary)
			hooks.onGroupSucceeded()
			statistic.RecordGroupFastFailover()
			pc2.AppendToChains(hooks.groupAdapter)
			return pc2, nil
		}
		if hooks.breaker.recordFailure(secondary, ctx, err2, time.Now()) && hooks.resetSelection != nil {
			hooks.resetSelection()
		}
		hooks.onGroupFailed(proxyAdapterType(secondary), err2)
		return nil, err2
	}

	primaryCtx := ctx
	var cancelPrimary context.CancelFunc
	if hasSecondary {
		if deadline, ok := ctx.Deadline(); ok {
			if rem := time.Until(deadline); rem >= 2*udpFastFailoverMinSplitBudget {
				budget := min(udpFastFailoverMaxPrimaryWait, rem/2)
				primaryCtx, cancelPrimary = context.WithTimeout(ctx, budget)
			}
		} else {
			primaryCtx, cancelPrimary = context.WithTimeout(ctx, udpFastFailoverMaxPrimaryWait)
		}
	}

	pc1, err1 := primary.ListenPacketContext(primaryCtx, metadata)
	if cancelPrimary != nil {
		cancelPrimary()
	}
	if err1 == nil {
		hooks.breaker.recordSuccess(primary)
		hooks.onGroupSucceeded()
		pc1.AppendToChains(hooks.groupAdapter)
		return pc1, nil
	}
	if hooks.breaker.recordFailure(primary, ctx, err1, time.Now()) && hooks.resetSelection != nil {
		hooks.resetSelection()
	}
	if !hasSecondary || ctx.Err() != nil {
		hooks.onGroupFailed(proxyAdapterType(primary), err1)
		return nil, err1
	}

	pc2, err2 := secondary.ListenPacketContext(ctx, metadata)
	if err2 == nil {
		hooks.breaker.recordSuccess(secondary)
		hooks.onGroupSucceeded()
		statistic.RecordGroupFastFailover()
		pc2.AppendToChains(hooks.groupAdapter)
		return pc2, nil
	}
	if hooks.breaker.recordFailure(secondary, ctx, err2, time.Now()) && hooks.resetSelection != nil {
		hooks.resetSelection()
	}
	hooks.onGroupFailed(proxyAdapterType(secondary), err2)
	return nil, err2
}
