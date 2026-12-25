// Package probestage records only closed stage enums and millisecond phase
// durations for an existing URL test. It never dials, changes deadlines, or
// retains addresses, credentials or errors.
package probestage

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type Stage uint32

const (
	Unknown Stage = iota
	TCPConnect
	TLSHandshake
	WSUpgrade
	VLESSFirstPacket
	TargetResponse
)

type WaterfallStage uint8

const (
	WaterfallNone WaterfallStage = iota
	WaterfallDNS
	WaterfallConnect
	WaterfallTLS
	WaterfallTTFB
)

// Waterfall holds additive millisecond phase timings for one probe attempt.
// Nil fields indicate phases that were never entered before failure or on an
// uninstrumented synthetic test double.
type Waterfall struct {
	DNSMS     *int64
	ConnectMS *int64
	TLSMS     *int64
	TTFBMS    *int64
	TotalMS   *int64
	LastPhase WaterfallStage
}

type waterfallState struct {
	hasDNS     bool
	hasConnect bool
	hasTLS     bool
	hasTTFB    bool
	hasTotal   bool
	dnsDur     time.Duration
	connectDur time.Duration
	tlsDur     time.Duration
	ttfbDur    time.Duration
	totalDur   time.Duration
	lastPhase  WaterfallStage
}

func (w waterfallState) active() bool {
	return w.lastPhase != WaterfallNone || w.hasDNS || w.hasConnect || w.hasTLS || w.hasTTFB || w.hasTotal
}

type traceSnapshot struct {
	stage     Stage
	waterfall waterfallState
}

type key struct{}

type Trace struct {
	stage     atomic.Uint32
	mu        sync.Mutex
	mirrors   []*Trace
	waterfall waterfallState
}

func New(ctx context.Context) (context.Context, *Trace) {
	t := &Trace{}
	return context.WithValue(ctx, key{}, t), t
}

// FromContext returns the recorder bound to ctx, if any.
func FromContext(ctx context.Context) *Trace {
	t, _ := ctx.Value(key{}).(*Trace)
	return t
}

// StartShared returns a context whose recorder fans stages out to the
// caller's existing recorder (if any). Later waiters can Mirror onto the
// returned root without inheriting the first waiter's cancellation.
func StartShared(ctx context.Context) (context.Context, *Trace) {
	root := &Trace{}
	if existing := FromContext(ctx); existing != nil {
		root.Mirror(existing)
	}
	return context.WithValue(ctx, key{}, root), root
}

// Mirror attaches other as a destination for later Begin/Mark/Waterfall values
// and copies any state already recorded on t. It is a no-op for nil or self.
func (t *Trace) Mirror(other *Trace) {
	if t == nil || other == nil || t == other {
		return
	}
	t.mu.Lock()
	// One attachment per waiter, even if two calls share a caller context.
	t.mirrors = append(t.mirrors, other)
	snap := t.snapshotLocked()
	t.mu.Unlock()
	other.applySnapshot(snap)
}

// StopMirroring takes a final snapshot for this waiter. A callback running
// after the waiter leaves cannot assign a stage from another waiter's request.
func (t *Trace) StopMirroring(other *Trace) {
	if t == nil || other == nil {
		return
	}
	t.mu.Lock()
	idx := slices.Index(t.mirrors, other)
	var snap traceSnapshot
	if idx >= 0 {
		snap = t.snapshotLocked()
		t.mirrors = slices.Delete(t.mirrors, idx, idx+1)
	}
	t.mu.Unlock()
	if idx >= 0 {
		other.applySnapshot(snap)
	}
}

func (t *Trace) snapshotLocked() traceSnapshot {
	return traceSnapshot{
		stage:     Stage(t.stage.Load()),
		waterfall: t.waterfall,
	}
}

func (t *Trace) applySnapshot(snap traceSnapshot) {
	if t == nil {
		return
	}
	t.assignAtLeast(snap.stage)
	if !snap.waterfall.active() {
		return
	}
	t.mu.Lock()
	mergeWaterfall(&t.waterfall, snap.waterfall)
	t.mu.Unlock()
}

func mergeWaterfall(dst *waterfallState, src waterfallState) {
	if src.lastPhase > dst.lastPhase {
		dst.lastPhase = src.lastPhase
	}
	if src.hasDNS {
		dst.hasDNS = true
		if src.dnsDur > dst.dnsDur {
			dst.dnsDur = src.dnsDur
		}
	}
	if src.hasConnect {
		dst.hasConnect = true
		if src.connectDur > dst.connectDur {
			dst.connectDur = src.connectDur
		}
	}
	if src.hasTLS {
		dst.hasTLS = true
		if src.tlsDur > dst.tlsDur {
			dst.tlsDur = src.tlsDur
		}
	}
	if src.hasTTFB {
		dst.hasTTFB = true
		if src.ttfbDur > dst.ttfbDur {
			dst.ttfbDur = src.ttfbDur
		}
	}
	if src.hasTotal {
		dst.hasTotal = true
		if src.totalDur > dst.totalDur {
			dst.totalDur = src.totalDur
		}
	}
}

func (t *Trace) assignAtLeast(s Stage) {
	if t == nil || s == Unknown {
		return
	}
	for {
		old := t.stage.Load()
		if old == 0 {
			if t.stage.CompareAndSwap(0, uint32(s)) {
				return
			}
			continue
		}
		if old >= uint32(s) {
			return
		}
		if t.stage.CompareAndSwap(old, uint32(s)) {
			return
		}
	}
}

func (t *Trace) propagate(s Stage) {
	t.mu.Lock()
	mirrors := slices.Clone(t.mirrors)
	t.mu.Unlock()
	for _, m := range mirrors {
		m.assignAtLeast(s)
	}
}

func (t *Trace) mutateWaterfall(fn func(*waterfallState)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	fn(&t.waterfall)
	snap := t.snapshotLocked()
	mirrors := slices.Clone(t.mirrors)
	t.mu.Unlock()
	for _, m := range mirrors {
		m.applySnapshot(snap)
	}
}

func clampDuration(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}

func BeginDNS(ctx context.Context) {
	if t := FromContext(ctx); t != nil {
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallDNS {
				w.lastPhase = WaterfallDNS
			}
		})
	}
}

func EndDNS(ctx context.Context, elapsed time.Duration) {
	if t := FromContext(ctx); t != nil {
		d := clampDuration(elapsed)
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallDNS {
				w.lastPhase = WaterfallDNS
			}
			w.hasDNS = true
			w.dnsDur += d
		})
	}
}

func BeginConnect(ctx context.Context) {
	if t := FromContext(ctx); t != nil {
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallConnect {
				w.lastPhase = WaterfallConnect
			}
		})
	}
}

func EndConnect(ctx context.Context, elapsed time.Duration) {
	if t := FromContext(ctx); t != nil {
		d := clampDuration(elapsed)
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallConnect {
				w.lastPhase = WaterfallConnect
			}
			w.hasConnect = true
			w.connectDur = d
		})
	}
}

func BeginTLS(ctx context.Context) {
	if t := FromContext(ctx); t != nil {
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallTLS {
				w.lastPhase = WaterfallTLS
			}
		})
	}
}

func EndTLS(ctx context.Context, elapsed time.Duration) {
	if t := FromContext(ctx); t != nil {
		d := clampDuration(elapsed)
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallTLS {
				w.lastPhase = WaterfallTLS
			}
			w.hasTLS = true
			w.tlsDur += d
		})
	}
}

func BeginTTFB(ctx context.Context) {
	if t := FromContext(ctx); t != nil {
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallTTFB {
				w.lastPhase = WaterfallTTFB
			}
		})
	}
}

func EndTTFB(ctx context.Context, elapsed time.Duration) {
	if t := FromContext(ctx); t != nil {
		d := clampDuration(elapsed)
		t.mutateWaterfall(func(w *waterfallState) {
			if w.lastPhase < WaterfallTTFB {
				w.lastPhase = WaterfallTTFB
			}
			w.hasTTFB = true
			w.ttfbDur = d
		})
	}
}

// EnsureDialRecorded backfills DNS=0 and Connect duration when an outbound
// establishes a stream without invoking component/dialer (e.g., warm multiplexed
// QUIC session or custom dialer leaf).
func (t *Trace) EnsureDialRecorded(dialElapsed time.Duration) {
	d := clampDuration(dialElapsed)
	t.mutateWaterfall(func(w *waterfallState) {
		if !w.hasDNS {
			w.hasDNS = true
			w.dnsDur = 0
		}
		if !w.hasConnect {
			w.hasConnect = true
			rem := d - w.dnsDur - w.tlsDur
			if rem < 0 {
				rem = 0
			}
			w.connectDur = rem
		}
		if w.lastPhase < WaterfallConnect {
			w.lastPhase = WaterfallConnect
		}
	})
}

// EnsureCompleteOnSuccess finalizes all 4 waterfall phases and total duration
// once an HTTP probe response has been received.
func (t *Trace) EnsureCompleteOnSuccess(totalElapsed time.Duration) {
	d := clampDuration(totalElapsed)
	t.mutateWaterfall(func(w *waterfallState) {
		if !w.hasDNS {
			w.hasDNS = true
			w.dnsDur = 0
		}
		if !w.hasConnect {
			w.hasConnect = true
			w.connectDur = 0
		}
		if !w.hasTLS {
			w.hasTLS = true
			w.tlsDur = 0
		}
		if !w.hasTTFB {
			w.hasTTFB = true
			rem := d - w.dnsDur - w.connectDur - w.tlsDur
			if rem < 0 {
				rem = 0
			}
			w.ttfbDur = rem
		}
		w.hasTotal = true
		w.totalDur = d
		if w.lastPhase < WaterfallTTFB {
			w.lastPhase = WaterfallTTFB
		}
	})
}

// RecordTotalOnFailure records total elapsed duration only if at least one
// dial/HTTP waterfall phase was actually entered, keeping uninstrumented
// synthetic error stubs free of zero-valued waterfall fields.
func (t *Trace) RecordTotalOnFailure(totalElapsed time.Duration) {
	d := clampDuration(totalElapsed)
	t.mutateWaterfall(func(w *waterfallState) {
		if w.active() {
			w.hasTotal = true
			w.totalDur = d
		}
	})
}

func (t *Trace) HasWaterfall() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.waterfall.active()
}

func msPtr(d time.Duration) *int64 {
	v := max(int64(0), d.Milliseconds())
	return &v
}

func (t *Trace) Waterfall() Waterfall {
	if t == nil {
		return Waterfall{}
	}
	t.mu.Lock()
	w := t.waterfall
	t.mu.Unlock()
	var out Waterfall
	out.LastPhase = w.lastPhase
	if w.hasDNS {
		out.DNSMS = msPtr(w.dnsDur)
	}
	if w.hasConnect {
		out.ConnectMS = msPtr(w.connectDur)
	}
	if w.hasTLS {
		out.TLSMS = msPtr(w.tlsDur)
	}
	if w.hasTTFB {
		out.TTFBMS = msPtr(w.ttfbDur)
	}
	if w.hasTotal {
		out.TotalMS = msPtr(w.totalDur)
	}
	return out
}

// Begin is called only for the supported, non-lazy VLESS WS+TLS path.
func Begin(ctx context.Context) {
	t := FromContext(ctx)
	if t == nil {
		return
	}
	if t.stage.CompareAndSwap(0, uint32(TCPConnect)) {
		t.propagate(TCPConnect)
		return
	}
	t.propagate(Stage(t.stage.Load()))
}

func Mark(ctx context.Context, s Stage) {
	t := FromContext(ctx)
	if t == nil {
		return
	}
	for {
		old := t.stage.Load()
		if old == 0 || old >= uint32(s) {
			return
		}
		if t.stage.CompareAndSwap(old, uint32(s)) {
			t.propagate(s)
			return
		}
	}
}

// ReachedTargetResponse starts tracing at the response wait when earlier
// transport stages were not instrumented. Joined URL tests share this evidence.
func (t *Trace) ReachedTargetResponse() {
	t.assignAtLeast(TargetResponse)
	t.propagate(TargetResponse)
}

func (t *Trace) FailureStage() string {
	switch Stage(t.stage.Load()) {
	case TCPConnect:
		return "tcp_connect"
	case TLSHandshake:
		return "tls_handshake"
	case WSUpgrade:
		return "ws_upgrade"
	case VLESSFirstPacket:
		return "vless_first_packet"
	case TargetResponse:
		return "target_response"
	default:
		return "unknown"
	}
}
