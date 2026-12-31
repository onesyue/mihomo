// Package probestage records only closed stage enums, millisecond phase
// durations, and the non-reversible 8-hex relay IP attribution hash for an
// existing URL test. It never dials, changes deadlines, or retains raw
// addresses, credentials or errors.
package probestage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	relayIPHashPrefix    = "relay-v1|"
	relayIPHashByteCount = 4 // 8 lowercase hex characters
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
	stage              Stage
	waterfall          waterfallState
	relayHash          string
	relayHashConfirmed bool
}

type key struct{}

type Trace struct {
	stage              atomic.Uint32
	mu                 sync.Mutex
	mirrors            []*Trace
	waterfall          waterfallState
	relayHash          string
	relayHashConfirmed bool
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
		stage:              Stage(t.stage.Load()),
		waterfall:          t.waterfall,
		relayHash:          t.relayHash,
		relayHashConfirmed: t.relayHashConfirmed,
	}
}

func (t *Trace) applySnapshot(snap traceSnapshot) {
	if t == nil {
		return
	}
	t.assignAtLeast(snap.stage)
	if !snap.waterfall.active() && snap.relayHash == "" {
		return
	}
	t.mu.Lock()
	if snap.waterfall.active() {
		mergeWaterfall(&t.waterfall, snap.waterfall)
	}
	relayChanged := false
	if snap.relayHash != "" {
		if snap.relayHashConfirmed {
			if !t.relayHashConfirmed || t.relayHash != snap.relayHash {
				t.relayHash = snap.relayHash
				t.relayHashConfirmed = true
				relayChanged = true
			}
		} else if !t.relayHashConfirmed && t.relayHash != snap.relayHash {
			t.relayHash = snap.relayHash
			relayChanged = true
		}
	}
	var mirrors []*Trace
	var nextSnap traceSnapshot
	if relayChanged && len(t.mirrors) > 0 {
		nextSnap = t.snapshotLocked()
		mirrors = slices.Clone(t.mirrors)
	}
	t.mu.Unlock()
	for _, m := range mirrors {
		m.applySnapshot(nextSnap)
	}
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

// RelayIPHash computes the deterministic, non-reversible 8-hex attribution
// hash hex(sha256("relay-v1|" + canonicalIP))[0:8], matching Dart
// NodeTelemetry.relayIpHash. Returns "" for invalid, zone-scoped, loopback,
// unspecified, or link-local addresses.
func RelayIPHash(ip netip.Addr) string {
	if !ip.IsValid() || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return ""
	}
	sum := sha256.Sum256([]byte(relayIPHashPrefix + ip.String()))
	return hex.EncodeToString(sum[:relayIPHashByteCount])
}

// RelayIPHashString parses a raw IP string (not host:port) and computes
// RelayIPHash. Returns "" for invalid or non-public addresses.
func RelayIPHashString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "%") {
		return ""
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ""
	}
	return RelayIPHash(ip)
}

// RelayNetAddrHash extracts the remote IP from a net.Addr and computes
// RelayIPHash without retaining the raw address.
func RelayNetAddrHash(addr net.Addr) string {
	ip, ok := netAddrToIP(addr)
	if !ok {
		return ""
	}
	return RelayIPHash(ip)
}

func netAddrToIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil || a.Zone != "" {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(a.IP)
	case *net.UDPAddr:
		if a == nil || a.Zone != "" {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(a.IP)
	case *net.IPAddr:
		if a == nil || a.Zone != "" {
			return netip.Addr{}, false
		}
		return netip.AddrFromSlice(a.IP)
	case interface{ AddrPort() netip.AddrPort }:
		ap := a.AddrPort()
		return ap.Addr(), ap.IsValid()
	default:
		s := strings.TrimSpace(addr.String())
		if s == "" {
			return netip.Addr{}, false
		}
		if ap, err := netip.ParseAddrPort(s); err == nil {
			return ap.Addr(), true
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			if ip, err := netip.ParseAddr(host); err == nil {
				return ip, true
			}
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			return ip, true
		}
		return netip.Addr{}, false
	}
}

func (t *Trace) recordRelayHash(hash string, confirmed bool) {
	if t == nil || hash == "" {
		return
	}
	t.mu.Lock()
	changed := false
	if confirmed {
		if !t.relayHashConfirmed || t.relayHash != hash {
			t.relayHash = hash
			t.relayHashConfirmed = true
			changed = true
		}
	} else if !t.relayHashConfirmed && t.relayHash != hash {
		t.relayHash = hash
		changed = true
	}
	if !changed {
		t.mu.Unlock()
		return
	}
	snap := t.snapshotLocked()
	mirrors := slices.Clone(t.mirrors)
	t.mu.Unlock()
	for _, m := range mirrors {
		m.applySnapshot(snap)
	}
}

// RecordRelayIPAttempt records a tentative relay IP hash before a dial attempt
// completes (used for timeouts and dial failures). It never overwrites a
// confirmed winning relay hash.
func RecordRelayIPAttempt(ctx context.Context, ip netip.Addr) {
	if t := FromContext(ctx); t != nil {
		t.recordRelayHash(RelayIPHash(ip), false)
	}
}

// RecordRelayIP records the confirmed relay IP hash of the connected outbound.
func RecordRelayIP(ctx context.Context, ip netip.Addr) {
	if t := FromContext(ctx); t != nil {
		t.recordRelayHash(RelayIPHash(ip), true)
	}
}

// RecordRelayNetAddrAttempt records a tentative relay IP hash from a net.Addr.
func RecordRelayNetAddrAttempt(ctx context.Context, addr net.Addr) {
	if t := FromContext(ctx); t != nil {
		t.recordRelayHash(RelayNetAddrHash(addr), false)
	}
}

// RecordRelayNetAddr records the confirmed relay IP hash from a connected
// outbound's RemoteAddr.
func RecordRelayNetAddr(ctx context.Context, addr net.Addr) {
	if t := FromContext(ctx); t != nil {
		t.recordRelayHash(RelayNetAddrHash(addr), true)
	}
}

// RelayHash returns the recorded 8-hex relay IP hash, or "" when unknown or
// excluded (loopback, unspecified, link-local, non-relay).
func (t *Trace) RelayHash() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	h := t.relayHash
	t.mu.Unlock()
	return h
}
