package outbound

import (
	"context"
	"errors"
	"fmt"
	randv2 "math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/dialattempt"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/tuic/common"
	"github.com/metacubex/mihomo/tunnel/statistic"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	qtls "github.com/metacubex/sing-quic"
	"github.com/metacubex/sing-quic/hysteria2"
	"github.com/metacubex/sing-quic/hysteria2/realm"
	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/tls"
)

const (
	minHopInterval     = 5
	defaultHopInterval = 30
)

// hy2QuicInitialPacketSize caps QUIC datagrams below cloud relay NICs with
// eth0 maxmtu 1450 and PPPoE 1492 links even after outer Salamander/Gecko
// obfuscation (<=32 B) and IPv6/UDP headers (48 B): 1350 + 32 + 48 = 1430 <= 1440 < 1450.
const hy2QuicInitialPacketSize uint16 = 1350

const (
	// defaultHY2HandshakeTimeoutSeconds bounds unconfigured Hysteria2 handshakes
	// so sing-quic Client.offer() uses async cancellable c.pending instead of
	// holding c.connAccess.Lock() across a stalled handshake and blocking
	// ResetTransport() on network transitions.
	defaultHY2HandshakeTimeoutSeconds = 8

	// Progressive QUIC receive windows for iOS NEPacketTunnelProvider (~50 MiB
	// Jetsam limit), enforced in Go so external proxy-providers or raw configs
	// cannot bypass client-side YAML preprocessing: start small (512 KiB stream /
	// 1.5 MiB connection) and allow quic-go flow-control auto-tuning up to 4/8 MiB.
	iosHY2InitialStreamReceiveWindow     uint64 = 512 * 1024
	iosHY2InitialConnectionReceiveWindow uint64 = 1536 * 1024
	iosHY2MaxStreamReceiveWindow         uint64 = 4 << 20
	iosHY2MaxConnectionReceiveWindow     uint64 = 8 << 20

	// Mainstream full receive windows for Desktop / Android so first-RTT high-BDP
	// bursts start at 16/32 MiB instead of sing-quic's 8/20 MiB fallback.
	defaultHY2StreamReceiveWindow     uint64 = 16 << 20
	defaultHY2ConnectionReceiveWindow uint64 = 32 << 20

	// Default initial BBR CWND in 1350 B QUIC datagrams when option.CWND is unset:
	// 32 packets (43.2 KB, aligned with userland UDP_SEGMENT GSO burst pacing
	// without sch_fq) across Desktop, Android, and iOS.
	defaultHY2InitialCWNDPackets    = 32
	iosDefaultHY2InitialCWNDPackets = 32

	hy2PreWarmTimeout            = 4 * time.Second
	defaultHY2IdleSessionTimeout = 90 * time.Second
)

func normalizeHY2InitialCWND(goos string, cwnd int) int {
	if cwnd > 0 {
		return cwnd
	}
	if goos == "ios" {
		return iosDefaultHY2InitialCWNDPackets
	}
	return defaultHY2InitialCWNDPackets
}

func normalizeHY2HandshakeTimeout(seconds int) time.Duration {
	if seconds <= 0 {
		seconds = defaultHY2HandshakeTimeoutSeconds
	}
	return time.Duration(seconds) * time.Second
}

func hy2ReceiveWindowsNeedIOSClamp(goos string, cfg *quic.Config) bool {
	if goos != "ios" || cfg == nil {
		return false
	}
	return cfg.InitialStreamReceiveWindow == 0 ||
		cfg.InitialStreamReceiveWindow > iosHY2InitialStreamReceiveWindow ||
		cfg.MaxStreamReceiveWindow == 0 ||
		cfg.MaxStreamReceiveWindow > iosHY2MaxStreamReceiveWindow ||
		cfg.InitialStreamReceiveWindow > cfg.MaxStreamReceiveWindow ||
		cfg.InitialConnectionReceiveWindow == 0 ||
		cfg.InitialConnectionReceiveWindow > iosHY2InitialConnectionReceiveWindow ||
		cfg.MaxConnectionReceiveWindow == 0 ||
		cfg.MaxConnectionReceiveWindow > iosHY2MaxConnectionReceiveWindow ||
		cfg.InitialConnectionReceiveWindow > cfg.MaxConnectionReceiveWindow
}

func hy2ReceiveWindowsNeedNormalize(goos string, cfg *quic.Config) bool {
	if cfg == nil {
		return false
	}
	if goos == "ios" {
		return hy2ReceiveWindowsNeedIOSClamp(goos, cfg)
	}
	return cfg.MaxStreamReceiveWindow == 0 ||
		cfg.InitialStreamReceiveWindow == 0 ||
		cfg.InitialStreamReceiveWindow > cfg.MaxStreamReceiveWindow ||
		cfg.MaxConnectionReceiveWindow == 0 ||
		cfg.InitialConnectionReceiveWindow == 0 ||
		cfg.InitialConnectionReceiveWindow > cfg.MaxConnectionReceiveWindow
}

func clampHY2ReceiveWindowsForGOOS(goos string, cfg *quic.Config) {
	if cfg == nil {
		return
	}
	if goos == "ios" {
		if cfg.MaxStreamReceiveWindow == 0 || cfg.MaxStreamReceiveWindow > iosHY2MaxStreamReceiveWindow {
			cfg.MaxStreamReceiveWindow = iosHY2MaxStreamReceiveWindow
		}
		if cfg.InitialStreamReceiveWindow == 0 || cfg.InitialStreamReceiveWindow > iosHY2InitialStreamReceiveWindow {
			cfg.InitialStreamReceiveWindow = iosHY2InitialStreamReceiveWindow
		}
		if cfg.InitialStreamReceiveWindow > cfg.MaxStreamReceiveWindow {
			cfg.InitialStreamReceiveWindow = cfg.MaxStreamReceiveWindow
		}
		if cfg.MaxConnectionReceiveWindow == 0 || cfg.MaxConnectionReceiveWindow > iosHY2MaxConnectionReceiveWindow {
			cfg.MaxConnectionReceiveWindow = iosHY2MaxConnectionReceiveWindow
		}
		if cfg.InitialConnectionReceiveWindow == 0 || cfg.InitialConnectionReceiveWindow > iosHY2InitialConnectionReceiveWindow {
			cfg.InitialConnectionReceiveWindow = iosHY2InitialConnectionReceiveWindow
		}
		if cfg.InitialConnectionReceiveWindow > cfg.MaxConnectionReceiveWindow {
			cfg.InitialConnectionReceiveWindow = cfg.MaxConnectionReceiveWindow
		}
		return
	}
	if cfg.MaxStreamReceiveWindow == 0 {
		cfg.MaxStreamReceiveWindow = defaultHY2StreamReceiveWindow
	}
	if cfg.InitialStreamReceiveWindow == 0 {
		cfg.InitialStreamReceiveWindow = min(defaultHY2StreamReceiveWindow, cfg.MaxStreamReceiveWindow)
	} else if cfg.InitialStreamReceiveWindow > cfg.MaxStreamReceiveWindow {
		cfg.InitialStreamReceiveWindow = cfg.MaxStreamReceiveWindow
	}
	if cfg.MaxConnectionReceiveWindow == 0 {
		cfg.MaxConnectionReceiveWindow = defaultHY2ConnectionReceiveWindow
	}
	if cfg.InitialConnectionReceiveWindow == 0 {
		cfg.InitialConnectionReceiveWindow = min(defaultHY2ConnectionReceiveWindow, cfg.MaxConnectionReceiveWindow)
	} else if cfg.InitialConnectionReceiveWindow > cfg.MaxConnectionReceiveWindow {
		cfg.InitialConnectionReceiveWindow = cfg.MaxConnectionReceiveWindow
	}
}

var (
	errHY2TransportReset       = errors.New("network changed")
	errHY2IdleSessionScavenged = errors.New("idle session scavenged")
)

var (
	_ C.TransportResetter  = (*Hysteria2)(nil)
	_ C.TransportPrewarmer = (*Hysteria2)(nil)
	_ C.SafeDialRetryer    = (*Hysteria2)(nil)
)

// Hy2PortHops returns the cumulative lock-free count of Hysteria2 zero-drop
// reactive local/remote UDP port hot-rebinds.
func Hy2PortHops() uint64 {
	return statistic.Hy2PortHops()
}

type Hysteria2 struct {
	*Base

	option                  *Hysteria2Option
	client                  *hysteria2.Client
	quicConfig              *quic.Config
	serverPorts             []uint16
	salamanderPSK           []byte
	geckoPSK                []byte
	geckoMinPacketSize      int
	geckoMaxPacketSize      int
	reactiveHopThreshold    time.Duration
	reactiveHopCooldown     time.Duration
	deadPathTimeout         time.Duration
	activeQuicConn          atomic.Pointer[quic.Conn]
	lastReactiveHopUnixNano atomic.Int64
	reactiveWatcherIdle     atomic.Bool
	reactiveWatcherLoops    atomic.Uint64
	reactiveWakeCh          chan struct{}
	rebindMu                sync.Mutex
	watcherMu               sync.Mutex
	watcherWG               sync.WaitGroup
	closed                  bool

	probeTraceMu     sync.Mutex
	probeWaiters     []*probestage.Trace
	activeOfferTrace *probestage.Trace

	activeConns        atomic.Int32
	lastActiveUnixNano atomic.Int64
	idleSessionTimeout time.Duration
	scavengeMu         sync.RWMutex
	scavengeClosed     bool
	idleTimerMu        sync.Mutex
	idleTimer          *time.Timer
	idleTimerStopped   bool
}

type hy2TrackedPacketConn struct {
	C.PacketConn
	owner  *Hysteria2
	closed atomic.Bool
}

func (c *hy2TrackedPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *hy2TrackedPacketConn) WriterReplaceable() bool {
	return true
}

func (c *hy2TrackedPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *hy2TrackedPacketConn) AddRef(ref any) {
	if ar, ok := c.PacketConn.(AddRef); ok {
		ar.AddRef(ref)
	}
}

func (c *hy2TrackedPacketConn) Close() error {
	err := c.PacketConn.Close()
	if c.closed.CompareAndSwap(false, true) && c.owner != nil {
		c.owner.releaseActivity()
	}
	return err
}

func (h *Hysteria2) effectiveIdleSessionTimeout() time.Duration {
	if h == nil {
		return 0
	}
	return h.idleSessionTimeout
}

func (h *Hysteria2) acquireActivity() {
	if h == nil {
		return
	}
	h.stopIdleTimer()
	h.scavengeMu.RLock()
	h.activeConns.Add(1)
	h.lastActiveUnixNano.Store(time.Now().UnixNano())
	h.scavengeMu.RUnlock()
}

func (h *Hysteria2) releaseActivity() {
	if h == nil {
		return
	}
	now := time.Now().UnixNano()
	h.lastActiveUnixNano.Store(now)
	if h.activeConns.Add(-1) != 0 {
		return
	}
	h.lastActiveUnixNano.Store(time.Now().UnixNano())
	h.maybeArmIdleTimer()
}

func (h *Hysteria2) maybeArmIdleTimer() {
	if h == nil || h.activeConns.Load() > 0 {
		return
	}
	idleTimeout := h.effectiveIdleSessionTimeout()
	if idleTimeout <= 0 {
		return
	}
	if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil {
		h.armIdleTimer(idleTimeout)
	}
}

func (h *Hysteria2) armIdleTimer(delay time.Duration) {
	if h == nil || delay <= 0 {
		return
	}
	h.idleTimerMu.Lock()
	defer h.idleTimerMu.Unlock()
	if h.idleTimerStopped {
		return
	}
	if h.idleTimer != nil {
		h.idleTimer.Stop()
	}
	h.idleTimer = time.AfterFunc(delay, h.scavengeIdleTransport)
}

func (h *Hysteria2) stopIdleTimer() {
	if h == nil {
		return
	}
	h.idleTimerMu.Lock()
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	h.idleTimerMu.Unlock()
}

func (h *Hysteria2) scavengeIdleTransport() {
	if h == nil {
		return
	}
	h.idleTimerMu.Lock()
	if h.idleTimerStopped {
		h.idleTimerMu.Unlock()
		return
	}
	h.idleTimer = nil
	h.idleTimerMu.Unlock()

	h.scavengeMu.Lock()
	if h.scavengeClosed || h.activeConns.Load() > 0 {
		h.scavengeMu.Unlock()
		return
	}
	idleTimeout := h.effectiveIdleSessionTimeout()
	if idleTimeout <= 0 {
		h.scavengeMu.Unlock()
		return
	}
	if lastNano := h.lastActiveUnixNano.Load(); lastNano > 0 {
		if elapsed := time.Duration(time.Now().UnixNano() - lastNano); elapsed < idleTimeout {
			remaining := idleTimeout - elapsed
			h.scavengeMu.Unlock()
			if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil {
				h.armIdleTimer(remaining)
			}
			return
		}
	}
	h.lastReactiveHopUnixNano.Store(0)
	h.reactiveWatcherIdle.Store(false)
	if h.client != nil {
		_ = h.client.CloseWithError(errHY2IdleSessionScavenged)
	}
	if qc := h.activeQuicConn.Swap(nil); qc != nil {
		_ = qc.CloseWithError(0, "idle session scavenged")
	}
	h.scavengeMu.Unlock()
}

func (h *Hysteria2) attachProbeTrace(ctx context.Context) func() {
	callerTrace := probestage.FromContext(ctx)
	if h == nil || callerTrace == nil {
		return nil
	}
	h.probeTraceMu.Lock()
	h.probeWaiters = append(h.probeWaiters, callerTrace)
	if h.activeOfferTrace != nil {
		h.activeOfferTrace.Mirror(callerTrace)
	}
	h.probeTraceMu.Unlock()
	return func() {
		h.probeTraceMu.Lock()
		for i, w := range h.probeWaiters {
			if w == callerTrace {
				h.probeWaiters = append(h.probeWaiters[:i], h.probeWaiters[i+1:]...)
				break
			}
		}
		offerTrace := h.activeOfferTrace
		h.probeTraceMu.Unlock()
		if offerTrace != nil {
			offerTrace.StopMirroring(callerTrace)
		}
	}
}

func (h *Hysteria2) beginOfferProbeTrace(ctx context.Context) (context.Context, func()) {
	dialCtx, offerTrace := probestage.New(ctx)
	h.probeTraceMu.Lock()
	h.activeOfferTrace = offerTrace
	waiters := append([]*probestage.Trace(nil), h.probeWaiters...)
	h.probeTraceMu.Unlock()
	for _, w := range waiters {
		offerTrace.Mirror(w)
	}
	return dialCtx, func() {
		h.probeTraceMu.Lock()
		if h.activeOfferTrace == offerTrace {
			h.activeOfferTrace = nil
		}
		currentWaiters := append([]*probestage.Trace(nil), h.probeWaiters...)
		h.probeTraceMu.Unlock()
		for _, w := range currentWaiters {
			offerTrace.StopMirroring(w)
		}
	}
}

// SupportsSafeDialRetry reports whether DialContext establishes the QUIC
// session and opens a stream without transmitting upper-layer application
// payload, making concurrent hedged or fast-failover dialing safe when not chained.
func (h *Hysteria2) SupportsSafeDialRetry() bool {
	return h != nil && h.option != nil && h.option.DialerProxy == "" && h.option.DialerForAPI == nil
}

func (h *Hysteria2) canReactivePortHop() bool {
	if h == nil {
		return false
	}
	if h.option != nil && h.option.RealmOpts.Enable {
		return false
	}
	return h.dialer != nil || len(h.serverPorts) > 1
}

func effectiveHY2ReactiveHopThreshold(base, srtt, deadTimeout time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	thresh := base
	if srtt > 0 && srtt <= time.Minute {
		if scaled := hy2ReactiveHopSRTTMultiplier * srtt; scaled > thresh {
			thresh = scaled
		}
	}
	if deadTimeout > base && thresh >= deadTimeout {
		thresh = max(base, deadTimeout-time.Second)
	}
	return thresh
}

func (h *Hysteria2) effectiveDeadPathTimeout() time.Duration {
	if h != nil && h.deadPathTimeout != 0 {
		return h.deadPathTimeout
	}
	return hy2DeadPathTimeout
}

func (h *Hysteria2) hopThresholdForConn(qc *quic.Conn) time.Duration {
	if h != nil && h.reactiveHopThreshold > 0 {
		return h.reactiveHopThreshold
	}
	var srtt time.Duration
	if qc != nil {
		srtt = qc.ConnectionStats().SmoothedRTT
	}
	return effectiveHY2ReactiveHopThreshold(hy2ReactiveHopThreshold, srtt, h.effectiveDeadPathTimeout())
}

func (h *Hysteria2) hopCooldown() time.Duration {
	if h != nil && h.reactiveHopCooldown > 0 {
		return h.reactiveHopCooldown
	}
	return hy2ReactiveHopCooldown
}

func (h *Hysteria2) notifyOutboundPacketSent() {
	if h != nil && h.reactiveWatcherIdle.Load() {
		if h.reactiveWatcherIdle.CompareAndSwap(true, false) {
			if ch := h.reactiveWakeCh; ch != nil {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (h *Hysteria2) wrapSessionPacketConn(pc net.PacketConn) net.PacketConn {
	if len(h.geckoPSK) > 0 {
		return wrapGeckoPacketConnForOwner(pc, h.geckoPSK, h.geckoMinPacketSize, h.geckoMaxPacketSize, h)
	}
	if len(h.salamanderPSK) > 0 {
		return wrapSalamanderPacketConnForOwner(pc, h.salamanderPSK, h)
	}
	return wrapPlainHY2NotifyPacketConn(pc, h)
}

func (h *Hysteria2) openRebindTransport(ctx context.Context, targetAddr *net.UDPAddr) (*quic.Transport, error) {
	if h == nil || h.dialer == nil || targetAddr == nil {
		return nil, errors.New("hysteria2: rebind dialer unavailable")
	}
	listenCtx, cancel := context.WithTimeout(ctx, hy2RebindSocketTimeout)
	defer cancel()
	pc, err := h.dialer.ListenPacket(listenCtx, "udp", "", targetAddr.AddrPort())
	if err != nil {
		return nil, err
	}
	quic.ConfigurePacketConnBuffers(unwrapHY2RawPacketConn(pc))
	pc = h.wrapSessionPacketConn(pc)
	tr := &quic.Transport{
		Conn: pc,
	}
	tr.SetCreatedConn(true)
	tr.SetSingleUse(true)
	return tr, nil
}

func (h *Hysteria2) performPortHopLocked(qc *quic.Conn, nowNano int64) bool {
	if qc == nil || qc.Context().Err() != nil {
		return false
	}
	if active := h.activeQuicConn.Load(); active != nil && active != qc {
		return false
	}
	currentUDPAddr, ok := qc.RemoteAddr().(*net.UDPAddr)
	if !ok || currentUDPAddr == nil {
		return false
	}

	targetAddr := currentUDPAddr
	remoteStepped := false
	if nextPort, ok := pickDifferentHY2Port(h.serverPorts, currentUDPAddr.Port); ok {
		targetAddr = &net.UDPAddr{
			IP:   currentUDPAddr.IP,
			Port: int(nextPort),
			Zone: currentUDPAddr.Zone,
		}
		remoteStepped = true
	}

	newTr, err := h.openRebindTransport(qc.Context(), targetAddr)
	if err == nil && newTr != nil {
		if remoteStepped {
			qc.SetRemoteAddr(targetAddr)
		}
		if rebindErr := qc.RebindLocalTransport(newTr, true); rebindErr != nil {
			_ = newTr.Close()
			if newTr.Conn != nil {
				_ = newTr.Conn.Close()
			}
			if !remoteStepped {
				return false
			}
		}
	} else if remoteStepped {
		qc.SetRemoteAddr(targetAddr)
	} else {
		return false
	}

	statistic.RecordHy2PortHop()
	return true
}

func pickDifferentHY2Port(ports []uint16, currentPort int) (uint16, bool) {
	n := len(ports)
	if n <= 1 {
		return 0, false
	}
	idx := randv2.IntN(n)
	if int(ports[idx]) != currentPort {
		return ports[idx], true
	}
	idx2 := randv2.IntN(n - 1)
	if idx2 >= idx {
		idx2++
	}
	if int(ports[idx2]) != currentPort {
		return ports[idx2], true
	}
	count := 0
	for _, p := range ports {
		if int(p) != currentPort {
			count++
		}
	}
	if count == 0 {
		return 0, false
	}
	pick := randv2.IntN(count)
	for _, p := range ports {
		if int(p) != currentPort {
			if pick == 0 {
				return p, true
			}
			pick--
		}
	}
	return 0, false
}

// maybeReactivePortHop hot-rebinds qc's local ephemeral UDP source port via
// RebindLocalTransport(newTr, true) (and steps remote port if len(serverPorts) > 1)
// when ack-eliciting packets have gone unanswered for at least
// max(hy2ReactiveHopThreshold, 6*SRTT) and hy2ReactiveHopCooldown (>=5s) has
// elapsed, preserving QUIC streams and BBR state with zero drops.
func (h *Hysteria2) maybeReactivePortHop(qc *quic.Conn) bool {
	if !h.canReactivePortHop() || qc == nil || qc.Context().Err() != nil {
		return false
	}
	hopThreshold := h.hopThresholdForConn(qc)
	if hopThreshold <= 0 {
		return false
	}
	unanswered := qc.UnansweredAckElicitingDuration()
	if unanswered < hopThreshold {
		return false
	}
	if deadThreshold := h.effectiveDeadPathTimeout(); deadThreshold > 0 && unanswered >= deadThreshold {
		return false
	}

	nowNano := time.Now().UnixNano()
	cooldownNano := h.hopCooldown().Nanoseconds()
	var prevLast int64
	for {
		last := h.lastReactiveHopUnixNano.Load()
		if last > 0 && cooldownNano > 0 && nowNano-last < cooldownNano {
			return false
		}
		if h.lastReactiveHopUnixNano.CompareAndSwap(last, nowNano) {
			prevLast = last
			break
		}
	}

	h.rebindMu.Lock()
	hopped := h.performPortHopLocked(qc, nowNano)
	h.rebindMu.Unlock()
	if !hopped {
		h.lastReactiveHopUnixNano.CompareAndSwap(nowNano, prevLast)
		return false
	}
	return true
}

func (h *Hysteria2) nextReactiveHopDelay(qc *quic.Conn, unanswered time.Duration) time.Duration {
	hopThreshold := h.hopThresholdForConn(qc)
	if !h.canReactivePortHop() || hopThreshold <= 0 {
		return 0
	}
	if unanswered < hopThreshold {
		return max(10*time.Millisecond, hopThreshold-unanswered)
	}
	cooldown := h.hopCooldown()
	if cooldown <= 0 {
		return max(10*time.Millisecond, hopThreshold)
	}
	if last := h.lastReactiveHopUnixNano.Load(); last > 0 {
		elapsed := time.Duration(time.Now().UnixNano() - last)
		if elapsed < cooldown {
			return max(10*time.Millisecond, cooldown-elapsed)
		}
		return 10 * time.Millisecond
	}
	return max(10*time.Millisecond, cooldown)
}

func (h *Hysteria2) watchReactivePortHop(qc *quic.Conn) {
	if !h.canReactivePortHop() || qc == nil {
		return
	}
	wakeCh := h.reactiveWakeCh
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer func() {
		h.reactiveWatcherIdle.Store(false)
		timer.Stop()
	}()

	for {
		if qc.Context().Err() != nil || h.activeQuicConn.Load() != qc {
			return
		}
		pktsBefore := qc.ConnectionStats().PacketsSent
		unanswered := qc.UnansweredAckElicitingDuration()
		if unanswered <= 0 {
			h.reactiveWatcherIdle.Store(true)
			unanswered = qc.UnansweredAckElicitingDuration()
			if unanswered <= 0 && qc.ConnectionStats().PacketsSent == pktsBefore {
				// 0 Hz idle park: zero timer wakeups until an outbound packet is sent.
				select {
				case <-qc.Context().Done():
					return
				case <-wakeCh:
					if qc.Context().Err() != nil || h.activeQuicConn.Load() != qc {
						return
					}
					h.reactiveWatcherLoops.Add(1)
					unanswered = qc.UnansweredAckElicitingDuration()
				}
			} else {
				h.reactiveWatcherIdle.Store(false)
			}
		}

		wait := h.nextReactiveHopDelay(qc, unanswered)
		if wait <= 0 {
			wait = max(10*time.Millisecond, h.hopThresholdForConn(qc))
		}
		timer.Reset(wait)
		select {
		case <-qc.Context().Done():
			return
		case <-timer.C:
			h.reactiveWatcherLoops.Add(1)
			if qc.Context().Err() != nil || h.activeQuicConn.Load() != qc {
				return
			}
			h.maybeReactivePortHop(qc)
		}
	}
}

func (h *Hysteria2) evictQUICConn(qc *quic.Conn) {
	if qc == nil {
		return
	}
	if h.activeQuicConn.CompareAndSwap(qc, nil) && h.option != nil {
		resolver.EvictProxyHost(h.option.Server)
	}
	_ = qc.CloseWithError(0, "dead path")
}

func (h *Hysteria2) maybeEvictServerDNSOnDialFailure(ctxAliveBeforeDial bool, ctx context.Context, err error) {
	if err == nil || !ctxAliveBeforeDial || h == nil || h.option == nil {
		return
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, errHY2TransportReset) {
		return
	}
	if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil {
		return
	}
	resolver.EvictProxyHost(h.option.Server)
}

func (h *Hysteria2) evictStaleQUICConn() {
	threshold := h.effectiveDeadPathTimeout()
	if threshold <= 0 {
		return
	}
	qc := h.activeQuicConn.Load()
	if qc == nil {
		return
	}
	if qc.Context().Err() != nil {
		h.activeQuicConn.CompareAndSwap(qc, nil)
		return
	}
	if qc.UnansweredAckElicitingDuration() >= threshold {
		h.evictQUICConn(qc)
	}
}

type Hysteria2Option struct {
	BasicOption
	Name              string     `proxy:"name"`
	Server            string     `proxy:"server"`
	Port              int        `proxy:"port,omitempty"`
	Ports             string     `proxy:"ports,omitempty"`
	HopInterval       string     `proxy:"hop-interval,omitempty"`
	Up                string     `proxy:"up,omitempty"`
	Down              string     `proxy:"down,omitempty"`
	Password          string     `proxy:"password,omitempty"`
	Obfs              string     `proxy:"obfs,omitempty"`
	ObfsPassword      string     `proxy:"obfs-password,omitempty"`
	ObfsMinPacketSize int        `proxy:"obfs-min-packet-size,omitempty"`
	ObfsMaxPacketSize int        `proxy:"obfs-max-packet-size,omitempty"`
	SNI               string     `proxy:"sni,omitempty"`
	ECHOpts           ECHOptions `proxy:"ech-opts,omitempty"`
	SkipCertVerify    bool       `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify    string     `proxy:"name-cert-verify,omitempty"`
	Fingerprint       string     `proxy:"fingerprint,omitempty"`
	Certificate       string     `proxy:"certificate,omitempty"`
	PrivateKey        string     `proxy:"private-key,omitempty"`
	ALPN              []string   `proxy:"alpn,omitempty"`
	CWND              int        `proxy:"cwnd,omitempty"`
	BBRProfile        string     `proxy:"bbr-profile,omitempty"`
	UdpMTU            int        `proxy:"udp-mtu,omitempty"`
	HandshakeTimeout  int        `proxy:"handshake-timeout,omitempty"`
	YueConnTag        bool       `proxy:"yue-conn-tag,omitempty"`

	RealmOpts Hysteria2RealmOption `proxy:"realm-opts,omitempty"`

	// quic-go special config
	InitialStreamReceiveWindow     uint64 `proxy:"initial-stream-receive-window,omitempty"`
	MaxStreamReceiveWindow         uint64 `proxy:"max-stream-receive-window,omitempty"`
	InitialConnectionReceiveWindow uint64 `proxy:"initial-connection-receive-window,omitempty"`
	MaxConnectionReceiveWindow     uint64 `proxy:"max-connection-receive-window,omitempty"`
}

type Hysteria2RealmOption struct {
	Enable      bool     `proxy:"enable,omitempty"`
	ServerURL   string   `proxy:"server-url,omitempty"`
	Token       string   `proxy:"token,omitempty"`
	RealmID     string   `proxy:"realm-id,omitempty"`
	STUNServers []string `proxy:"stun-servers,omitempty"`

	// for ServerURL
	SNI            string   `proxy:"sni,omitempty"`
	SkipCertVerify bool     `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string   `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string   `proxy:"fingerprint,omitempty"`
	Certificate    string   `proxy:"certificate,omitempty"`
	PrivateKey     string   `proxy:"private-key,omitempty"`
	ALPN           []string `proxy:"alpn,omitempty"`
}

func (h *Hysteria2) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	h.acquireActivity()
	transferred := false
	defer func() {
		if !transferred {
			h.releaseActivity()
		}
	}()
	h.maybeReactivePortHop(h.activeQuicConn.Load())
	h.evictStaleQUICConn()
	if detach := h.attachProbeTrace(ctx); detach != nil {
		defer detach()
		if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil {
			probestage.RecordRelayNetAddrAttempt(ctx, qc.RemoteAddr())
		}
	}
	ctxAliveBeforeDial := ctx.Err() == nil
	c, err := h.client.DialConn(ctx, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		h.evictStaleQUICConn()
		h.maybeEvictServerDNSOnDialFailure(ctxAliveBeforeDial, ctx, err)
		if h.SupportsSafeDialRetry() {
			err = dialattempt.BeforeApplicationData(err)
		}
		return nil, err
	}
	if qc := h.activeQuicConn.Load(); qc != nil {
		probestage.RecordRelayNetAddr(ctx, qc.RemoteAddr())
	}
	transferred = true
	return NewConn(newHY2HandshakeStreamConn(c, h, h.activeQuicConn.Load(), h.effectiveDeadPathTimeout()), h), nil
}

func (h *Hysteria2) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = h.ResolveUDP(ctx, metadata); err != nil {
		if h.SupportsSafeDialRetry() {
			err = dialattempt.BeforeApplicationData(err)
		}
		return nil, err
	}
	h.acquireActivity()
	transferred := false
	defer func() {
		if !transferred {
			h.releaseActivity()
		}
	}()
	h.maybeReactivePortHop(h.activeQuicConn.Load())
	h.evictStaleQUICConn()
	if detach := h.attachProbeTrace(ctx); detach != nil {
		defer detach()
	}
	ctxAliveBeforeDial := ctx.Err() == nil
	pc, err := h.client.ListenPacket(ctx)
	if err != nil {
		h.evictStaleQUICConn()
		h.maybeEvictServerDNSOnDialFailure(ctxAliveBeforeDial, ctx, err)
		if h.SupportsSafeDialRetry() {
			err = dialattempt.BeforeApplicationData(err)
		}
		return nil, err
	}
	if pc == nil {
		err = errors.New("packetConn is nil")
		if h.SupportsSafeDialRetry() {
			err = dialattempt.BeforeApplicationData(err)
		}
		return nil, err
	}
	transferred = true
	return &hy2TrackedPacketConn{
		PacketConn: NewPacketConn(N.NewThreadSafePacketConn(pc), h),
		owner:      h,
	}, nil
}

// PreWarmTransport proactively establishes the multiplexed QUIC 1-RTT + /auth
// session via sing-quic's singleflight offer() with zero extra wire frames.
func (h *Hysteria2) PreWarmTransport(ctx context.Context) error {
	if h == nil || h.client == nil {
		return nil
	}
	deadTimeout := h.effectiveDeadPathTimeout()
	if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil &&
		(deadTimeout <= 0 || qc.UnansweredAckElicitingDuration() < deadTimeout) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	h.acquireActivity()
	defer h.releaseActivity()
	h.evictStaleQUICConn()
	ctxAliveBeforeDial := ctx.Err() == nil
	warmCtx, cancel := context.WithTimeout(ctx, hy2PreWarmTimeout)
	defer cancel()
	pc, err := h.client.ListenPacket(warmCtx)
	if pc != nil {
		_ = pc.Close()
	}
	if err != nil {
		if qc := h.activeQuicConn.Load(); qc != nil && qc.Context().Err() == nil {
			return nil
		}
		h.evictStaleQUICConn()
		h.maybeEvictServerDNSOnDialFailure(ctxAliveBeforeDial, ctx, err)
		return err
	}
	return nil
}

// ResetTransport evicts the active reusable QUIC session (and cancels any
// in-flight handshake bound to the old network path) without tearing down the
// outbound adapter or its TLS session cache, so the next DialContext or
// ListenPacketContext immediately establishes a fresh QUIC session and fresh
// BBR congestion state.
func (h *Hysteria2) ResetTransport() {
	h.stopIdleTimer()
	h.scavengeMu.Lock()
	h.lastReactiveHopUnixNano.Store(0)
	h.reactiveWatcherIdle.Store(false)
	if h.client != nil {
		_ = h.client.CloseWithError(errHY2TransportReset)
	}
	if qc := h.activeQuicConn.Swap(nil); qc != nil {
		_ = qc.CloseWithError(0, "network changed")
	}
	h.scavengeMu.Unlock()
}

// Close implements C.ProxyAdapter
func (h *Hysteria2) Close() error {
	h.idleTimerMu.Lock()
	h.idleTimerStopped = true
	if h.idleTimer != nil {
		h.idleTimer.Stop()
		h.idleTimer = nil
	}
	h.idleTimerMu.Unlock()

	h.scavengeMu.Lock()
	h.scavengeClosed = true
	h.scavengeMu.Unlock()

	h.watcherMu.Lock()
	h.closed = true
	qc := h.activeQuicConn.Swap(nil)
	h.watcherMu.Unlock()

	if qc != nil {
		_ = qc.CloseWithError(0, "proxy removed")
	}
	var err error
	if h.client != nil {
		err = h.client.CloseWithError(errors.New("proxy removed"))
	}
	h.watcherWG.Wait()
	return err
}

// ProxyInfo implements C.ProxyAdapter
func (h *Hysteria2) ProxyInfo() C.ProxyInfo {
	info := h.Base.ProxyInfo()
	info.DialerProxy = h.option.DialerProxy
	return info
}

func NewHysteria2(option Hysteria2Option) (*Hysteria2, error) {
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &Hysteria2{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Hysteria2,
			ProviderName: option.ProviderName,
			UDP:          true,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:             &option,
		deadPathTimeout:    hy2DeadPathTimeout,
		idleSessionTimeout: defaultHY2IdleSessionTimeout,
		reactiveWakeCh:     make(chan struct{}, 1),
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())

	var salamanderPassword string
	var geckoPassword string
	var geckoMinPacketSize, geckoMaxPacketSize int
	if len(option.Obfs) > 0 {
		if option.ObfsPassword == "" {
			return nil, errors.New("missing obfs password")
		}
		switch option.Obfs {
		case hysteria2.ObfsTypeSalamander:
			salamanderPassword = option.ObfsPassword
		case hysteria2.ObfsTypeGecko:
			var err error
			geckoMinPacketSize, geckoMaxPacketSize, err = normalizeGeckoPacketSizes(option.ObfsMinPacketSize, option.ObfsMaxPacketSize)
			if err != nil {
				return nil, err
			}
			geckoPassword = option.ObfsPassword
		default:
			return nil, fmt.Errorf("unknown obfs type: %s", option.Obfs)
		}
	}

	serverName := option.Server
	if option.SNI != "" {
		serverName = option.SNI
	}

	tlsConfig, err := ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: option.SkipCertVerify,
			MinVersion:         tls.VersionTLS13,
		},
		Fingerprint:    option.Fingerprint,
		NameCertVerify: option.NameCertVerify,
		Certificate:    option.Certificate,
		PrivateKey:     option.PrivateKey,
	})
	if err != nil {
		return nil, err
	}

	if option.ALPN != nil { // structure's Decode will ensure value not nil when input has value even it was set an empty array
		tlsConfig.NextProtos = option.ALPN
	}

	tlsClientConfig := tlsConfig
	// sing-quic always requests an early dial. The cache is what lets the next
	// connection send 0-RTT. One entry is enough: this outbound has one server.
	if tlsClientConfig.ClientSessionCache == nil {
		tlsClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	}
	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}

	option.UdpMTU = normalizeHY2UDPMTU(option.UdpMTU)

	quicConfig := &quic.Config{
		// Clamp QUIC datagrams to 1350 bytes and disable DPLPMTUD: cloud relay
		// hops with eth0 maxmtu 1450 (and PPPoE 1492 links) fragment 1452-byte
		// PMTUD probes instead of dropping them, so landing nodes ACK the
		// reassembled probe and lock data traffic into continuous IP fragmentation.
		InitialPacketSize:              hy2QuicInitialPacketSize,
		DisablePathMTUDiscovery:        true,
		InitialStreamReceiveWindow:     option.InitialStreamReceiveWindow,
		MaxStreamReceiveWindow:         option.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: option.InitialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     option.MaxConnectionReceiveWindow,
	}
	clampHY2ReceiveWindowsForGOOS(runtime.GOOS, quicConfig)

	var salamanderPSK []byte
	if salamanderPassword != "" {
		salamanderPSK = []byte(salamanderPassword)
	}
	var geckoPSK []byte
	if geckoPassword != "" {
		geckoPSK = []byte(geckoPassword)
	}
	outbound.salamanderPSK = salamanderPSK
	outbound.geckoPSK = geckoPSK
	outbound.geckoMinPacketSize = geckoMinPacketSize
	outbound.geckoMaxPacketSize = geckoMaxPacketSize
	packetListener := newHY2PacketDialer(outbound.dialer)

	clientOptions := hysteria2.ClientOptions{
		Context:            context.TODO(),
		Logger:             log.SingLogger,
		SendBPS:            utils.StringToBps(option.Up),
		ReceiveBPS:         utils.StringToBps(option.Down),
		SalamanderPassword: "", // wrapped in QuicDialer via wrapSalamanderPacketConn for SIMD + socket opt passthrough
		GeckoPassword:      "", // wrapped in QuicDialer via wrapGeckoPacketConn for SIMD + 0-alloc + socket opt passthrough
		GeckoMinPacketSize: geckoMinPacketSize,
		GeckoMaxPacketSize: geckoMaxPacketSize,
		Password:           yueHysteria2Password(option.Password, option.YueConnTag),
		TLSConfig:          tlsClientConfig,
		QUICConfig:         quicConfig,
		UDPDisabled:        false,
		UdpMTU:             option.UdpMTU,
		ServerAddress:      M.ParseSocksaddr(addr),
		PacketListener:     packetListener,
		QuicDialer: qtls.QuicDialerFunc(func(ctx context.Context, addr string, dialer qtls.PacketDialer, tlsCfg *tls.Config, cfg *quic.Config, early bool) (net.PacketConn, *quic.Conn, error) {
			dialCtx, endOfferTrace := outbound.beginOfferProbeTrace(ctx)
			defer endOfferTrace()
			err := echConfig.ClientHandle(dialCtx, tlsCfg)
			if err != nil {
				return nil, nil, err
			}
			wrappedDialer := qtls.PacketDialerFunc(func(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
				pc, err := dialer.ListenPacket(ctx, network, address, rAddrPort)
				if err != nil {
					return nil, err
				}
				quic.ConfigurePacketConnBuffers(unwrapHY2RawPacketConn(pc))
				return outbound.wrapSessionPacketConn(pc), nil
			})
			dialCfg := cfg
			if dialCfg == nil {
				dialCfg = quicConfig
			}
			if !dialCfg.DisablePathMTUDiscovery || dialCfg.InitialPacketSize != hy2QuicInitialPacketSize || hy2ReceiveWindowsNeedNormalize(runtime.GOOS, dialCfg) {
				cloned := dialCfg.Clone()
				cloned.InitialPacketSize = hy2QuicInitialPacketSize
				cloned.DisablePathMTUDiscovery = true
				clampHY2ReceiveWindowsForGOOS(runtime.GOOS, cloned)
				dialCfg = cloned
			}
			pc, qc, err := common.DialQuic(dialCtx, addr, outbound.DialOptions(), wrappedDialer, tlsCfg, dialCfg, common.DialQuicOption{Early: early})
			if err == nil && qc != nil {
				outbound.lastReactiveHopUnixNano.Store(0)
				outbound.reactiveWatcherIdle.Store(false)
				outbound.watcherMu.Lock()
				if outbound.closed {
					outbound.watcherMu.Unlock()
					_ = qc.CloseWithError(0, "proxy removed")
				} else {
					outbound.activeQuicConn.Store(qc)
					if outbound.canReactivePortHop() {
						outbound.watcherWG.Add(1)
						go func() {
							defer outbound.watcherWG.Done()
							outbound.watchReactivePortHop(qc)
						}()
					}
					outbound.watcherMu.Unlock()
					outbound.maybeArmIdleTimer()
				}
			}
			return pc, qc, err
		}),
		SetBBRCongestion: func(quicConn *quic.Conn) {
			common.SetCongestionController(quicConn, "bbr", normalizeHY2InitialCWND(runtime.GOOS, option.CWND), option.BBRProfile)
		},
		HandshakeTimeout: normalizeHY2HandshakeTimeout(option.HandshakeTimeout),
	}

	var serverPorts []uint16
	if option.Ports != "" {
		ranges, err := utils.NewUnsignedRanges[uint16](option.Ports)
		if err != nil {
			return nil, err
		}
		ranges.Merge().Range(func(port uint16) bool {
			serverPorts = append(serverPorts, port)
			return true
		})
		if len(serverPorts) > 0 {
			hopRange, err := utils.NewUnsignedRange[uint64](option.HopInterval)
			if err != nil {
				return nil, err
			}
			start, end := hopRange.Start(), hopRange.End()
			if start == 0 {
				start = defaultHopInterval
			} else if start < minHopInterval {
				start = minHopInterval
			}
			if end < start {
				end = start
			}
			if !outbound.canReactivePortHop() {
				clientOptions.HopInterval = time.Duration(start) * time.Second
				clientOptions.HopIntervalMax = time.Duration(end) * time.Second
			}
			clientOptions.ServerPorts = serverPorts
		}
	}
	outbound.serverPorts = serverPorts
	if option.Port == 0 && len(serverPorts) == 0 {
		return nil, errors.New("invalid port")
	}

	if option.RealmOpts.Enable {
		httpTLSClientConfig, err := ca.GetTLSConfig(ca.Option{
			TLSConfig: &tls.Config{
				ServerName:         option.RealmOpts.SNI,
				InsecureSkipVerify: option.RealmOpts.SkipCertVerify,
				NextProtos:         option.RealmOpts.ALPN,
			},
			Fingerprint:    option.RealmOpts.Fingerprint,
			NameCertVerify: option.RealmOpts.NameCertVerify,
			Certificate:    option.RealmOpts.Certificate,
			PrivateKey:     option.RealmOpts.PrivateKey,
		})
		if err != nil {
			return nil, err
		}
		clientOptions.RealmOptions = &realm.Options{
			ServerURL:   option.RealmOpts.ServerURL,
			Token:       option.RealmOpts.Token,
			RealmID:     option.RealmOpts.RealmID,
			STUNServers: option.RealmOpts.STUNServers,
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					DialContext:     outbound.dialer.DialContext,
					TLSClientConfig: httpTLSClientConfig,
					// from http.DefaultTransport
					ForceAttemptHTTP2:     true,
					MaxIdleConns:          100,
					IdleConnTimeout:       90 * time.Second,
					TLSHandshakeTimeout:   10 * time.Second,
					ExpectContinueTimeout: 1 * time.Second,
				},
			},
			Resolver: func(ctx context.Context, host string, ipv4, ipv6 bool) ([]netip.Addr, error) {
				if ipv4 && !ipv6 {
					return resolver.LookupIPv4WithResolver(ctx, host, resolver.ProxyServerHostResolver)
				} else if ipv6 && !ipv4 {
					return resolver.LookupIPv6WithResolver(ctx, host, resolver.ProxyServerHostResolver)
				}
				return resolver.LookupIPWithResolver(ctx, host, resolver.ProxyServerHostResolver)
			},
			Logger: log.SingLogger,
		}
	}

	client, err := hysteria2.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	// sing-quic's hysteria2.NewClient unconditionally resets
	// quicConfig.DisablePathMTUDiscovery = false on windows/linux/android/darwin;
	// restore true on the shared *quic.Config so PMTUD stays disabled on every OS,
	// and re-enforce the iOS receive-window ceilings after NewClient fills zeros.
	quicConfig.DisablePathMTUDiscovery = true
	clampHY2ReceiveWindowsForGOOS(runtime.GOOS, quicConfig)
	outbound.quicConfig = quicConfig
	outbound.client = client

	return outbound, nil
}
