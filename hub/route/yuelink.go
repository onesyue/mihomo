package route

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/recoveryprobe"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
)

var (
	yueLinkRecoveryReadyOverride atomic.Pointer[func() bool]
	yueLinkRecoveryEngine        = recoveryprobe.New(tunnel.GetProxy, isYueLinkRecoveryReady)
)

func isYueLinkRecoveryReady() bool {
	if fnPtr := yueLinkRecoveryReadyOverride.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)()
	}
	return tunnel.Status() == tunnel.Running
}

// SetYueLinkRecoveryReady allows an embedding FFI host (e.g., core/hub.go) to
// supply its own atomic running predicate; passing nil restores standalone
// tunnel.Status() == tunnel.Running readiness.
func SetYueLinkRecoveryReady(ready func() bool) {
	if ready == nil {
		yueLinkRecoveryReadyOverride.Store(nil)
		return
	}
	fn := ready
	yueLinkRecoveryReadyOverride.Store(&fn)
}

// RegisterYueLinkRoutes mounts YueLink's native recovery probe and network
// handoff endpoints inside the authenticated external-controller router so both
// embedded FFI builds and standalone desktop service binaries (yuelink-mihomo)
// expose identical routes without overlay divergence.
func RegisterYueLinkRoutes(r chi.Router) {
	r.Post("/yuelink/recovery/probe", yueLinkRecoveryEngine.ServeHTTP)
	r.Post("/yuelink/recovery/quic-dns-reset", postYueLinkQuicDNSReset)
	r.Post("/yuelink/network/changed", postYueLinkNetworkChanged)
	r.Post("/yuelink/memory/scavenge", postYueLinkMemoryScavenge)
	r.Post("/yuelink/runtime/suspend", postYueLinkRuntimeSuspend)
	r.Get("/yuelink/diagnostics", getYueLinkDiagnostics)
	r.Get("/yuelink/rules/match", getYueLinkRuleMatch)
}

type yueLinkDiagnosticsSnapshot struct {
	Hy2PortHops        uint64 `json:"hy2_port_hops"`
	GroupFastFailovers uint64 `json:"group_fast_failovers"`
	UploadTotal        int64  `json:"uploadTotal"`
	DownloadTotal      int64  `json:"downloadTotal"`
	ProxyUploadTotal   int64  `json:"proxyUploadTotal"`
	ProxyDownloadTotal int64  `json:"proxyDownloadTotal"`
}

func getYueLinkDiagnostics(w http.ResponseWriter, r *http.Request) {
	up, down := statistic.DefaultManager.Total()
	proxyUp, proxyDown := statistic.DefaultManager.ProxyTotal()
	render.JSON(w, r, yueLinkDiagnosticsSnapshot{
		Hy2PortHops:        statistic.Hy2PortHops(),
		GroupFastFailovers: statistic.GroupFastFailovers(),
		UploadTotal:        up,
		DownloadTotal:      down,
		ProxyUploadTotal:   proxyUp,
		ProxyDownloadTotal: proxyDown,
	})
}

// YueLinkRuleMatchResponse is the JSON payload returned by GET /yuelink/rules/match.
type YueLinkRuleMatchResponse struct {
	Host        string   `json:"host"`
	Network     string   `json:"network"`
	Port        uint16   `json:"port"`
	Mode        string   `json:"mode"`
	RuleType    string   `json:"ruleType"`
	RulePayload string   `json:"rulePayload"`
	Adapter     string   `json:"adapter"`
	Chain       []string `json:"chain"`
	Leaf        string   `json:"leaf"`
}

type parsedRuleMatchQuery struct {
	host    string
	addr    netip.Addr
	port    uint16
	network string
	netEnum C.NetWork
}

func parseRuleMatchQuery(rawQuery string) (parsedRuleMatchQuery, error) {
	var out parsedRuleMatchQuery
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return out, errors.New("invalid query string")
	}

	out.network = "tcp"
	out.netEnum = C.TCP
	if netVals, ok := values["network"]; ok {
		if len(netVals) != 1 {
			return out, errors.New("invalid network")
		}
		switch strings.ToLower(strings.TrimSpace(netVals[0])) {
		case "tcp":
			out.network = "tcp"
			out.netEnum = C.TCP
		case "udp":
			out.network = "udp"
			out.netEnum = C.UDP
		default:
			return out, errors.New("invalid network")
		}
	}

	out.port = 443
	hasExplicitPort := false
	if portVals, ok := values["port"]; ok {
		if len(portVals) != 1 {
			return out, errors.New("invalid port")
		}
		parsedPort, parseErr := strconv.ParseUint(strings.TrimSpace(portVals[0]), 10, 16)
		if parseErr != nil || parsedPort == 0 {
			return out, errors.New("invalid port")
		}
		out.port = uint16(parsedPort)
		hasExplicitPort = true
	}

	hostVals, ok := values["host"]
	if !ok || len(hostVals) != 1 {
		return out, errors.New("missing or invalid host")
	}
	rawHost := strings.TrimSpace(hostVals[0])
	if rawHost == "" || len(rawHost) > 255 {
		return out, errors.New("invalid host")
	}
	for _, ch := range rawHost {
		if ch <= 0x20 || ch == 0x7f {
			return out, errors.New("invalid host")
		}
	}
	if strings.ContainsAny(rawHost, "/\\?#@%<>\"'`{}|^") {
		return out, errors.New("invalid host")
	}

	var (
		inlinePort    uint16
		hasInlinePort bool
	)

	if ip, ipErr := netip.ParseAddr(rawHost); ipErr == nil {
		ip = ip.Unmap()
		out.addr = ip
		out.host = ip.String()
	} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		inner := rawHost[1 : len(rawHost)-1]
		ip, bracketErr := netip.ParseAddr(inner)
		if bracketErr != nil || !ip.Is6() {
			return out, errors.New("invalid host")
		}
		ip = ip.Unmap()
		out.addr = ip
		out.host = ip.String()
	} else if strings.Contains(rawHost, ":") || strings.ContainsAny(rawHost, "[]") {
		h, p, splitErr := net.SplitHostPort(rawHost)
		if splitErr != nil || h == "" || p == "" {
			return out, errors.New("invalid host")
		}
		parsedInlinePort, portErr := strconv.ParseUint(p, 10, 16)
		if portErr != nil || parsedInlinePort == 0 {
			return out, errors.New("invalid port in host")
		}
		inlinePort = uint16(parsedInlinePort)
		hasInlinePort = true

		if strings.HasPrefix(rawHost, "[") {
			ip, bracketErr := netip.ParseAddr(h)
			if bracketErr != nil || !ip.Is6() {
				return out, errors.New("invalid host")
			}
			ip = ip.Unmap()
			out.addr = ip
			out.host = ip.String()
		} else if ip, ipErr := netip.ParseAddr(h); ipErr == nil {
			ip = ip.Unmap()
			out.addr = ip
			out.host = ip.String()
		} else {
			domain, domErr := normalizeRuleMatchDomain(h)
			if domErr != nil {
				return out, domErr
			}
			out.host = domain
		}
	} else {
		domain, domErr := normalizeRuleMatchDomain(rawHost)
		if domErr != nil {
			return out, domErr
		}
		out.host = domain
	}

	if !hasExplicitPort && hasInlinePort {
		out.port = inlinePort
	}
	return out, nil
}

func normalizeRuleMatchDomain(raw string) (string, error) {
	domain := strings.TrimSuffix(raw, ".")
	if domain == "" || len(domain) > 253 {
		return "", errors.New("invalid domain")
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return "", errors.New("invalid domain")
	}
	if strings.ContainsAny(domain, ":[]") {
		return "", errors.New("invalid domain")
	}

	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid domain")
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain")
		}
	}

	// Reject malformed IPv4 literals (e.g. "256.0.0.1", "999.999.999.999") or
	// bare numeric strings ("12345"): RFC 1123 TLDs cannot be all ASCII digits.
	lastLabel := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(lastLabel); i++ {
		if lastLabel[i] < '0' || lastLabel[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", errors.New("invalid domain")
	}

	return strings.ToLower(domain), nil
}

func getYueLinkRuleMatch(w http.ResponseWriter, r *http.Request) {
	parsed, err := parseRuleMatchQuery(r.URL.RawQuery)
	if err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}

	meta := &C.Metadata{
		NetWork: parsed.netEnum,
		Type:    C.INNER,
		DstPort: parsed.port,
	}
	if parsed.addr.IsValid() {
		meta.DstIP = parsed.addr
	} else {
		meta.Host = parsed.host
	}

	res := tunnel.InspectRuleMatch(meta)
	render.JSON(w, r, YueLinkRuleMatchResponse{
		Host:        parsed.host,
		Network:     parsed.network,
		Port:        parsed.port,
		Mode:        res.Mode.String(),
		RuleType:    res.RuleType,
		RulePayload: res.RulePayload,
		Adapter:     res.Adapter,
		Chain:       res.Chain,
		Leaf:        res.Leaf,
	})
}

// staleConnectionSweeper drains pre-switch tracked connections on at most one
// coalescing background goroutine (0 Hz when idle), deduplicating by
// tracker.ID() so HTTP handlers return in <1 ms without blocking on wedged
// socket teardowns or closing post-switch newly dialed/pre-warmed sockets.
type staleConnectionSweeper struct {
	mu      sync.Mutex
	pending []statistic.Tracker
	running bool
}

var networkChangeConnSweeper staleConnectionSweeper

func (s *staleConnectionSweeper) enqueue(trackers []statistic.Tracker) {
	if len(trackers) == 0 {
		return
	}
	s.mu.Lock()
	s.pending = append(s.pending, trackers...)
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	go s.run()
}

func (s *staleConnectionSweeper) run() {
	seen := make(map[string]struct{})
	for {
		s.mu.Lock()
		if len(s.pending) == 0 {
			s.running = false
			s.mu.Unlock()
			return
		}
		batch := s.pending
		s.pending = nil
		s.mu.Unlock()

		for _, tracker := range batch {
			if tracker == nil {
				continue
			}
			if id := tracker.ID(); id != "" {
				if _, dup := seen[id]; dup {
					continue
				}
				seen[id] = struct{}{}
			}
			_ = tracker.Close()
		}
	}
}

func snapshotTrackedConnections() []statistic.Tracker {
	var trackers []statistic.Tracker
	statistic.DefaultManager.Range(func(c statistic.Tracker) bool {
		trackers = append(trackers, c)
		return true
	})
	return trackers
}

func preWarmActiveOutboundsIfReady() {
	if !isYueLinkRecoveryReady() {
		return
	}
	go func() {
		if isYueLinkRecoveryReady() {
			tunnel.PreWarmActiveOutbounds()
		}
	}()
}

func postYueLinkQuicDNSReset(w http.ResponseWriter, r *http.Request) {
	tunnel.ResetOutboundTransportsAndDNS()
	preWarmActiveOutboundsIfReady()
	render.NoContent(w, r)
}

func postYueLinkNetworkChanged(w http.ResponseWriter, r *http.Request) {
	stale := snapshotTrackedConnections()
	tunnel.ResetOutboundTransportsAndDNS()
	networkChangeConnSweeper.enqueue(stale)
	preWarmActiveOutboundsIfReady()
	render.NoContent(w, r)
}

const yueLinkMemoryScavengeCooldown = 30 * time.Second

type yueLinkMemoryScavengeOKResponse struct {
	Status            string `json:"status"`
	HeapInuseBytes    uint64 `json:"heap_inuse_bytes"`
	HeapReleasedBytes uint64 `json:"heap_released_bytes"`
}

type yueLinkMemoryScavengeThrottledResponse struct {
	Status string `json:"status"`
}

type yueLinkMemoryScavenger struct {
	mu             sync.Mutex
	running        bool
	lastScavengeAt time.Time
	cooldown       time.Duration
	now            func() time.Time
	collect        func()
}

var yueLinkDefaultMemoryScavenger = &yueLinkMemoryScavenger{
	cooldown: yueLinkMemoryScavengeCooldown,
}

func (s *yueLinkMemoryScavenger) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *yueLinkMemoryScavenger) effectiveCooldown() time.Duration {
	if s.cooldown > 0 {
		return s.cooldown
	}
	return yueLinkMemoryScavengeCooldown
}

func (s *yueLinkMemoryScavenger) tryScavenge() (admitted bool, heapInuse uint64, heapReleased uint64) {
	s.mu.Lock()
	now := s.clock()
	if s.running || (!s.lastScavengeAt.IsZero() && now.Sub(s.lastScavengeAt) < s.effectiveCooldown()) {
		s.mu.Unlock()
		return false, 0, 0
	}
	s.running = true
	s.lastScavengeAt = now
	collectFn := s.collect
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if end := s.clock(); end.After(s.lastScavengeAt) {
			s.lastScavengeAt = end
		}
		s.running = false
		s.mu.Unlock()
	}()

	if collectFn != nil {
		collectFn()
	} else {
		runtime.GC()
		debug.FreeOSMemory()
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return true, ms.HeapInuse, ms.HeapReleased
}

func postYueLinkMemoryScavenge(w http.ResponseWriter, r *http.Request) {
	admitted, heapInuse, heapReleased := yueLinkDefaultMemoryScavenger.tryScavenge()
	if !admitted {
		render.JSON(w, r, yueLinkMemoryScavengeThrottledResponse{
			Status: "throttled",
		})
		return
	}
	render.JSON(w, r, yueLinkMemoryScavengeOKResponse{
		Status:            "ok",
		HeapInuseBytes:    heapInuse,
		HeapReleasedBytes: heapReleased,
	})
}

type yueLinkRuntimeSuspendRequest struct {
	Suspended *bool `json:"suspended"`
}

type yueLinkRuntimeSuspendResponse struct {
	Suspended bool `json:"suspended"`
}

func postYueLinkRuntimeSuspend(w http.ResponseWriter, r *http.Request) {
	var req yueLinkRuntimeSuspendRequest
	if err := render.DecodeJSON(r.Body, &req); err != nil || req.Suspended == nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	provider.SetHealthChecksSuspended(*req.Suspended)
	render.JSON(w, r, yueLinkRuntimeSuspendResponse{
		Suspended: provider.HealthChecksSuspended(),
	})
}
