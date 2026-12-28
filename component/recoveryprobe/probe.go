// Package recoveryprobe performs one bounded, explicitly requested native health episode.
// It never installs groups or schedules periodic background checks.
package recoveryprobe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/probestage"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/dns"
)

const maxAttempts = 3
const MaxHints = 128
const maxFamilyFailures = 3
const maxScope = 4096

var episodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var errScope = errors.New("invalid recovery scope")

type Selection struct {
	Group     string `json:"group"`
	Selection string `json:"selection"`
}

type Candidate struct {
	Group      string  `json:"group"`
	Node       string  `json:"node"`
	OuterGroup *string `json:"outer_group"`
}

type Request struct {
	Schema      int         `json:"schema"`
	Episode     string      `json:"episode"`
	Root        string      `json:"root"`
	Current     Selection   `json:"current"`
	ProbeTarget string      `json:"probe_target"`
	Candidates  []Candidate `json:"candidates"`
	Commit      *bool       `json:"commit,omitempty"`
	DryRun      bool        `json:"dry_run,omitempty"`
}

func (r Request) shouldCommit() bool {
	if r.DryRun {
		return false
	}
	if r.Commit != nil {
		return *r.Commit
	}
	return true
}

type Result struct {
	Schema             int            `json:"schema"`
	Episode            string         `json:"episode"`
	Status             string         `json:"status"`
	Route              []Selection    `json:"route"`
	CheckedThisEpisode bool           `json:"checked_this_episode"`
	Attempted          int            `json:"attempted"`
	Failed             int            `json:"failed"`
	Eligible           int            `json:"eligible"`
	Unattempted        int            `json:"unattempted"`
	ProtocolAttempts   map[string]int `json:"protocol_attempts"`
	DNSMS              *int64         `json:"dns_ms,omitempty"`
	ConnectMS          *int64         `json:"connect_ms,omitempty"`
	TLSMS              *int64         `json:"tls_ms,omitempty"`
	TTFBMS             *int64         `json:"ttfb_ms,omitempty"`
	TotalMS            *int64         `json:"total_ms,omitempty"`
	FailureStage       string         `json:"failure_stage,omitempty"`
}

func (r *Result) applyWaterfall(wf probestage.Waterfall, failureStage string) {
	r.DNSMS = wf.DNSMS
	r.ConnectMS = wf.ConnectMS
	r.TLSMS = wf.TLSMS
	r.TTFBMS = wf.TTFBMS
	r.TotalMS = wf.TotalMS
	r.FailureStage = failureStage
}

// Engine uses the current native configuration, not client-supplied completeness.
// Its test seams cannot be changed by HTTP requests.
type Engine struct {
	lookup         func(string) (C.Proxy, bool)
	ready          func() bool
	target         string
	probeTimeout   time.Duration
	episodeTimeout time.Duration
	pause          func() time.Duration
	mu             sync.Mutex
	active         bool
	recent         []string
}

func New(lookup func(string) (C.Proxy, bool), ready func() bool) *Engine {
	return &Engine{
		lookup:         lookup,
		ready:          ready,
		target:         C.DefaultTestURL,
		probeTimeout:   5 * time.Second,
		episodeTimeout: 50 * time.Second,
		pause:          func() time.Duration { return time.Duration(80+rand.IntN(120)) * time.Millisecond },
	}
}

// SetTargetForTest overrides the probe URL in unit tests.
func (e *Engine) SetTargetForTest(target string) {
	e.target = target
}

// SetPauseForTest overrides the inter-probe jitter function in unit tests.
func (e *Engine) SetPauseForTest(pause func() time.Duration) {
	e.pause = pause
}

// SetReadyForTest overrides the readiness predicate in unit tests.
func (e *Engine) SetReadyForTest(ready func() bool) {
	e.ready = ready
}

// SetEpisodeTimeoutForTest overrides the episode deadline in unit tests.
func (e *Engine) SetEpisodeTimeoutForTest(timeout time.Duration) {
	e.episodeTimeout = timeout
}

func emptyResult(episode, status string) Result {
	return Result{
		Schema:           1,
		Episode:          episode,
		Status:           status,
		Route:            []Selection{},
		ProtocolAttempts: map[string]int{"vless": 0, "hysteria2": 0},
	}
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request Request
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeResult(w, http.StatusBadRequest, emptyResult("", "invalid_request"))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeResult(w, http.StatusBadRequest, emptyResult("", "invalid_request"))
		return
	}
	result := e.Probe(r.Context(), request)
	status := http.StatusOK
	switch result.Status {
	case "invalid_request", "invalid_scope":
		status = http.StatusUnprocessableEntity
	case "busy", "duplicate", "stale":
		status = http.StatusConflict
	case "unavailable":
		status = http.StatusServiceUnavailable
	}
	writeResult(w, status, result)
}

func writeResult(w http.ResponseWriter, status int, result Result) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}

func validRequest(r Request) bool {
	if r.Schema != 1 || !episodePattern.MatchString(r.Episode) || r.Root == "" ||
		r.Current.Group == "" || r.Current.Selection == "" ||
		r.ProbeTarget != "default-204" || len(r.Candidates) > MaxHints ||
		(r.DryRun && r.Commit != nil && *r.Commit) {
		return false
	}
	seen := make(map[routeKey]bool, len(r.Candidates))
	for _, c := range r.Candidates {
		key := routeKey{c.Group, c.Node}
		if c.Group == "" || c.Node == "" || seen[key] || (c.OuterGroup != nil && *c.OuterGroup == "") {
			return false
		}
		seen[key] = true
	}
	return true
}

func (e *Engine) admit(episode string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active {
		return "busy"
	}
	for _, old := range e.recent {
		if old == episode {
			return "duplicate"
		}
	}
	e.active = true
	return ""
}

func (e *Engine) release(episode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.active = false
	e.recent = append(e.recent, episode)
	if len(e.recent) > 32 {
		e.recent = e.recent[len(e.recent)-32:]
	}
}

func (e *Engine) Probe(parent context.Context, request Request) Result {
	result := emptyResult(request.Episode, "invalid_request")
	if !validRequest(request) {
		result.Episode = ""
		return result
	}
	if status := e.admit(request.Episode); status != "" {
		result.Status = status
		return result
	}
	defer e.release(request.Episode)
	ctx, cancel := context.WithTimeout(parent, e.episodeTimeout)
	defer cancel()
	if episodeExpired(ctx, cancel) {
		result.Status = interrupted(parent)
		return result
	}
	if !e.ready() {
		result.Status = "unavailable"
		return result
	}
	scope, err := e.snapshot(request)
	if err != nil {
		result.Status = "invalid_scope"
		return result
	}
	result.Eligible, result.Unattempted = len(scope.eligible), len(scope.eligible)
	if result.Eligible == 0 {
		result.Status = "unavailable"
		return result
	}
	failures := make(map[string]int)
	attempted := make([]C.Proxy, 0, maxAttempts)
	seenRoutes := make(map[routeKey]bool, len(request.Candidates))
	attemptedProxies := make(map[C.Proxy]bool, maxAttempts)
	currentKey := routeKey{request.Current.Group, request.Current.Selection}
	currentProxy := scope.routes[currentKey]
	var lastWaterfall probestage.Waterfall
	var lastFailureStage string
	for _, candidate := range request.Candidates {
		key := routeKey{candidate.Group, candidate.Node}
		if key == currentKey || seenRoutes[key] {
			continue
		}
		seenRoutes[key] = true
		if result.Attempted >= maxAttempts {
			break
		}
		proxy := scope.routes[key]
		if proxy == nil || proxy == currentProxy || attemptedProxies[proxy] {
			continue
		}
		family := protocol(proxy)
		if family == "" || failures[family] >= maxFamilyFailures {
			continue
		}
		if episodeExpired(ctx, cancel) || (result.Attempted > 0 && !wait(ctx, cancel, e.pause())) {
			result.Status = interrupted(parent)
			return result
		}
		if !e.current(request, scope) {
			result.Status = "stale"
			return result
		}
		probeCtx, stop := context.WithTimeout(ctx, e.probeTimeout)
		probeCtx, stages := probestage.New(probeCtx)
		_, probeErr := proxy.URLTest(probeCtx, e.target, utils.IntRanges[uint16]{utils.NewRange(uint16(204), uint16(204))})
		probeCancelled := episodeExpired(probeCtx, stop)
		stop()
		attempted = append(attempted, proxy)
		attemptedProxies[proxy] = true
		result.Attempted++
		result.Unattempted--
		result.ProtocolAttempts[family]++
		if episodeExpired(ctx, cancel) {
			result.Status = interrupted(parent)
			return result
		}
		if !e.current(request, scope) {
			result.Status = "stale"
			return result
		}
		alive := proxy.AliveForTestUrl(e.target)
		if probeErr != nil || probeCancelled || !alive {
			failures[family]++
			result.Failed++
			lastWaterfall = stages.Waterfall()
			lastFailureStage = classifyRecoveryFailure(stages, probeErr, !alive)
			continue
		}
		// Untested nodes default to alive. Admit ONLY this episode's attempted
		// members, and never call fallback.Now when every member is dead.
		chosen, chooseErr := ChooseHealthy(attempted, e.target)
		if chooseErr != nil || chosen != proxy.Name() || !proxy.AliveForTestUrl(e.target) {
			result.Status = "stale"
			return result
		}
		if episodeExpired(ctx, cancel) {
			result.Status = interrupted(parent)
			return result
		}
		if !e.current(request, scope) {
			result.Status = "stale"
			return result
		}
		if request.shouldCommit() {
			if !commitSelection(scope, candidate) {
				result.Status = "stale"
				return result
			}
		} else if !canCommitSelection(scope, candidate) {
			result.Status = "stale"
			return result
		}
		result.Status, result.CheckedThisEpisode = "healthy_candidate", true
		result.Route = []Selection{{Group: candidate.Group, Selection: candidate.Node}}
		if candidate.OuterGroup != nil {
			result.Route = append(result.Route, Selection{Group: *candidate.OuterGroup, Selection: candidate.Group})
		}
		result.applyWaterfall(stages.Waterfall(), "")
		return result
	}
	if episodeExpired(ctx, cancel) {
		result.Status = interrupted(parent)
		return result
	}
	if !e.current(request, scope) {
		result.Status = "stale"
		return result
	}
	if result.Attempted == 0 {
		result.Status = "unavailable"
		return result
	}
	result.Status = "budget_exhausted"
	if result.Failed == result.Eligible && result.Unattempted == 0 {
		result.Status, result.CheckedThisEpisode = "exhausted", true
	}
	result.applyWaterfall(lastWaterfall, lastFailureStage)
	return result
}

func classifyRecoveryFailure(stages *probestage.Trace, err error, statusFailed bool) string {
	stage := "unknown"
	if stages != nil {
		stage = stages.FailureStage()
	}
	if (stage == "unknown" || stage == "tcp_connect") && isRecoveryDNSFailure(err) {
		return "dns"
	}
	if stage != "unknown" {
		return stage
	}
	if stages == nil || !stages.HasWaterfall() {
		return ""
	}
	wf := stages.Waterfall()
	switch wf.LastPhase {
	case probestage.WaterfallTTFB:
		return "target_response"
	case probestage.WaterfallTLS:
		return "tls_handshake"
	case probestage.WaterfallConnect:
		return "tcp_connect"
	case probestage.WaterfallDNS:
		return "dns"
	}
	if statusFailed && err == nil {
		return "target_response"
	}
	return "unknown"
}

func isRecoveryDNSFailure(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	if errors.Is(err, resolver.ErrIPNotFound) || errors.Is(err, dns.ErrAllRequestsFailed) {
		return true
	}
	return strings.Contains(err.Error(), dns.ErrAllRequestsFailed.Error())
}

func episodeExpired(ctx context.Context, cancel context.CancelFunc) bool {
	if ctx.Err() != nil {
		return true
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		if cancel != nil {
			cancel()
		}
		return true
	}
	return false
}

func interrupted(parent context.Context) string {
	if episodeExpired(parent, nil) {
		return "cancelled"
	}
	return "budget_exhausted"
}

func wait(ctx context.Context, cancel context.CancelFunc, duration time.Duration) bool {
	if episodeExpired(ctx, cancel) {
		return false
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return !episodeExpired(ctx, cancel)
	}
}

func protocol(proxy C.Proxy) string {
	if proxy == nil {
		return ""
	}
	// A chained leaf may dial an automatic group, whose failure callback can
	// trigger provider-wide checks. Such chains are outside this event-only API.
	if proxy.ProxyInfo().DialerProxy != "" {
		return ""
	}
	switch proxy.Type() {
	case C.Vless:
		return "vless"
	case C.Hysteria2:
		return "hysteria2"
	case C.Trojan:
		return "trojan"
	case C.Shadowsocks:
		return "shadowsocks"
	case C.Vmess:
		return "vmess"
	case C.Tuic:
		return "tuic"
	case C.AnyTLS:
		return "anytls"
	}
	return ""
}

func ChooseHealthy(proxies []C.Proxy, url string) (string, error) {
	healthy := false
	for _, proxy := range proxies {
		healthy = healthy || proxy.AliveForTestUrl(url)
	}
	if !healthy {
		return "", errScope
	}
	hc := provider.NewHealthCheck(proxies, url, 5000, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("yuelink-recovery-episode", proxies, hc)
	if err != nil {
		return "", err
	}
	defer pd.Close()
	fallback, err := outboundgroup.NewFallback(
		outboundgroup.GroupCommonOption{Name: "yuelink-recovery-episode", URL: url},
		outboundgroup.FallbackOption{}, proxies[0], []P.ProxyProvider{pd})
	if err != nil {
		return "", err
	}
	defer func() { _ = fallback.Close() }()
	return fallback.Now(), nil
}

func resolveCommitSelectors(scope *scopeSnapshot, chosen Candidate) (childSelector, outerSelector *outboundgroup.Selector, ok bool) {
	childProxy, exists := scope.objects[chosen.Group]
	if !exists {
		return nil, nil, false
	}
	childSelector, ok = childProxy.Adapter().(*outboundgroup.Selector)
	if !ok {
		return nil, nil, false
	}
	if chosen.OuterGroup != nil {
		outerProxy, exists := scope.objects[*chosen.OuterGroup]
		if !exists {
			return nil, nil, false
		}
		outerSelector, ok = outerProxy.Adapter().(*outboundgroup.Selector)
		if !ok {
			return nil, nil, false
		}
	}
	return childSelector, outerSelector, true
}

func canCommitSelection(scope *scopeSnapshot, chosen Candidate) bool {
	childSelector, outerSelector, ok := resolveCommitSelectors(scope, chosen)
	if !ok || !childSelector.CanSelect(chosen.Node) {
		return false
	}
	if outerSelector != nil && !outerSelector.CanSelect(chosen.Group) {
		return false
	}
	return true
}

func commitSelection(scope *scopeSnapshot, chosen Candidate) bool {
	childSelector, outerSelector, ok := resolveCommitSelectors(scope, chosen)
	if !ok {
		return false
	}
	if err := childSelector.Set(chosen.Node); err != nil {
		return false
	}
	if outerSelector != nil {
		if err := outerSelector.Set(chosen.Group); err != nil {
			return false
		}
	}
	return true
}
