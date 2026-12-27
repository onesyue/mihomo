package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"
	RW "github.com/metacubex/mihomo/rules/wrapper"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/metacubex/mihomo/tunnel/statistic"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type trapDNSResolver struct {
	calls atomic.Int64
}

func (r *trapDNSResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected live DNS LookupIP during rule inspection")
}

func (r *trapDNSResolver) LookupIPv4(context.Context, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected live DNS LookupIPv4 during rule inspection")
}

func (r *trapDNSResolver) LookupIPv6(context.Context, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected live DNS LookupIPv6 during rule inspection")
}

func (r *trapDNSResolver) ResolveECH(context.Context, string) ([]byte, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected live DNS ResolveECH during rule inspection")
}

func (r *trapDNSResolver) ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error) {
	r.calls.Add(1)
	return nil, errors.New("unexpected live DNS ExchangeContext during rule inspection")
}

func (r *trapDNSResolver) Invalid() bool    { return true }
func (r *trapDNSResolver) ClearCache()      {}
func (r *trapDNSResolver) ResetConnection() {}

type cyclicTestGroupAdapter struct {
	*outbound.Base
	next atomic.Pointer[C.Proxy]
}

func (g *cyclicTestGroupAdapter) Unwrap(*C.Metadata, bool) C.Proxy {
	if p := g.next.Load(); p != nil {
		return *p
	}
	return nil
}

func newMockProxyLeaf(name string, kind C.AdapterType, udp bool) C.Proxy {
	return adapter.NewProxy(outbound.NewBase(outbound.BaseOption{
		Name: name,
		Type: kind,
		UDP:  udp,
	}))
}

func newMockSelectorGroup(t *testing.T, name string, defaultSelected string, members ...C.Proxy) (*outboundgroup.Selector, C.Proxy) {
	t.Helper()
	hc := provider.NewHealthCheck(members, C.DefaultTestURL, 5000, 0, true, nil)
	pd, err := provider.NewCompatibleProvider(name+"-pd", members, hc)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pd.Close() })

	sel, err := outboundgroup.NewSelector(
		outboundgroup.GroupCommonOption{Name: name, URL: C.DefaultTestURL},
		outboundgroup.SelectorOption{DefaultSelected: defaultSelected},
		adapter.NewProxy(outbound.NewCompatible()),
		[]P.ProxyProvider{pd},
	)
	require.NoError(t, err)
	if defaultSelected != "" {
		require.NoError(t, sel.Set(defaultSelected))
	}
	return sel, adapter.NewProxy(sel)
}

func TestYueLinkRuleMatchInspectorModesRulesChainsAndZeroSideEffects(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origRules, origSubRules, origRuleProviders := tunnel.UpdateRules(nil, nil, nil)
	origPrepend := tunnel.PrependRules()
	origMode := tunnel.Mode()
	origResolver := resolver.DefaultResolver
	t.Cleanup(func() {
		resolver.DefaultResolver = origResolver
		tunnel.SetMode(origMode)
		tunnel.SetPrependRules(origPrepend)
		tunnel.UpdateRules(origRules, origSubRules, origRuleProviders)
		tunnel.UpdateProxies(origProxies, origProviders)
	})

	// Install DNS trap resolver to prove rule inspection NEVER triggers live outbound DNS!
	dnsTrap := &trapDNSResolver{}
	resolver.DefaultResolver = dnsTrap

	// Isolated Fake-IP pool to verify zero Fake-IP allocation/mutation.
	fakePool, err := fakeip.New(fakeip.Options{
		IPNet: netip.MustParsePrefix("198.18.0.0/16"),
		Size:  64,
	})
	require.NoError(t, err)
	existingFakeIP := fakePool.Lookup("seeded.yue.to")

	// Build realistic multi-hop proxy groups:
	// - AI -> 悦 · 🇺🇸 美国聚合 -> 悦 · 🇺🇸 美国 AI 01
	// - 🚀 节点选择 -> 悦 · ⚡ 自动选择 -> 悦 · 🇭🇰 香港 01
	// - TCPOnlyNode (UDP: false) to verify UDP fallback semantics
	directProxy := adapter.NewProxy(outbound.NewDirect())
	rejectProxy := adapter.NewProxy(outbound.NewReject())
	compatibleProxy := adapter.NewProxy(outbound.NewCompatible())
	usAILeaf := newMockProxyLeaf("悦 · 🇺🇸 美国 AI 01", C.Hysteria2, true)
	hkLeaf := newMockProxyLeaf("悦 · 🇭🇰 香港 01", C.Hysteria2, true)
	tcpOnlyLeaf := newMockProxyLeaf("TCP-Only-Node", C.Vless, false)

	_, usPoolGroup := newMockSelectorGroup(t, "悦 · 🇺🇸 美国聚合", "悦 · 🇺🇸 美国 AI 01", usAILeaf)
	_, aiGroup := newMockSelectorGroup(t, "AI", "悦 · 🇺🇸 美国聚合", usPoolGroup, usAILeaf)
	_, autoGroup := newMockSelectorGroup(t, "悦 · ⚡ 自动选择", "悦 · 🇭🇰 香港 01", hkLeaf)
	_, rootSelect := newMockSelectorGroup(t, "🚀 节点选择", "悦 · ⚡ 自动选择", autoGroup, hkLeaf, directProxy)
	_, globalSelect := newMockSelectorGroup(t, "GLOBAL", "🚀 节点选择", rootSelect, aiGroup, directProxy)

	// Also build a cyclic proxy group pair (CycleA <-> CycleB) and an 18-hop deep chain to verify maxDepth = 16 protection.
	cycleAAdapter := &cyclicTestGroupAdapter{Base: outbound.NewBase(outbound.BaseOption{Name: "CycleA", Type: C.Selector, UDP: true})}
	cycleBAdapter := &cyclicTestGroupAdapter{Base: outbound.NewBase(outbound.BaseOption{Name: "CycleB", Type: C.Selector, UDP: true})}
	var cycleAProxy C.Proxy = adapter.NewProxy(cycleAAdapter)
	var cycleBProxy C.Proxy = adapter.NewProxy(cycleBAdapter)
	cycleAAdapter.next.Store(&cycleBProxy)
	cycleBAdapter.next.Store(&cycleAProxy)

	proxyMap := map[string]C.Proxy{
		"DIRECT":          directProxy,
		"REJECT":          rejectProxy,
		"COMPATIBLE":      compatibleProxy,
		"悦 · 🇺🇸 美国 AI 01": usAILeaf,
		"悦 · 🇭🇰 香港 01":    hkLeaf,
		"TCP-Only-Node":   tcpOnlyLeaf,
		"悦 · 🇺🇸 美国聚合":     usPoolGroup,
		"AI":              aiGroup,
		"悦 · ⚡ 自动选择":      autoGroup,
		"🚀 节点选择":          rootSelect,
		"GLOBAL":          globalSelect,
		"CycleA":          cycleAProxy,
		"CycleB":          cycleBProxy,
	}

	var deepTop C.Proxy
	var prevDeep C.Proxy = hkLeaf
	for i := 20; i >= 1; i-- {
		name := fmt.Sprintf("DeepGroup-%02d", i)
		node := &cyclicTestGroupAdapter{Base: outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Selector, UDP: true})}
		var nextCopy C.Proxy = prevDeep
		node.next.Store(&nextCopy)
		var wrapped C.Proxy = adapter.NewProxy(node)
		proxyMap[name] = wrapped
		prevDeep = wrapped
		if i == 1 {
			deepTop = wrapped
		}
	}
	require.NotNil(t, deepTop)

	tunnel.UpdateProxies(proxyMap, map[string]P.ProxyProvider{})

	// Configure inline RULE-SET providers ("ai" domain rule-set, "chinaips" ipcidr rule-set).
	RP.SetTunnel(tunnel.Tunnel)
	aiRuleProvider := RP.NewInlineProvider("ai", P.Domain, []string{"+.claude.ai", "+.openai.com"}, rules.ParseRule)
	cnIPRuleProvider := RP.NewInlineProvider("chinaips", P.IPCIDR, []string{"223.5.5.0/24"}, rules.ParseRule)
	ruleProviders := map[string]P.RuleProvider{
		"ai":       aiRuleProvider,
		"chinaips": cnIPRuleProvider,
	}

	mustRule := func(tp, payload, target string, params ...string) C.RuleWrapper {
		r, rErr := rules.ParseRule(tp, payload, target, params, nil)
		require.NoError(t, rErr)
		return RW.NewRuleWrapper(r)
	}

	disabledOverride := mustRule("DOMAIN", "claude.ai", "REJECT")
	disabledOverride.SetDisabled(true)

	// Deliberately place a RESOLVING IP-CIDR rule (without no-resolve!) ahead of domain rules:
	// if InspectRuleMatch ever triggered live DNS resolution on domain queries, dnsTrap.calls would increment!
	resolvingIPRule := mustRule("IP-CIDR", "1.1.1.0/24", "🚀 节点选择")
	ipv6Rule := mustRule("IP-CIDR6", "2606:4700:4700::/48", "AI", "no-resolve")
	aiRuleSet := mustRule("RULE-SET", "ai", "AI")
	cnIPRuleSet := mustRule("RULE-SET", "chinaips", "DIRECT", "no-resolve")
	suffixRule := mustRule("DOMAIN-SUFFIX", "github.com", "🚀 节点选择")
	tcpOnlyRule := mustRule("DOMAIN-SUFFIX", "tcponly.example", "TCP-Only-Node")
	udpPortRule := mustRule("AND", "((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ads.example))", "REJECT")
	cycleRule := mustRule("DOMAIN", "cycle.example", "CycleA")
	deepRule := mustRule("DOMAIN", "deep.example", "DeepGroup-01")
	matchFallback := mustRule("MATCH", "", "🚀 节点选择")

	compiledRules := []C.Rule{
		disabledOverride,
		resolvingIPRule,
		ipv6Rule,
		aiRuleSet,
		cnIPRuleSet,
		suffixRule,
		tcpOnlyRule,
		udpPortRule,
		cycleRule,
		deepRule,
		matchFallback,
	}
	tunnel.SetPrependRules(nil)
	tunnel.UpdateRules(compiledRules, nil, ruleProviders)

	mux := router(false, "match-secret", "", Cors{})

	callMatch := func(rawQuery string) (*httptest.ResponseRecorder, YueLinkRuleMatchResponse) {
		req := httptest.NewRequest(http.MethodGet, "/yuelink/rules/match?"+rawQuery, nil)
		req.Header.Set("Authorization", "Bearer match-secret")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body YueLinkRuleMatchResponse
		if rec.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		}
		return rec, body
	}

	// 1) Auth & method enforcement
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/yuelink/rules/match?host=claude.ai", nil))
	require.Equal(t, http.StatusUnauthorized, unauthRec.Code)

	postReq := httptest.NewRequest(http.MethodPost, "/yuelink/rules/match?host=claude.ai", nil)
	postReq.Header.Set("Authorization", "Bearer match-secret")
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, postReq)
	require.Equal(t, http.StatusMethodNotAllowed, postRec.Code)

	// 2) Rule mode: RULE-SET match ("claude.ai" -> AI -> 悦 · 🇺🇸 美国聚合 -> 悦 · 🇺🇸 美国 AI 01)
	tunnel.SetMode(tunnel.Rule)
	connsBefore := 0
	statistic.DefaultManager.Range(func(statistic.Tracker) bool {
		connsBefore++
		return true
	})

	rec, got := callMatch("host=claude.ai")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, YueLinkRuleMatchResponse{
		Host:        "claude.ai",
		Network:     "tcp",
		Port:        443,
		Mode:        "rule",
		RuleType:    "RULE-SET",
		RulePayload: "ai",
		Adapter:     "AI",
		Chain:       []string{"AI", "悦 · 🇺🇸 美国聚合", "悦 · 🇺🇸 美国 AI 01"},
		Leaf:        "悦 · 🇺🇸 美国 AI 01",
	}, got)

	// Prove ZERO side effects: zero DNS calls, zero RuleWrapper hit/miss counter mutations, zero Fake-IP or connection mutations!
	require.Zero(t, dnsTrap.calls.Load(), "rule inspection must never trigger live DNS lookups")
	require.Zero(t, aiRuleSet.HitCount(), "rule inspection must not mutate live RuleWrapper HitCount")
	require.Zero(t, resolvingIPRule.MissCount(), "rule inspection must not mutate live RuleWrapper MissCount")
	_, claudeFakeExists := fakePool.LookBack(netip.MustParseAddr("198.18.0.5"))
	require.False(t, claudeFakeExists)
	seededHost, ok := fakePool.LookBack(existingFakeIP)
	require.True(t, ok)
	require.Equal(t, "seeded.yue.to", seededHost)
	connsAfter := 0
	statistic.DefaultManager.Range(func(statistic.Tracker) bool {
		connsAfter++
		return true
	})
	require.Equal(t, connsBefore, connsAfter)

	// 3) Domain suffix + host:port stripping + whitespace trimming + mixed case normalization
	rec, got = callMatch("host=%20API.GitHub.com:8443%20")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "api.github.com", got.Host)
	require.Equal(t, uint16(8443), got.Port)
	require.Equal(t, "tcp", got.Network)
	require.Equal(t, "DOMAIN-SUFFIX", got.RuleType)
	require.Equal(t, "github.com", got.RulePayload)
	require.Equal(t, "🚀 节点选择", got.Adapter)
	require.Equal(t, []string{"🚀 节点选择", "悦 · ⚡ 自动选择", "悦 · 🇭🇰 香港 01"}, got.Chain)
	require.Equal(t, "悦 · 🇭🇰 香港 01", got.Leaf)

	// Explicit port query param overrides inline host:port
	rec, got = callMatch("host=api.github.com:8443&port=443")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "api.github.com", got.Host)
	require.Equal(t, uint16(443), got.Port)

	// 4) IPv4 CIDR, IPv4 RULE-SET, and IPv6 / bracketed [IPv6]:port matching
	rec, got = callMatch("host=1.1.1.1&port=53&network=udp")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "1.1.1.1", got.Host)
	require.Equal(t, "udp", got.Network)
	require.Equal(t, uint16(53), got.Port)
	require.Equal(t, "IP-CIDR", got.RuleType)
	require.Equal(t, "1.1.1.0/24", got.RulePayload)
	require.Equal(t, "🚀 节点选择", got.Adapter)
	require.Equal(t, "悦 · 🇭🇰 香港 01", got.Leaf)

	rec, got = callMatch("host=223.5.5.5")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "RULE-SET", got.RuleType)
	require.Equal(t, "chinaips", got.RulePayload)
	require.Equal(t, "DIRECT", got.Adapter)
	require.Equal(t, []string{"DIRECT"}, got.Chain)
	require.Equal(t, "DIRECT", got.Leaf)

	rec, got = callMatch("host=[2606:4700:4700::1111]:853&network=TCP")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "2606:4700:4700::1111", got.Host)
	require.Equal(t, uint16(853), got.Port)
	require.Equal(t, "tcp", got.Network)
	require.Equal(t, "IP-CIDR", got.RuleType)
	require.Equal(t, "2606:4700:4700::/48", got.RulePayload)
	require.Equal(t, "AI", got.Adapter)
	require.Equal(t, "悦 · 🇺🇸 美国 AI 01", got.Leaf)

	// 5) Compound AND rule (UDP + port 443 -> REJECT, whereas TCP + port 443 falls through to MATCH)
	rec, got = callMatch("host=track.ads.example&network=udp&port=443")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "AND", got.RuleType)
	require.Equal(t, "REJECT", got.Adapter)
	require.Equal(t, []string{"REJECT"}, got.Chain)
	require.Equal(t, "REJECT", got.Leaf)

	rec, got = callMatch("host=track.ads.example&network=tcp&port=443")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "MATCH", got.RuleType)
	require.Equal(t, "", got.RulePayload)
	require.Equal(t, "🚀 节点选择", got.Adapter)

	// 6) UDP skips TCP-only outbound (SupportUDP == false) and falls through to MATCH
	rec, got = callMatch("host=app.tcponly.example&network=tcp")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "TCP-Only-Node", got.Adapter)
	require.Equal(t, "TCP-Only-Node", got.Leaf)

	rec, got = callMatch("host=app.tcponly.example&network=udp")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "MATCH", got.RuleType)
	require.Equal(t, "🚀 节点选择", got.Adapter)

	// 7) Cycle-safe proxy-group walking & maxDepth = 16 cap
	rec, got = callMatch("host=cycle.example")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "CycleA", got.Adapter)
	require.Equal(t, []string{"CycleA", "CycleB"}, got.Chain)
	require.Equal(t, "CycleB", got.Leaf)

	rec, got = callMatch("host=deep.example")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "DeepGroup-01", got.Adapter)
	require.Len(t, got.Chain, 16)
	require.Equal(t, "DeepGroup-01", got.Chain[0])
	require.Equal(t, "DeepGroup-16", got.Chain[15])
	require.Equal(t, "DeepGroup-16", got.Leaf)

	// 8) Direct mode & Global mode
	tunnel.SetMode(tunnel.Direct)
	rec, got = callMatch("host=claude.ai")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, YueLinkRuleMatchResponse{
		Host:        "claude.ai",
		Network:     "tcp",
		Port:        443,
		Mode:        "direct",
		RuleType:    "",
		RulePayload: "",
		Adapter:     "DIRECT",
		Chain:       []string{"DIRECT"},
		Leaf:        "DIRECT",
	}, got)

	tunnel.SetMode(tunnel.Global)
	rec, got = callMatch("host=claude.ai")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, YueLinkRuleMatchResponse{
		Host:        "claude.ai",
		Network:     "tcp",
		Port:        443,
		Mode:        "global",
		RuleType:    "",
		RulePayload: "",
		Adapter:     "GLOBAL",
		Chain:       []string{"GLOBAL", "🚀 节点选择", "悦 · ⚡ 自动选择", "悦 · 🇭🇰 香港 01"},
		Leaf:        "悦 · 🇭🇰 香港 01",
	}, got)

	require.Zero(t, dnsTrap.calls.Load())
}

func TestYueLinkRuleMatchValidationRejectsMalformedQueriesWith400(t *testing.T) {
	mux := router(false, "match-secret", "", Cors{})

	invalidQueries := []string{
		"",
		"host=",
		"host=%20%20%20",
		"host=claude.ai&host=openai.com",
		"host=https://claude.ai",
		"host=http://claude.ai:8080",
		"host=claude.ai/login",
		"host=claude.ai%2Fpath",
		"host=claude.ai%3Ffoo%3D1",
		"host=claude.ai%23frag",
		"host=user@claude.ai",
		"host=claude%20ai.com",
		"host=claude.ai%00evil",
		"host=claude.ai%0aevil",
		"host=claude.ai%7fevil",
		"host=fe80::1%25en0",
		"host=.",
		"host=.claude.ai",
		"host=claude..ai",
		"host=-claude.ai",
		"host=claude-.ai",
		"host=256.0.0.1",
		"host=999.999.999.999",
		"host=12345",
		"host=[::1",
		"host=[claude.ai]:443",
		"host=[1.1.1.1]:443",
		"host=claude.ai:",
		"host=:443",
		"host=claude.ai:0",
		"host=claude.ai:65536",
		"host=claude.ai:abc",
		"host=claude.ai&port=",
		"host=claude.ai&port=0",
		"host=claude.ai&port=-1",
		"host=claude.ai&port=65536",
		"host=claude.ai&port=https",
		"host=claude.ai&port=80&port=443",
		"host=claude.ai&network=",
		"host=claude.ai&network=icmp",
		"host=claude.ai&network=quic",
		"host=claude.ai&network=all",
		"host=claude.ai&network=tcp&network=udp",
		"host=%ZZ",
	}

	for _, q := range invalidQueries {
		t.Run(q, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/yuelink/rules/match?"+q, nil)
			req.Header.Set("Authorization", "Bearer match-secret")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			require.Equal(t, http.StatusBadRequest, rec.Code, "expected 400 Bad Request for query %q, got %d (%s)", q, rec.Code, rec.Body.String())
		})
	}
}

func TestYueLinkRuleMatchConcurrentHotReloadAndSelectorSwitchRace(t *testing.T) {
	origProxies := tunnel.Proxies()
	origProviders := tunnel.Providers()
	origRules, origSubRules, origRuleProviders := tunnel.UpdateRules(nil, nil, nil)
	origMode := tunnel.Mode()
	t.Cleanup(func() {
		tunnel.SetMode(origMode)
		tunnel.UpdateRules(origRules, origSubRules, origRuleProviders)
		tunnel.UpdateProxies(origProxies, origProviders)
	})

	directProxy := adapter.NewProxy(outbound.NewDirect())
	leafA := newMockProxyLeaf("Leaf-A", C.Hysteria2, true)
	leafB := newMockProxyLeaf("Leaf-B", C.Vless, true)
	sel, selProxy := newMockSelectorGroup(t, "AI", "Leaf-A", leafA, leafB)

	makeProxies := func() map[string]C.Proxy {
		return map[string]C.Proxy{
			"DIRECT": directProxy,
			"Leaf-A": leafA,
			"Leaf-B": leafB,
			"AI":     selProxy,
		}
	}

	r1, err := rules.ParseRule("DOMAIN-SUFFIX", "claude.ai", "AI", nil, nil)
	require.NoError(t, err)
	r2, err := rules.ParseRule("MATCH", "", "DIRECT", nil, nil)
	require.NoError(t, err)
	ruleSetA := []C.Rule{RW.NewRuleWrapper(r1), RW.NewRuleWrapper(r2)}
	ruleSetB := []C.Rule{RW.NewRuleWrapper(r2)}

	tunnel.UpdateProxies(makeProxies(), map[string]P.ProxyProvider{})
	tunnel.UpdateRules(ruleSetA, nil, nil)
	tunnel.SetMode(tunnel.Rule)

	mux := router(false, "race-secret", "", Cors{})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 80 {
				req := httptest.NewRequest(http.MethodGet, "/yuelink/rules/match?host=claude.ai&port=443&network=tcp", nil)
				req.Header.Set("Authorization", "Bearer race-secret")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				require.Equal(t, http.StatusOK, rec.Code)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 40 {
			if i%2 == 0 {
				_ = sel.Set("Leaf-B")
				tunnel.UpdateRules(ruleSetB, nil, nil)
			} else {
				_ = sel.Set("Leaf-A")
				tunnel.UpdateRules(ruleSetA, nil, nil)
			}
			tunnel.UpdateProxies(makeProxies(), map[string]P.ProxyProvider{})
		}
	}()

	wg.Wait()
}
