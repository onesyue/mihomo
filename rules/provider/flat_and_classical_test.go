package provider

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"
	"github.com/stretchr/testify/require"
)

func TestDomainStrategyFlatMrsCacheHitCorruptRecoveryAndFallback(t *testing.T) {
	oldHome := C.Path.HomeDir()
	tempHome := t.TempDir()
	C.SetHomeDir(tempHome)
	t.Cleanup(func() {
		C.SetHomeDir(oldHome)
	})

	rawText := []byte("+.claude.ai\n+.openai.com\napi.github.com\n.cloudflare.net\n")
	var mrsBuf bytes.Buffer
	require.NoError(t, ConvertToMrs(rawText, P.Domain, P.TextRule, &mrsBuf))
	mrsBytes := mrsBuf.Bytes()
	require.NotEmpty(t, mrsBytes)

	// 1) Cold load builds .flat atomically and mmaps it.
	s1, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule)
	require.NoError(t, err)
	ds1 := s1.(*domainStrategy)
	require.Equal(t, 4, ds1.Count())
	if trie.SupportsReadOnlyMmap() {
		require.True(t, ds1.domainSet.IsMapped(), "cold MRS load must drop heap slices and mmap .flat")
	}

	cacheDir := filepath.Join(tempHome, rulesetFlatCacheSubdir)
	entries, err := os.ReadDir(cacheDir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	flatFile := filepath.Join(cacheDir, entries[0].Name())
	flatHeader, err := os.ReadFile(flatFile)
	require.NoError(t, err)
	require.Equal(t, trie.FlatMrsMagic, string(flatHeader[:8]))

	// 2) Warm load hits the existing .flat file directly via mmap.
	s2, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule)
	require.NoError(t, err)
	ds2 := s2.(*domainStrategy)
	require.Equal(t, 4, ds2.Count())
	if trie.SupportsReadOnlyMmap() {
		require.True(t, ds2.domainSet.IsMapped())
	}
	require.True(t, ds2.Match(&C.Metadata{Host: "console.claude.ai"}, C.RuleMatchHelper{}))
	require.True(t, ds2.Match(&C.Metadata{Host: "api.github.com"}, C.RuleMatchHelper{}))
	require.True(t, ds2.Match(&C.Metadata{Host: "cdn.cloudflare.net"}, C.RuleMatchHelper{}))
	require.False(t, ds2.Match(&C.Metadata{Host: "cloudflare.net"}, C.RuleMatchHelper{}))
	require.False(t, ds2.Match(&C.Metadata{Host: "unrelated.example"}, C.RuleMatchHelper{}))

	// Release ds1/ds2 before mutating flatFile on disk so Windows allows unlink/overwrite.
	ds1, ds2, s1, s2 = nil, nil, nil, nil
	runtime.GC()
	runtime.GC()

	// 3) Corrupting the .flat header triggers atomic rebuild and re-mmap.
	// Windows refuses to truncate a file that still has a mapped view
	// ("user-mapped section open"). The mapping is released by a GC cleanup,
	// which runs asynchronously, so retry for a bounded time instead of
	// trusting two GC cycles.
	corrupt := []byte("YLMRSFL1-corrupted-short")
	var writeErr error
	for deadline := time.Now().Add(10 * time.Second); ; {
		writeErr = os.WriteFile(flatFile, corrupt, 0o644)
		if writeErr == nil || time.Now().After(deadline) {
			break
		}
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, writeErr)
	s3, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule)
	require.NoError(t, err)
	ds3 := s3.(*domainStrategy)
	require.Equal(t, 4, ds3.Count())
	if trie.SupportsReadOnlyMmap() {
		require.True(t, ds3.domainSet.IsMapped())
	}
	require.True(t, ds3.Match(&C.Metadata{Host: "chat.openai.com"}, C.RuleMatchHelper{}))

	// 4) Non-existent HomeDir falls back cleanly to pure-heap DomainSet without failing.
	C.SetHomeDir(filepath.Join(tempHome, "non-existent-home"))
	s4, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule)
	require.NoError(t, err)
	ds4 := s4.(*domainStrategy)
	require.False(t, ds4.domainSet.IsMapped())
	require.True(t, ds4.Match(&C.Metadata{Host: "claude.ai"}, C.RuleMatchHelper{}))
}

func testClassicalParseRule(tp, payload, target string, params []string, _ map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "DOMAIN":
		return common.NewDomain(payload, target), nil
	case "DOMAIN-SUFFIX":
		return common.NewDomainSuffix(payload, target), nil
	case "DOMAIN-KEYWORD":
		return common.NewDomainKeyword(payload, target), nil
	case "IP-CIDR", "IP-CIDR6":
		isSrc, noResolve := common.ParseParams(params)
		return common.NewIPCIDR(payload, target, common.WithIPCIDRSourceIP(isSrc), common.WithIPCIDRNoResolve(noResolve))
	case "SRC-IP-CIDR":
		return common.NewIPCIDR(payload, target, common.WithIPCIDRSourceIP(true), common.WithIPCIDRNoResolve(true))
	case "DST-PORT":
		return common.NewPort(payload, target, C.DstPort)
	case "PROCESS-NAME":
		return common.NewProcess(payload, target, C.ProcessName)
	default:
		return nil, ErrInvalidFormat
	}
}

func TestClassicalStrategyCompiledSegmentsPreserveExactPrecedenceAndSideEffects(t *testing.T) {
	rawRules := []string{
		"DOMAIN,exact-first.example",
		"DOMAIN-SUFFIX,fast-tier.example",
		"DOMAIN-SUFFIX,anthropic.com",
		"DOMAIN-SUFFIX,.weird-leading-dot.example",
		"DOMAIN,after-weird.example",
		"IP-CIDR,198.51.100.0/24,no-resolve",
		"IP-CIDR6,2001:db8:abcd::/48,no-resolve",
		"PROCESS-NAME,curl",
		"DST-PORT,8443",
		"IP-CIDR,203.0.113.0/24",
		"IP-CIDR,192.0.2.0/24",
		"SRC-IP-CIDR,10.10.0.0/16",
		"DOMAIN-KEYWORD,fallback-kw",
		"DOMAIN-SUFFIX,tail.example",
	}

	compiled := NewClassicalStrategy(testClassicalParseRule)
	var linear []C.Rule
	for _, line := range rawRules {
		compiled.Insert(line)
		r, err := compiled.payloadToRule(line)
		require.NoError(t, err)
		linear = append(linear, r)
	}
	compiled.FinishInsert()
	require.Equal(t, len(rawRules), compiled.Count())
	require.Nil(t, compiled.rules, "compiled classicalStrategy should release raw rule slice")
	// Consecutive runs should collapse significantly below len(rawRules).
	require.Less(t, len(compiled.segments), len(rawRules))

	cases := []struct {
		name        string
		meta        C.Metadata
		resolvedIP  netip.Addr
		processName string
	}{
		{
			name:       "early-domain-skips-process-and-dns",
			meta:       C.Metadata{Host: "EXACT-FIRST.EXAMPLE", DstPort: 443},
			resolvedIP: netip.MustParseAddr("203.0.113.9"),
		},
		{
			name:       "early-suffix-trie-match",
			meta:       C.Metadata{Host: "api.v1.anthropic.com", DstPort: 443},
			resolvedIP: netip.MustParseAddr("203.0.113.9"),
		},
		{
			name: "weird-leading-dot-suffix-fallback-exact",
			meta: C.Metadata{Host: "sub..weird-leading-dot.example", DstPort: 443},
		},
		{
			name: "no-resolve-ipcidr-skips-dns-when-dstip-present",
			meta: C.Metadata{Host: "unmatched.host", DstIP: netip.MustParseAddr("198.51.100.42"), DstPort: 443},
		},
		{
			name: "no-resolve-ipcidr6-match",
			meta: C.Metadata{Host: "unmatched.host", DstIP: netip.MustParseAddr("2001:db8:abcd::1"), DstPort: 443},
		},
		{
			name:        "interleaved-process-matches-before-resolving-ipcidr",
			meta:        C.Metadata{Host: "unmatched.host", DstPort: 443},
			processName: "curl",
			resolvedIP:  netip.MustParseAddr("203.0.113.55"),
		},
		{
			name:       "interleaved-dst-port-matches-before-resolving-ipcidr",
			meta:       C.Metadata{Host: "unmatched.host", DstPort: 8443},
			resolvedIP: netip.MustParseAddr("203.0.113.55"),
		},
		{
			name:        "resolving-ipcidr-resolves-once-after-process-miss",
			meta:        C.Metadata{Host: "needs-resolve.host", DstPort: 443},
			processName: "safari",
			resolvedIP:  netip.MustParseAddr("192.0.2.77"),
		},
		{
			name:        "src-ip-cidr-matches-without-dst-match",
			meta:        C.Metadata{Host: "unmatched.host", SrcIP: netip.MustParseAddr("10.10.5.6"), DstPort: 443},
			processName: "safari",
			resolvedIP:  netip.MustParseAddr("8.8.8.8"),
		},
		{
			name:        "tail-suffix-after-resolving-ipcidr",
			meta:        C.Metadata{Host: "app.tail.example", DstPort: 443},
			processName: "safari",
			resolvedIP:  netip.MustParseAddr("8.8.8.8"),
		},
		{
			name:        "complete-miss",
			meta:        C.Metadata{Host: "nothing.matches", DstPort: 80},
			processName: "safari",
			resolvedIP:  netip.MustParseAddr("8.8.4.4"),
		},
		{
			name:        "pure-no-resolve-inspect-helper-nil-callbacks",
			meta:        C.Metadata{Host: "api.fast-tier.example", DstPort: 443},
			processName: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runEval := func(eval func(*C.Metadata, C.RuleMatchHelper) bool) (matched bool, resolves int32, procs int32) {
				m := tc.meta
				var rCount, pCount atomic.Int32
				var helper C.RuleMatchHelper
				if tc.name != "pure-no-resolve-inspect-helper-nil-callbacks" {
					helper = C.RuleMatchHelper{
						ResolveIP: func() {
							rCount.Add(1)
							if !m.DstIP.IsValid() && tc.resolvedIP.IsValid() {
								m.DstIP = tc.resolvedIP
							}
						},
						FindProcess: func() {
							pCount.Add(1)
							if m.Process == "" {
								m.Process = tc.processName
							}
						},
					}
				}
				matched = eval(&m, helper)
				return matched, rCount.Load(), pCount.Load()
			}

			linearMatched, linearResolves, linearProcs := runEval(func(m *C.Metadata, h C.RuleMatchHelper) bool {
				for _, r := range linear {
					if ok, _ := r.Match(m, h); ok {
						return true
					}
				}
				return false
			})
			compiledMatched, compiledResolves, compiledProcs := runEval(compiled.Match)

			require.Equal(t, linearMatched, compiledMatched, "match parity failed")
			require.Equal(t, linearProcs, compiledProcs, "FindProcess invocation parity failed")
			// Note: two consecutive resolving IP-CIDR rules in linear call ResolveIP twice on miss of the 1st,
			// whereas compiled merges consecutive same-(isSrc,noResolve) IP-CIDR runs; whether ResolveIP was
			// invoked at all (>0 vs ==0) must match 100%!
			require.Equal(t, linearResolves > 0, compiledResolves > 0, "ResolveIP side-effect ordering parity failed")
			require.LessOrEqual(t, compiledResolves, int32(1))
		})
	}
}

func TestClassicalStrategyInsertAfterFinishInsert(t *testing.T) {
	cs := NewClassicalStrategy(testClassicalParseRule)
	cs.Insert("DOMAIN,alpha.example")
	cs.Insert("DOMAIN-SUFFIX,beta.example")
	cs.FinishInsert()

	require.Equal(t, 2, cs.Count())
	require.True(t, cs.Match(&C.Metadata{Host: "alpha.example"}, C.RuleMatchHelper{}))
	require.True(t, cs.Match(&C.Metadata{Host: "sub.beta.example"}, C.RuleMatchHelper{}))

	// Appending additional rules after FinishInsert (without Reset) must preserve
	// existing compiled segments and evaluate the newly appended rules in order.
	cs.Insert("DOMAIN,gamma.example")
	cs.Insert("DST-PORT,9443")
	require.Equal(t, 4, cs.Count())
	require.True(t, cs.Match(&C.Metadata{Host: "alpha.example"}, C.RuleMatchHelper{}))
	require.True(t, cs.Match(&C.Metadata{Host: "sub.beta.example"}, C.RuleMatchHelper{}))
	require.True(t, cs.Match(&C.Metadata{Host: "gamma.example"}, C.RuleMatchHelper{}))
	require.True(t, cs.Match(&C.Metadata{Host: "other.example", DstPort: 9443}, C.RuleMatchHelper{}))
	require.False(t, cs.Match(&C.Metadata{Host: "other.example", DstPort: 443}, C.RuleMatchHelper{}))

	// Repeat FinishInsert call must be idempotent and retain all 4 rules.
	cs.FinishInsert()
	require.Equal(t, 4, cs.Count())
	require.True(t, cs.Match(&C.Metadata{Host: "alpha.example"}, C.RuleMatchHelper{}))
	require.True(t, cs.Match(&C.Metadata{Host: "gamma.example"}, C.RuleMatchHelper{}))
}

func BenchmarkDomainStrategyFlatMrsWarmMmapLoad(b *testing.B) {
	oldHome := C.Path.HomeDir()
	tempHome := b.TempDir()
	C.SetHomeDir(tempHome)
	b.Cleanup(func() { C.SetHomeDir(oldHome) })

	var raw bytes.Buffer
	for i := range 2000 {
		raw.WriteString("+.host-")
		raw.WriteString(filepath.Base(string(rune('a' + (i % 26)))))
		raw.WriteByte('-')
		raw.WriteString(string(rune('0' + (i % 10))))
		raw.WriteString(".example.com\n")
	}
	var mrsBuf bytes.Buffer
	if err := ConvertToMrs(raw.Bytes(), P.Domain, P.TextRule, &mrsBuf); err != nil {
		b.Fatal(err)
	}
	mrsBytes := mrsBuf.Bytes()
	// Prime .flat cache once.
	if _, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s, err := rulesParse(mrsBytes, NewDomainStrategy(), P.MrsRule)
		if err != nil {
			b.Fatal(err)
		}
		runtime.KeepAlive(s)
	}
}

func BenchmarkClassicalStrategyCompiledMatch(b *testing.B) {
	compiled := NewClassicalStrategy(testClassicalParseRule)
	for i := range 500 {
		compiled.Insert("DOMAIN-SUFFIX,service-" + string(rune('a'+(i%26))) + ".example.org")
		compiled.Insert("DOMAIN,exact-" + string(rune('a'+(i%26))) + ".example.net")
	}
	compiled.Insert("IP-CIDR,198.51.100.0/24,no-resolve")
	compiled.FinishInsert()

	meta := &C.Metadata{Host: "api.service-z.example.org", DstPort: 443}
	helper := (C.RuleMatchHelper{}).WithRuleHost(meta)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !compiled.Match(meta, helper) {
			b.Fatal("expected match")
		}
	}
}
