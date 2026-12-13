package rules_test

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	"github.com/stretchr/testify/require"
)

func TestMixedCaseRoutingDomains(t *testing.T) {
	for _, rule := range []struct{ kind, value string }{
		{"DOMAIN", "docs.example.test"},
		{"DOMAIN-SUFFIX", "example.test"},
		{"DOMAIN-KEYWORD", "docs"},
		{"DOMAIN-WILDCARD", "*.example.test"},
		{"DOMAIN-REGEX", "^docs[.]example[.]test$"},
	} {
		t.Run(rule.kind, func(t *testing.T) {
			r, err := rules.ParseRule(rule.kind, rule.value, "documentation", nil, nil)
			require.NoError(t, err)
			for _, m := range []*C.Metadata{{Host: "Docs.Example.Test"}, {Host: "other.test", SniffHost: "Docs.Example.Test"}} {
				original := *m
				for _, h := range []C.RuleMatchHelper{{}, (C.RuleMatchHelper{}).WithRuleHost(m)} {
					matched, target := r.Match(m, h)
					require.True(t, matched)
					require.Equal(t, "documentation", target)
					matched, _ = r.Match(&C.Metadata{Host: "other.invalid"}, h)
					require.False(t, matched)
				}
				require.Equal(t, original, *m)
			}
		})
	}
}

func TestPreparedRuleHost(t *testing.T) {
	m := &C.Metadata{Host: "Docs.Example.Test"}
	h := (C.RuleMatchHelper{}).WithRuleHost(m)
	require.Zero(t, testing.AllocsPerRun(50, func() {
		if h.LowerRuleHost(m) != "docs.example.test" {
			t.Fatal("wrong normalized rule host")
		}
	}))
	m.SniffHost = "New.Example.Test"
	require.Equal(t, "new.example.test", h.LowerRuleHost(m))

	// The regular expression compiler supports explicit case-sensitive groups.
	r, err := rules.ParseRule("DOMAIN-REGEX", "(?-i:^New[.]Example[.]Test$)", "documentation", nil, nil)
	require.NoError(t, err)
	matched, _ := r.Match(m, h)
	require.True(t, matched)
}
