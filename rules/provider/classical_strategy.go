package provider

import (
	"fmt"
	"strings"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
)

type classicalSegment struct {
	rule            C.Rule
	domains         map[string]struct{}
	suffixes        *trie.DomainSet
	suffixBuilder   *trie.DomainSetBuilder
	ipcidr          *cidr.IpCidrSet
	isSrc           bool
	noResolve       bool
	isHostSegment   bool
	isIPCIDRSegment bool
}

func (s *classicalSegment) matchHost(host string) bool {
	if s.domains != nil {
		if _, ok := s.domains[host]; ok {
			return true
		}
	}
	return s.suffixes != nil && host != "" && s.suffixes.Has(host)
}

func (s *classicalSegment) matchIP(metadata *C.Metadata, helper C.RuleMatchHelper) bool {
	if !s.noResolve && !s.isSrc && helper.ResolveIP != nil {
		helper.ResolveIP()
	}
	ip := metadata.DstIP
	if s.isSrc {
		ip = metadata.SrcIP
	}
	return ip.IsValid() && s.ipcidr.IsContain(ip)
}

type classicalStrategy struct {
	rules    []C.Rule
	segments []classicalSegment
	compiled bool
	count    int
	parse    common.ParseRuleFunc
}

func (c *classicalStrategy) Behavior() P.RuleBehavior {
	return P.Classical
}

func (c *classicalStrategy) Match(metadata *C.Metadata, helper C.RuleMatchHelper) bool {
	if !c.compiled {
		for _, rule := range c.rules {
			if m, _ := rule.Match(metadata, helper); m {
				return true
			}
		}
		return false
	}

	var (
		host      string
		hostReady bool
	)
	for i := range c.segments {
		seg := &c.segments[i]
		switch {
		case seg.isHostSegment:
			if !hostReady {
				host = helper.LowerRuleHost(metadata)
				hostReady = true
			}
			if seg.matchHost(host) {
				return true
			}
		case seg.isIPCIDRSegment:
			if seg.matchIP(metadata, helper) {
				return true
			}
		default:
			if m, _ := seg.rule.Match(metadata, helper); m {
				return true
			}
		}
	}

	return false
}

func (c *classicalStrategy) Count() int {
	return c.count
}

func (c *classicalStrategy) Reset() {
	c.rules = nil
	c.segments = nil
	c.compiled = false
	c.count = 0
}

func (c *classicalStrategy) Insert(rule string) {
	r, err := c.payloadToRule(rule)
	if err != nil {
		log.Warnln("parse classical rule [%s] error: %s", rule, err.Error())
		return
	}
	if c.compiled {
		c.segments = append(c.segments, classicalSegment{rule: r})
	} else {
		c.rules = append(c.rules, r)
	}
	c.count++
}

func (c *classicalStrategy) payloadToRule(rule string) (C.Rule, error) {
	tp, payload, target, params := common.ParseRulePayload(rule, false)
	switch tp {
	case "MATCH", "RULE-SET", "SUB-RULE":
		return nil, fmt.Errorf("unsupported rule type on classical rule-set: %s", tp)
	}
	return c.parse(tp, payload, target, params, nil)
}

func canCompileDomainSuffixToTrie(suffix string) bool {
	if suffix == "" || strings.ContainsAny(suffix, "*+") {
		return false
	}
	if strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") || strings.Contains(suffix, "..") {
		return false
	}
	_, err := trie.ValidAndSplitDomain("+." + suffix)
	return err == nil
}

func (c *classicalStrategy) ensureHostSegment() *classicalSegment {
	if n := len(c.segments); n > 0 && c.segments[n-1].isHostSegment {
		return &c.segments[n-1]
	}
	c.segments = append(c.segments, classicalSegment{isHostSegment: true})
	return &c.segments[len(c.segments)-1]
}

func (c *classicalStrategy) ensureIPSegment(isSrc, noResolve bool) *classicalSegment {
	if n := len(c.segments); n > 0 {
		last := &c.segments[n-1]
		if last.isIPCIDRSegment && last.isSrc == isSrc && last.noResolve == noResolve {
			return last
		}
	}
	c.segments = append(c.segments, classicalSegment{
		ipcidr:          cidr.NewIpCidrSet(),
		isSrc:           isSrc,
		noResolve:       noResolve,
		isIPCIDRSegment: true,
	})
	return &c.segments[len(c.segments)-1]
}

func (c *classicalStrategy) FinishInsert() {
	if c.compiled {
		return
	}
	c.segments = nil
	for _, rule := range c.rules {
		switch r := rule.(type) {
		case *common.Domain:
			seg := c.ensureHostSegment()
			if seg.domains == nil {
				seg.domains = make(map[string]struct{})
			}
			seg.domains[r.Payload()] = struct{}{}
		case *common.DomainSuffix:
			suffix := r.Payload()
			if !canCompileDomainSuffixToTrie(suffix) {
				c.segments = append(c.segments, classicalSegment{rule: rule})
				continue
			}
			seg := c.ensureHostSegment()
			if seg.suffixBuilder == nil {
				seg.suffixBuilder = &trie.DomainSetBuilder{}
			}
			if err := seg.suffixBuilder.Insert("+." + suffix); err != nil {
				c.segments = append(c.segments, classicalSegment{rule: rule})
			}
		case *common.IPCIDR:
			prefix, isSrc, noResolve := r.Options()
			seg := c.ensureIPSegment(isSrc, noResolve)
			if err := seg.ipcidr.AddIpCidr(prefix); err != nil {
				c.segments = append(c.segments, classicalSegment{rule: rule})
			}
		default:
			c.segments = append(c.segments, classicalSegment{rule: rule})
		}
	}

	for i := range c.segments {
		seg := &c.segments[i]
		if seg.suffixBuilder != nil {
			seg.suffixes = seg.suffixBuilder.Build()
			seg.suffixBuilder = nil
		}
		if seg.ipcidr != nil {
			_ = seg.ipcidr.Merge()
		}
	}

	c.rules = nil
	c.compiled = true
}

func NewClassicalStrategy(parse common.ParseRuleFunc) *classicalStrategy {
	return &classicalStrategy{rules: []C.Rule{}, parse: parse}
}
