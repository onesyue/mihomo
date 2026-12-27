package tunnel

import (
	"context"
	"strings"

	C "github.com/metacubex/mihomo/constant"

	"golang.org/x/exp/slices"
)

const maxInspectChainDepth = 16

// RuleMatchInspection holds the pure, side-effect-free result of evaluating
// mihomo's active routing mode, compiled rules / rule-providers, and resolved
// proxy-group selection chain.
type RuleMatchInspection struct {
	Mode        TunnelMode
	RuleType    string
	RulePayload string
	Adapter     string
	Chain       []string
	Leaf        string
}

// CanonicalRuleType formats C.RuleType into Clash's canonical rule token
// (e.g., "RULE-SET", "DOMAIN-SUFFIX", "IP-CIDR", "MATCH").
func CanonicalRuleType(rt C.RuleType) string {
	switch rt {
	case C.Domain:
		return "DOMAIN"
	case C.DomainSuffix:
		return "DOMAIN-SUFFIX"
	case C.DomainKeyword:
		return "DOMAIN-KEYWORD"
	case C.DomainRegex:
		return "DOMAIN-REGEX"
	case C.DomainWildcard:
		return "DOMAIN-WILDCARD"
	case C.GEOSITE:
		return "GEOSITE"
	case C.GEOIP:
		return "GEOIP"
	case C.SrcGEOIP:
		return "SRC-GEOIP"
	case C.IPASN:
		return "IP-ASN"
	case C.SrcIPASN:
		return "SRC-IP-ASN"
	case C.IPCIDR:
		return "IP-CIDR"
	case C.SrcIPCIDR:
		return "SRC-IP-CIDR"
	case C.IPSuffix:
		return "IP-SUFFIX"
	case C.SrcIPSuffix:
		return "SRC-IP-SUFFIX"
	case C.SrcPort:
		return "SRC-PORT"
	case C.DstPort:
		return "DST-PORT"
	case C.InPort:
		return "IN-PORT"
	case C.DSCP:
		return "DSCP"
	case C.InUser:
		return "IN-USER"
	case C.InName:
		return "IN-NAME"
	case C.InType:
		return "IN-TYPE"
	case C.ProcessName:
		return "PROCESS-NAME"
	case C.ProcessPath:
		return "PROCESS-PATH"
	case C.ProcessNameRegex:
		return "PROCESS-NAME-REGEX"
	case C.ProcessPathRegex:
		return "PROCESS-PATH-REGEX"
	case C.ProcessNameWildcard:
		return "PROCESS-NAME-WILDCARD"
	case C.ProcessPathWildcard:
		return "PROCESS-PATH-WILDCARD"
	case C.RematchName:
		return "REMATCH-NAME"
	case C.RuleSet:
		return "RULE-SET"
	case C.Network:
		return "NETWORK"
	case C.Uid:
		return "UID"
	case C.SubRules:
		return "SUB-RULE"
	case C.MATCH:
		return "MATCH"
	case C.AND:
		return "AND"
	case C.OR:
		return "OR"
	case C.NOT:
		return "NOT"
	default:
		return strings.ToUpper(rt.String())
	}
}

// InspectRuleMatch evaluates the live routing mode, rules, and proxy groups
// purely in memory without outbound DNS resolution, process table inspection,
// Fake-IP mutation, RuleWrapper hit/miss counter mutation, or connection tracking.
func InspectRuleMatch(metadata *C.Metadata) RuleMatchInspection {
	var meta *C.Metadata
	if metadata != nil {
		meta = metadata.Clone()
	} else {
		meta = &C.Metadata{NetWork: C.TCP, Type: C.INNER, DstPort: 443}
	}
	fixMetadata(meta)

	configMux.RLock()
	defer configMux.RUnlock()

	currentMode := Mode()
	var (
		targetProxy C.Proxy
		targetName  string
		matchedRule C.Rule
	)

	switch currentMode {
	case Direct:
		targetName = "DIRECT"
		targetProxy = proxies["DIRECT"]
	case Global:
		targetName = "GLOBAL"
		targetProxy = proxies["GLOBAL"]
		if targetProxy == nil {
			targetName = "DIRECT"
			targetProxy = proxies["DIRECT"]
		}
	default:
		targetProxy, matchedRule = matchPureLocked(meta)
		if targetProxy != nil {
			targetName = targetProxy.Name()
		} else {
			targetName = "DIRECT"
			targetProxy = proxies["DIRECT"]
		}
	}

	var ruleType, rulePayload string
	if matchedRule != nil {
		ruleType = CanonicalRuleType(matchedRule.RuleType())
		rulePayload = matchedRule.Payload()
	}

	chain, leaf := resolveProxyChainLocked(targetProxy, targetName, meta)
	return RuleMatchInspection{
		Mode:        currentMode,
		RuleType:    ruleType,
		RulePayload: rulePayload,
		Adapter:     targetName,
		Chain:       chain,
		Leaf:        leaf,
	}
}

func matchPureLocked(metadata *C.Metadata) (C.Proxy, C.Rule) {
	helper := C.RuleMatchHelper{
		// Pure no-resolve inspection: never trigger live outbound DNS or OS process lookup.
		ResolveIP:   nil,
		FindProcess: nil,
		CheckPassRule: func(adapterName string) bool {
			adapter, ok := proxies[adapterName]
			if !ok {
				return false
			}
			visited := make(map[string]struct{}, 4)
			for depth, cur := 0, adapter; cur != nil && depth < maxInspectChainDepth; depth++ {
				if _, seen := visited[cur.Name()]; seen {
					break
				}
				visited[cur.Name()] = struct{}{}
				if cur.Type() == C.PassRule {
					return true
				}
				cur = cur.Unwrap(metadata, false)
			}
			return false
		},
	}

	var rematchChain []string
	for len(rematchChain) < maxInspectChainDepth {
		helper = helper.WithRuleHost(metadata)
		var rematchProxy C.Proxy
		var rematchRule C.Rule

		var activeRules []C.Rule
		if sr, ok := subRules[metadata.SpecialRules]; ok {
			activeRules = sr
		} else {
			activeRules = rules
		}

	ScanRules:
		for _, ruleSet := range [2][]C.Rule{prependRules, activeRules} {
		GetRules:
			for _, rawRule := range ruleSet {
				if rawRule == nil {
					continue
				}
				evalRule := rawRule
				if rw, ok := rawRule.(C.RuleWrapper); ok {
					if rw.IsDisabled() {
						continue
					}
					// Unwrap to avoid mutating live HitCount/HitAt/MissCount/MissAt statistics.
					evalRule = rw.Unwrap()
				}
				if matched, ada := evalRule.Match(metadata, helper); matched {
					adapter, ok := proxies[ada]
					if !ok {
						continue
					}

					isPass := false
					var foundRematch C.Proxy
					visited := make(map[string]struct{}, 4)
					for depth, cur := 0, adapter; cur != nil && depth < maxInspectChainDepth; depth++ {
						if _, seen := visited[cur.Name()]; seen {
							break
						}
						visited[cur.Name()] = struct{}{}
						if cur.Type() == C.Pass {
							isPass = true
							break
						}
						if cur.Type() == C.Rematch {
							foundRematch = cur
							break
						}
						cur = cur.Unwrap(metadata, false)
					}
					if isPass {
						continue GetRules
					}
					if foundRematch != nil {
						rematchProxy = foundRematch
						rematchRule = evalRule
						break ScanRules
					}

					if metadata.NetWork == C.UDP && !adapter.SupportUDP() {
						continue
					}

					return adapter, evalRule
				}
			}
		}

		if rematchProxy != nil {
			if slices.Contains(rematchChain, rematchProxy.Name()) {
				return rematchProxy, rematchRule
			}
			rematchChain = append(rematchChain, rematchProxy.Name())
			conn, err := rematchProxy.DialContext(context.Background(), metadata)
			if conn != nil {
				_ = conn.Close()
			}
			if err != nil {
				return rematchProxy, rematchRule
			}
			continue
		}
		return proxies["DIRECT"], nil
	}
	return proxies["DIRECT"], nil
}

func resolveProxyChainLocked(start C.Proxy, fallbackName string, metadata *C.Metadata) ([]string, string) {
	if start == nil {
		if fallbackName == "" {
			fallbackName = "DIRECT"
		}
		return []string{fallbackName}, fallbackName
	}

	chain := make([]string, 0, 4)
	visited := make(map[string]struct{}, 4)
	current := start
	for range maxInspectChainDepth {
		if current == nil {
			break
		}
		name := current.Name()
		if _, seen := visited[name]; seen {
			break
		}
		visited[name] = struct{}{}
		chain = append(chain, name)

		next := current.Unwrap(metadata, false)
		if next == nil {
			if nowProvider, ok := current.Adapter().(interface{ Now() string }); ok {
				if nowName := nowProvider.Now(); nowName != "" && nowName != name {
					next = proxies[nowName]
				}
			}
		}
		if next == nil {
			break
		}
		current = next
	}
	if len(chain) == 0 {
		name := start.Name()
		return []string{name}, name
	}
	return chain, chain[len(chain)-1]
}
