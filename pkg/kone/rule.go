//
//   date  : 2016-05-13
//   author: xjdrew
//

package kone

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/xjdrew/kone/pkg/geoip"
)

// CaptureOutbound is a DNS-only policy: reserve a Fake-IP so the subsequent
// flow can apply protocol/port selectors. It is never a dial target.
const CaptureOutbound = "@capture"

type RoutingDecision struct {
	Pool              string   `json:"pool,omitempty"`
	Evidence          string   `json:"evidence,omitempty"`
	Candidates        []string `json:"candidates,omitempty"`
	Domain            string   `json:"domain,omitempty"`
	DecisionSource    string   `json:"decision_source,omitempty"`
	ExpiresAt         string   `json:"expires_at,omitempty"`
	ConfigVersion     uint64   `json:"config_version"`
	GeoIPVersion      string   `json:"geoip_version"`
	GeoIPSHA256       string   `json:"geoip_sha256"`
	RuleID            string   `json:"rule_id"`
	RuleType          string   `json:"rule_type"`
	RuleName          string   `json:"rule_name"`
	RuleSource        string   `json:"rule_source"`
	RuleOrder         int      `json:"rule_order"`
	Outbound          string   `json:"outbound"`
	EffectiveOutbound string   `json:"effective_outbound"`
	Fallback          bool     `json:"fallback"`
	Protocol          string   `json:"protocol,omitempty"`
	Port              uint16   `json:"port,omitempty"`
	Protected         bool     `json:"protected"`
	CaptureOnly       bool     `json:"capture_only"`
	Reason            string   `json:"reason"`
}

type decisionRule struct {
	expires time.Time
	config  RuleConfig
	pattern Pattern
	id      string
	order   int
}

func normalizeDomain(domain string) string { return strings.TrimSuffix(strings.ToLower(domain), ".") }

// ProxyDNS compares the known domain, CNAME and address evidence using the
// original rule order, retaining protected endpoint bypass.
func (rule *Rule) ProxyDNS(domain string, msg *dns.Msg) string {
	return rule.DecideDNS(domain, msg, "", 0).Outbound
}

type Rule struct {
	retired       []netip.Prefix
	now           func() time.Time
	directDomains map[string]bool // always direct connect for proxy domain
	endpointDNS   map[string]bool // bootstrap proxy names keep real DNS answers
	patterns      []Pattern
	outbounds     map[string]OutboundType
	decisions     []decisionRule
	geoIP         *geoip.Database
	protected     []netip.Prefix
	synthetic     []netip.Prefix
}

// Built-in and configured targets share the same immutable routing registry.
func (rule *Rule) OutboundType(name string) OutboundType {
	if name == CaptureOutbound {
		return OutboundProxy
	}
	return rule.outbounds[name]
}

func (rule *Rule) DirectDomain(domain string) {
	slog.Debug("Proxy endpoint bypass added", "domain", domain)
	rule.directDomains[normalizeDomain(domain)] = true
}

// match a proxy for target `val`
func (rule *Rule) Proxy(val interface{}) string {
	return rule.Decide(val, "", 0).Outbound
}

// Decide evaluates a literal address or a domain whose DNS evidence is pending.
func (rule *Rule) Decide(val any, protocol string, port uint16) RoutingDecision {
	return rule.decideLayered(val, nil, protocol, port)
}

func (entry decisionRule) decision(protocol string, port uint16) RoutingDecision {
	source := entry.config.Source
	if source == "" {
		source = "config"
	}
	name := entry.config.Schema
	if entry.config.Pattern != "" {
		name += " " + entry.config.Pattern
	}
	return RoutingDecision{RuleID: entry.id, RuleType: strings.ToUpper(entry.config.Schema), RuleName: name, RuleSource: source, RuleOrder: entry.order, Outbound: entry.config.Outbound, Protocol: protocol, Port: port, ExpiresAt: entry.config.ExpiresAt, Reason: "ordered rule match"}
}

// DecideDNS evaluates the original domain, verified CNAME chain and addresses.
func (rule *Rule) DecideDNS(domain string, message *dns.Msg, protocol string, port uint16) RoutingDecision {
	return rule.decideLayered(domain, message, protocol, port)
}

func NewRule(rcs []RuleConfig, outbounds []OutboundConfig) *Rule {
	return NewRuleWithGeoIP(rcs, outbounds, geoip.Builtin())
}

func NewRuleWithGeoIP(rcs []RuleConfig, outbounds []OutboundConfig, database *geoip.Database) *Rule {
	if database == nil {
		database = geoip.Builtin()
	}
	rule := &Rule{
		directDomains: map[string]bool{},
		endpointDNS:   map[string]bool{},
		outbounds:     map[string]OutboundType{},
		geoIP:         database,
	}
	for _, o := range outbounds {
		rule.outbounds[o.Name] = OutboundProxy
	}
	for name, kind := range builtinOutbounds() {
		rule.outbounds[name] = kind
	}

	duplicates := map[string]int{}
	for index, rc := range rcs {
		pattern := CreatePattern(rc)
		if strings.EqualFold(rc.Schema, "GEOIP") {
			pattern = NewGEOIPPatternWithDatabase(rc.Outbound, rc.Pattern, database)
		}
		if pattern != nil {
			rule.patterns = append(rule.patterns, pattern)
			id := rc.ID
			if id == "" {
				key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%v\x00%s", strings.ToUpper(rc.Schema), normalizeDomain(rc.Pattern), rc.Outbound, strings.ToLower(rc.Protocol), rc.Ports, rc.ExpiresAt)
				digest := sha256.Sum256([]byte(key))
				id = "rule-" + hex.EncodeToString(digest[:8])
				duplicates[id]++
				if duplicates[id] > 1 {
					id += fmt.Sprint("-", duplicates[id])
				}
			}
			rc.Ports = append([]uint16(nil), rc.Ports...)
			expires, _ := time.Parse(time.RFC3339, rc.ExpiresAt)
			rule.decisions = append(rule.decisions, decisionRule{config: rc, pattern: pattern, id: id, order: index + 1, expires: expires})
		}
	}
	return rule
}
