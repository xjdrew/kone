package kone

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func healthPolicyEngine(t *testing.T, mode string) *One {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Policy.Mode = mode
	cfg.Policy.PreferredProxyID = "office-id"
	cfg.Outbounds = []OutboundConfig{{ID: "office-id", Name: "office", URL: "http://127.0.0.1:1"}}
	final := BuiltinDirect
	if mode == "proxy-first" {
		final = "office"
		cfg.Core.AutoRoute = true
	}
	cfg.Rule = []RuleConfig{{Schema: "FINAL", Outbound: final}}
	rule := NewRule(cfg.Rule, cfg.Outbounds)
	rule.protectPolicy(cfg)
	one := &One{dns: &DNS{}}
	one.policy.Store(&runtimeSnapshot{version: 1, configVersion: 7, cfg: cfg, rule: rule})
	return one
}

// testDNSUpstream keeps routing tests independent of the host's DNS and routes.
func testDNSUpstream(t *testing.T) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		reply := testDNSAnswer(request)
		_ = w.WriteMsg(reply)
	})
	return startDNSListeners(t, handler, handler)
}

func testDNSAnswer(request *dns.Msg) *dns.Msg {
	reply := new(dns.Msg).SetReply(request)
	header := dns.RR_Header{Name: request.Question[0].Name, Rrtype: request.Question[0].Qtype, Class: dns.ClassINET, Ttl: 60}
	switch request.Question[0].Qtype {
	case dns.TypeA:
		reply.Answer = []dns.RR{&dns.A{Hdr: header, A: net.ParseIP("203.0.113.9")}}
	case dns.TypeAAAA:
		reply.Answer = []dns.RR{&dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::9")}}
	}
	return reply
}
