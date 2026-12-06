package kone

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

func serviceBindingBaseName(name string, kind uint16) string {
	name = normalizeDomain(name)
	labels := strings.SplitN(name, ".", 3)
	if len(labels) != 3 || !strings.HasPrefix(labels[0], "_") || len(labels[0]) < 2 || !strings.HasPrefix(labels[1], "_") || len(labels[1]) < 2 {
		return name
	}
	if kind == dns.TypeHTTPS {
		port, err := strconv.ParseUint(labels[0][1:], 10, 16)
		if labels[1] != "_https" || err != nil || port == 0 {
			return name
		}
	}
	return labels[2]
}

// Service-binding hints and alternative endpoints can bypass both Fake-IP
// families before A/AAAA answers arrive. Keep selected domains on their normal
// A/AAAA policy path; direct and protected endpoints retain the original RRset.
func (d *DNS) queryServiceBinding(ctx context.Context, s *runtimeSnapshot, request *dns.Msg) (*dns.Msg, error) {
	owner := normalizeDomain(request.Question[0].Name)
	base := serviceBindingBaseName(owner, request.Question[0].Qtype)
	// Service hints must not bypass the identity retained by A/AAAA policy.
	addressReply, err := d.query(ctx, s, new(dns.Msg).SetQuestion(dns.Fqdn(base), dns.TypeA))
	if err != nil {
		return nil, err
	}
	captured := addressReply.Rcode == dns.RcodeRefused
	for _, address := range dnsAddresses(addressReply) {
		if d.one.dnsTable.IsLocalIP(net.ParseIP(address)) {
			captured = true
		}
	}
	if captured {
		reply := new(dns.Msg).SetReply(request)
		reply.RecursionAvailable = true
		reply.Rcode = addressReply.Rcode
		return reply, nil
	}
	return d.resolve(ctx, request)
}
