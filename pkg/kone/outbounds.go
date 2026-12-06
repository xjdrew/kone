package kone

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/xjdrew/kone/pkg/proxy"
)

type configuredOutbound struct {
	kind        OutboundType
	proxy       *proxy.Proxy
	udpFallback string
	disabled    bool
	id          string
}

var ErrUDPUnsupported = errors.New("outbound does not support UDP")
var ErrRejected = errors.New("connection rejected by proxy rules")
var ErrOutboundDisabled = fmt.Errorf("outbound is disabled: %w", ErrRejected)

func (cfg OutboundConfig) IsEnabled() bool { return cfg.Enabled == nil || *cfg.Enabled }

type Outbounds struct {
	entries    map[string]configuredOutbound
	dial       func(context.Context, string, string) (net.Conn, error)
	directDial func(context.Context, string, string) (net.Conn, error)
}

func (p *Outbounds) CheckEnabled(name string) error {
	entry, ok := p.entries[name]
	if !ok {
		return fmt.Errorf("unknown outbound %q", name)
	}
	if entry.disabled {
		return fmt.Errorf("outbound %q: %w", name, ErrOutboundDisabled)
	}
	return nil
}

func (p *Outbounds) Dial(name, addr string) (net.Conn, error) {
	return p.DialContext(context.Background(), name, addr)
}

func (p *Outbounds) DialContext(ctx context.Context, name, addr string) (net.Conn, error) {
	dial := p.dial
	if name == BuiltinDirect && p.directDial != nil {
		dial = p.directDial
	}
	if observe, ok := ctx.Value(diagnosticTransportKey{}).(diagnosticTransportObserver); ok {
		transport := dial
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			start := time.Now()
			conn, err := transport(ctx, network, address)
			observe(address, time.Since(start), err)
			return conn, err
		}
	}
	outbound, ok := p.entries[name]
	if !ok {
		return nil, fmt.Errorf("unknown outbound %q", name)
	}
	if outbound.disabled {
		return nil, fmt.Errorf("outbound %q: %w", name, ErrOutboundDisabled)
	}
	switch outbound.kind {
	case OutboundReject:
		return nil, ErrRejected
	case OutboundDirect:
		return dial(ctx, "tcp", addr)
	case OutboundProxy:
		slog.Debug("Dialing proxy", "destination", addr, "outbound", name)
		return outbound.proxy.DialContextVia(ctx, "tcp", addr, dial)
	}
	return nil, fmt.Errorf("invalid outbound type for %q", name)
}

// SupportsUDP describes the actual transport implementation. Native SOCKS5/SS
// associations are distinct from explicit direct fallback on TCP-only proxies.
func (p *Outbounds) SupportsUDP(name string) bool {
	entry, ok := p.entries[name]
	return ok && !entry.disabled && (entry.kind == OutboundDirect || entry.kind == OutboundProxy && entry.proxy.SupportsUDP())
}

// UDPOutbound resolves policy before DNS or dialing. Fallbacks are explicitly
// configured terminal targets, and can never turn a reject rule into a dial.
func (p *Outbounds) UDPOutbound(name string) (string, error) {
	entry, ok := p.entries[name]
	if !ok {
		return "", fmt.Errorf("unknown outbound %q", name)
	}
	if entry.disabled {
		return "", fmt.Errorf("outbound %q: %w", name, ErrOutboundDisabled)
	}
	if entry.kind == OutboundReject {
		return "", fmt.Errorf("outbound %q: %w", name, ErrRejected)
	}
	if p.SupportsUDP(name) {
		return name, nil
	}
	switch entry.udpFallback {
	case BuiltinDirect:
		return BuiltinDirect, nil
	case BuiltinReject:
		return "", fmt.Errorf("outbound %q UDP fallback reject: %w", name, ErrRejected)
	default:
		return "", fmt.Errorf("outbound %q: %w; configure udp-fallback explicitly to allow direct UDP", name, ErrUDPUnsupported)
	}
}

func (p *Outbounds) DialUDPContext(ctx context.Context, name, addr string) (net.Conn, error) {
	target, err := p.UDPOutbound(name)
	if err != nil {
		return nil, err
	}
	if target == BuiltinDirect {
		network := "udp4"
		host, _, _ := net.SplitHostPort(addr)
		if address, err := netip.ParseAddr(host); err == nil && address.Is6() && !address.Is4In6() {
			network = "udp6"
		}
		if p.directDial != nil {
			return p.directDial(ctx, network, addr)
		}
		return p.dial(ctx, network, addr)
	}
	// A failed association is a real proxy failure, never permission to
	// silently switch to direct or to execute an unrelated fallback policy.
	return p.entries[target].proxy.DialUDPContextVia(ctx, addr, p.dial)
}

func NewOutbounds(config []OutboundConfig) (*Outbounds, error) { return compileOutbounds(config) }

func validateOutbounds(config []OutboundConfig) (map[string]OutboundType, error) {
	outbounds, err := compileOutbounds(config)
	if err != nil {
		return nil, err
	}
	types := make(map[string]OutboundType, len(outbounds.entries))
	for name, entry := range outbounds.entries {
		types[name] = entry.kind
	}
	return types, nil
}

func compileOutbounds(config []OutboundConfig) (*Outbounds, error) {
	ids := map[string]bool{}
	types := builtinOutbounds()
	p := &Outbounds{entries: make(map[string]configuredOutbound, len(config)+2), dial: proxy.Direct.DialContext}
	for name, kind := range types {
		p.entries[name] = configuredOutbound{kind: kind}
	}
	for i, o := range config {
		if o.ID != "" {
			if ids[o.ID] || len(o.ID) > 128 || strings.ContainsAny(o.ID, "\x00\r\n\t ") {
				return nil, fmt.Errorf("outbounds[%d]: id must be unique and contain no whitespace or control characters", i+1)
			}
			ids[o.ID] = true
		}
		fail := func(reason string) error { return fmt.Errorf("outbounds[%d]: %s", i+1, reason) }
		if o.Name == "" || strings.TrimSpace(o.Name) != o.Name || strings.ContainsAny(o.Name, "\x00\r\n\t") {
			return nil, fail("name must be nonempty with no surrounding whitespace or control characters")
		}
		for name := range builtinOutbounds() {
			if strings.EqualFold(o.Name, name) {
				return nil, fail("name is reserved for built-in outbound " + name)
			}
		}
		if _, exists := types[o.Name]; exists {
			return nil, fail("duplicate outbound name " + o.Name)
		}
		dialer, err := proxy.FromURL(o.URL)
		if err != nil {
			return nil, fail("invalid proxy URL (expected http, https, socks5 or ss with a host and optional port)")
		}
		// Keep fallback targets terminal: never recurse through another
		// unsupported proxy or a cycle.
		if o.UDPFallback != "" && o.UDPFallback != BuiltinDirect && o.UDPFallback != BuiltinReject {
			return nil, fail("udp-fallback must be direct or reject")
		}
		if o.CheckTarget != "" {
			if _, err := NormalizeConnectionTarget(o.CheckTarget); err != nil {
				return nil, fail("check-target requires a valid domain/IP and an optional port (default 80)")
			}
		}
		types[o.Name] = OutboundProxy
		p.entries[o.Name] = configuredOutbound{kind: OutboundProxy, proxy: dialer, udpFallback: o.UDPFallback, disabled: !o.IsEnabled(), id: o.ID}
	}
	return p, nil
}

func (p *Outbounds) bypassEndpoints(rule *Rule) {
	for _, entry := range p.entries {
		if entry.kind == OutboundProxy && !entry.disabled {
			// The proxy's transport bypasses capture through its bound dialer.
			// Bootstrap DNS needs real addresses; unrelated business connections
			// to this host still follow the user's ordered routing rules.
			rule.endpointDNS[normalizeDomain(entry.proxy.URL.Hostname())] = true
		}
	}
}
