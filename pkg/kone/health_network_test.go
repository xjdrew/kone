package kone

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHealthPublicScopeExcludesReservedAddressesAndOwnedTargets(t *testing.T) {
	one := healthPolicyEngine(t, "direct-first")
	snapshot := one.policy.Load()
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "::1", "fc00::1", "2001:db8::1", "64:ff9b::808:808", "2002:808:808::1", "3fff::1", "::ffff:127.0.0.1", "2001:4860::1%scope"} {
		require.False(t, publicProbeTarget(snapshot, netip.MustParseAddr(value)), value)
	}
	for _, value := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		require.True(t, publicProbeTarget(snapshot, netip.MustParseAddr(value)), value)
	}
	snapshot.rule.retired = []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")}
	snapshot.rule.directDomains["8.8.8.8"] = true
	require.False(t, publicProbeTarget(snapshot, netip.MustParseAddr("1.1.1.1")))
	require.False(t, publicProbeTarget(snapshot, netip.MustParseAddr("8.8.8.8")))
	for _, domain := range []string{"a.local", "printer", "corp.internal", "service.home.arpa", "hidden.onion", "bad domain.example"} {
		require.False(t, publicProbeDomain(domain))
	}
	require.True(t, publicProbeDomain("service.example.com"))
}

func TestHealthFingerprintUsesNetworkMeaningAndDoesNotMutateSnapshots(t *testing.T) {
	context := DNSSystemContext{DefaultServers: []string{"8.8.8.8:53", "1.1.1.1:53"}, SearchDomains: []string{"home.example", "office.example"}, Scopes: []DNSSystemScope{
		{Suffix: "private.example", Interface: "vpn", Servers: []string{"192.0.2.53:53", "192.0.2.54:53"}, Exact: true},
		{Suffix: ".", Interface: "owned-tun", Servers: []string{"10.192.0.1:53"}},
	}}
	links := []string{"eth0:1:up", "eth0:192.0.2.1/24"}
	routes := []string{"default via eth0", "192.0.2.0/24 via eth0"}
	first := healthContextFingerprint("owned-tun", links, context, routes)
	reordered := cloneDNSSystemContext(context)
	reordered.DefaultServers[0], reordered.DefaultServers[1] = reordered.DefaultServers[1], reordered.DefaultServers[0]
	reordered.SearchDomains[0], reordered.SearchDomains[1] = reordered.SearchDomains[1], reordered.SearchDomains[0]
	reordered.Scopes[0].Servers[0], reordered.Scopes[0].Servers[1] = reordered.Scopes[0].Servers[1], reordered.Scopes[0].Servers[0]
	reordered.Scopes[1].Servers[0] = "10.193.0.1:53"
	require.Equal(t, first, healthContextFingerprint("owned-tun", []string{links[1], links[0]}, reordered, []string{routes[1], routes[0]}))
	require.Equal(t, "192.0.2.53:53", context.Scopes[0].Servers[0])
	reordered.Scopes[0].Unavailable = true
	require.NotEqual(t, first, healthContextFingerprint("owned-tun", links, reordered, routes))
	require.NotEqual(t, first, healthContextFingerprint("owned-tun", links, context, []string{"default via vpn"}))
}
