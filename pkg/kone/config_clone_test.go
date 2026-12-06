package kone

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigSnapshotOwnsAllCandidateReferences(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNS.Servers = []string{"127.0.0.1:53535"}
	cfg.Outbounds = []OutboundConfig{{ID: "office-id", Name: "office", URL: "http://127.0.0.1:1"}}
	cfg.Policy.Smart.Candidates = []string{"office-id"}
	cfg.Rule = []RuleConfig{{Schema: "FINAL", Outbound: BuiltinDirect}}
	one, err := FromConfig(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, one.Close()) })
	before := one.Snapshot()
	cfg.Policy.Smart.Candidates[0] = "changed-input"
	require.Equal(t, []string{"office-id"}, one.Snapshot().Config.Policy.Smart.Candidates)
	before.Config.Policy.Smart.Candidates[0] = "changed-snapshot"
	after := one.Snapshot()
	require.Equal(t, before.Version, after.Version)
	require.Equal(t, []string{"office-id"}, after.Config.Policy.Smart.Candidates)
}
