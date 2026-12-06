package desktop

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/xjdrew/kone/pkg/kone"
)

func TestFrozenArchiveExpiresDetailsAndPreservesIndependentTotals(t *testing.T) {
	now := time.Now()
	clock := now.Add(-70 * time.Second)
	observer := kone.NewTrafficObserver(kone.ObservationOptions{Now: func() time.Time { return clock }, Retention: time.Minute})
	add := func(target string, size uint64) *kone.ObservedFlow {
		flow := observer.Begin(kone.FlowRecord{Protocol: "tcp", Target: target})
		flow.Decision(kone.RoutingDecision{Outbound: "direct"}, "direct", "", true)
		flow.AddUpload(size, 0)
		flow.Finish(nil, false)
		return flow
	}
	old := add("old-private.example:443", 10)
	clock = now.Add(-40 * time.Second)
	fresh := add("fresh.example:443", 20)
	clock = now.Add(-30 * time.Second)
	traffic := observer.Snapshot(kone.TrafficQuery{})
	remote := &RemoteEngine{closed: true, archive: &StopReply{Traffic: traffic, DNS: DNSReply{Status: kone.DNSRuntimeStatus{HistoryRetentionSeconds: 60}, Queries: []kone.DNSQueryEvent{{Name: "old-private.example", Time: now.Add(-70 * time.Second)}, {Name: "fresh.example", Time: now.Add(-40 * time.Second)}}}}}
	result, err := remote.TrafficData(kone.TrafficQuery{})
	require.NoError(t, err)
	require.Equal(t, uint64(30), result.Totals.Bytes)
	require.Len(t, result.Records, 1)
	require.Equal(t, fresh.ID(), result.Records[0].ID)
	require.True(t, result.Frozen)
	require.Equal(t, traffic.Timestamp, result.Timestamp)
	_, found, err := remote.FlowRecord(old.ID())
	require.NoError(t, err)
	require.False(t, found)
	_, queries, err := remote.DNSData()
	require.NoError(t, err)
	require.Len(t, queries, 1)
	encoded, err := json.Marshal(result)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "old-private.example")
	require.NoError(t, remote.ClearObservation())
	result, err = remote.TrafficData(kone.TrafficQuery{})
	require.NoError(t, err)
	require.Empty(t, result.Records)
	require.Equal(t, []kone.OutboundTraffic{{Name: "direct", Upload: 30}}, result.Outbounds)
	result.Outbounds[0].Upload = 999
	again, err := remote.TrafficData(kone.TrafficQuery{})
	require.NoError(t, err)
	require.Equal(t, uint64(30), again.Outbounds[0].Upload)
	active, err := remote.TrafficData(kone.TrafficQuery{Status: "active-proxy"})
	require.NoError(t, err)
	require.Empty(t, active.Records)
	require.Zero(t, active.Total)
	_, queries, err = remote.DNSData()
	require.NoError(t, err)
	require.Empty(t, queries)
}
