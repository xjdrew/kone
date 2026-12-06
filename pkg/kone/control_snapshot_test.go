package kone

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	processinfo "github.com/xjdrew/kone/pkg/process"
)

func TestFrozenObservationKeepsSampleTimeAndExpiresPrivateDetails(t *testing.T) {
	now := time.Unix(100, 100_000_000)
	observer := NewTrafficObserver(ObservationOptions{Now: func() time.Time { return now }, Retention: 5 * time.Second})
	flow := observer.Begin(FlowRecord{Protocol: "tcp", Target: "private.example:443", Source: "192.0.2.1:1234"})
	flow.Decision(RoutingDecision{RuleID: "test-rule", Outbound: BuiltinDirect}, BuiltinDirect, "192.0.2.2:443", true)
	flow.AddUpload(128, 1)
	flow.AddDownload(256, 1)
	flow.Finish(nil, false)
	live := observer.Snapshot(TrafficQuery{})
	require.False(t, live.Frozen)
	now = now.Add(time.Second)
	observer.freeze()
	first := observer.Snapshot(TrafficQuery{})
	require.True(t, first.Frozen)
	require.Equal(t, now, first.Timestamp)
	require.Equal(t, float64(128), first.Totals.UploadRate)
	now = now.Add(3 * time.Second)
	observer.freeze() // Idempotent: polling cannot refresh the historical time.
	flow.Process(processinfo.Result{Status: "matched", Name: "late-process"})
	flow.UpdateTarget("late.example", "198.18.1.2", "late.example:443")
	flow.Stage("late-stage")
	flow.Decision(RoutingDecision{RuleID: "late-rule"}, "late-outbound", "", false)
	flow.TransferError(errors.New("late-error"))
	flow.AddDownload(999, 1)
	late := observer.Begin(FlowRecord{Target: "new-after-stop.example"})
	late.AddUpload(1000, 1)
	late.Finish(nil, false)
	second := observer.Snapshot(TrafficQuery{})
	require.Equal(t, first, second)
	now = now.Add(3 * time.Second)
	expired := observer.Snapshot(TrafficQuery{})
	require.True(t, expired.Frozen)
	require.Equal(t, first.Timestamp, expired.Timestamp)
	require.Empty(t, expired.Records, "privacy expiry must use real elapsed time after sampling stops")
	require.Equal(t, uint64(384), expired.Totals.Bytes)
	encoded, err := json.Marshal(expired)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "private.example")
	require.NotContains(t, string(encoded), "192.0.2.1")
	require.NotContains(t, string(encoded), "test-rule")
	observer.Clear()
	cleared := observer.Snapshot(TrafficQuery{})
	require.True(t, cleared.Frozen)
	require.Equal(t, first.Timestamp, cleared.Timestamp)
	require.Empty(t, cleared.Records)
}

func TestStoppingLocalEngineFreezesOnlyAfterCleanup(t *testing.T) {
	network, sockets := newMemoryNetwork(), &loopSockets{}
	one := lifecycleEngine(t, network, sockets)
	observer := NewTrafficObserver(ObservationOptions{})
	require.NoError(t, one.SetTrafficObserver(observer))
	cancel, done := runReady(t, one)
	observer.SetRecording(false)
	traffic, err := one.TrafficData(TrafficQuery{})
	require.NoError(t, err)
	require.False(t, traffic.Frozen, "recording preference is independent of lifecycle freeze")
	cancel()
	require.NoError(t, waitRun(t, done))
	traffic, err = one.TrafficData(TrafficQuery{})
	require.NoError(t, err)
	require.True(t, traffic.Frozen)
	stoppedAt := traffic.Timestamp
	require.NoError(t, one.Close())
	second, err := one.TrafficData(TrafficQuery{})
	require.NoError(t, err)
	require.Equal(t, stoppedAt, second.Timestamp)
	assertReleased(t, network, sockets)
}

func TestClosingUnstartedLocalEngineFreezesItsObservation(t *testing.T) {
	one := lifecycleEngine(t, newMemoryNetwork(), &loopSockets{})
	require.NoError(t, one.Close())
	traffic, err := one.TrafficData(TrafficQuery{})
	require.NoError(t, err)
	require.True(t, traffic.Frozen)
	require.False(t, traffic.Timestamp.IsZero())
	// A canceled start of an already closed engine cannot thaw the snapshot.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, one.Run(ctx))
	require.Equal(t, traffic.Timestamp, one.TrafficSnapshot(TrafficQuery{}).Timestamp)
}
