package kone

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	processinfo "github.com/xjdrew/kone/pkg/process"
	"github.com/xjdrew/kone/pkg/proxy"
)

type observationClock struct{ nano atomic.Int64 }

func newObservationClock() *observationClock {
	c := &observationClock{}
	c.nano.Store(time.Unix(1000, 0).UnixNano())
	return c
}
func (c *observationClock) now() time.Time          { return time.Unix(0, c.nano.Load()) }
func (c *observationClock) advance(d time.Duration) { c.nano.Add(int64(d)) }

func beginObserved(t *testing.T, o *TrafficObserver, target, protocol string) *ObservedFlow {
	t.Helper()
	f := o.Begin(FlowRecord{Protocol: protocol, Inbound: "tun", Source: "192.0.2.2:1234", Destination: "10.192.0.8:443", Target: target, ConfigVersion: 7})
	f.Decision(RoutingDecision{RuleID: "r1", RuleName: "Example rule", RuleSource: "config", RuleOrder: 1, Outbound: "office"}, "office", "", true)
	f.Stage("transfer")
	return f
}

func TestLiveObservationConservesPayloadAndTerminalCounts(t *testing.T) {
	clock := newObservationClock()
	observer := NewTrafficObserver(ObservationOptions{Now: clock.now})
	flow := beginObserved(t, observer, "example.com:443", "tcp")
	flow.AddUpload(100, 0)
	flow.AddDownload(20, 0)
	clock.advance(time.Second)
	live := observer.Snapshot(TrafficQuery{})
	require.Equal(t, uint64(1), live.Totals.Active)
	require.Equal(t, uint64(120), live.Totals.Bytes)
	require.Equal(t, float64(100), live.Totals.UploadRate)
	require.Equal(t, float64(20), live.Totals.DownloadRate)
	require.Equal(t, "active", live.Records[0].Status)
	require.Equal(t, "unknown", live.Records[0].ProcessStatus)
	require.Empty(t, live.Records[0].RealDestination)
	copy := live.Records[0]
	copy.Target = "modified"
	current, ok := observer.Get(flow.ID())
	require.True(t, ok)
	require.Equal(t, "example.com:443", current.Target)
	flow.Finish(nil, false)
	flow.Finish(errors.New("duplicate close"), false)
	rejected := observer.Begin(FlowRecord{Protocol: "udp", Target: "blocked.example"})
	rejected.Finish(ErrRejected, false)
	final := observer.Snapshot(TrafficQuery{})
	require.Zero(t, final.Totals.Active)
	require.Equal(t, uint64(1), final.Totals.Closed)
	require.Equal(t, uint64(1), final.Totals.Rejected)
	require.Equal(t, uint64(120), final.Totals.Bytes)
}

func TestObservationBoundsRetentionPrivacyAndPagination(t *testing.T) {
	clock := newObservationClock()
	observer := NewTrafficObserver(ObservationOptions{Capacity: 2, Retention: time.Minute, Now: clock.now})
	for index := 0; index < 3; index++ {
		flow := beginObserved(t, observer, fmt.Sprintf("target-%d:443", index), "udp")
		flow.AddUpload(10, 1)
		flow.Finish(nil, false)
	}
	snapshot := observer.Snapshot(TrafficQuery{Limit: 1})
	require.Len(t, snapshot.Records, 1)
	require.Equal(t, 2, snapshot.Total)
	require.Equal(t, uint64(1), snapshot.DroppedDetails)
	require.Equal(t, uint64(30), snapshot.Totals.Upload)
	require.True(t, snapshot.Truncated)
	anchor := snapshot.Anchor
	cursor := snapshot.NextCursor
	later := beginObserved(t, observer, "later:443", "tcp")
	next := observer.Snapshot(TrafficQuery{Anchor: anchor, Cursor: cursor, Limit: 1})
	for _, record := range next.Records {
		require.NotEqual(t, later.ID(), record.ID)
	}
	invalid := observer.Snapshot(TrafficQuery{Anchor: "other-session-123"})
	require.True(t, invalid.AnchorExpired)
	require.Empty(t, invalid.Records)
	later.Finish(nil, false)
	observer.Clear()
	require.Empty(t, observer.Snapshot(TrafficQuery{}).Records)
	require.Equal(t, uint64(30), observer.Snapshot(TrafficQuery{}).Totals.Bytes)
	observer.SetRecording(false)
	hidden := observer.Begin(FlowRecord{Target: "private.example"})
	hidden.AddDownload(5, 0)
	hidden.Finish(nil, false)
	require.Empty(t, observer.Snapshot(TrafficQuery{}).Records)
	require.Equal(t, uint64(35), observer.Snapshot(TrafficQuery{}).Totals.Bytes)
	observer.SetRecording(true)
	expiring := beginObserved(t, observer, "expiring:443", "tcp")
	expiring.Finish(nil, false)
	record, _ := observer.Get(expiring.ID())
	*record.EndedAt = time.Unix(0, 0)
	stored, _ := observer.Get(expiring.ID())
	require.NotEqual(t, time.Unix(0, 0), *stored.EndedAt)
	clock.advance(2 * time.Minute)
	require.Empty(t, observer.Snapshot(TrafficQuery{}).Records)
	require.True(t, observer.Snapshot(TrafficQuery{Anchor: anchor}).AnchorExpired)
}

func TestObservationFiltersRedactionAndConcurrentAccounting(t *testing.T) {
	clock := newObservationClock()
	observer := NewTrafficObserver(ObservationOptions{Now: clock.now})
	var workers sync.WaitGroup
	for range 20 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			flow := beginObserved(t, observer, "example.com:443", "udp")
			for range 100 {
				flow.AddUpload(2, 1)
				flow.AddDownload(3, 1)
			}
			flow.Finish(nil, false)
		}()
	}
	for range 20 {
		_ = observer.Snapshot(TrafficQuery{Protocol: "udp"})
	}
	workers.Wait()
	snapshot := observer.Snapshot(TrafficQuery{Protocol: "udp", Outbound: "office", RuleID: "r1", Inbound: "tun", Target: "example", Source: "192.0.2.2"})
	require.Equal(t, 20, snapshot.Total)
	require.Equal(t, uint64(4000), snapshot.Totals.Upload)
	require.Equal(t, uint64(6000), snapshot.Totals.Download)
	require.Equal(t, []OutboundTraffic{{Name: "office", Upload: 4000, Download: 6000}}, snapshot.Outbounds)
	require.Zero(t, snapshot.ProxyActive)
	require.Equal(t, uint64(2000), snapshot.Totals.UploadPackets)
	require.Equal(t, uint64(2000), snapshot.Totals.DownloadPackets)
	failure := observer.Begin(FlowRecord{Target: "failure.example", Protocol: "tcp"})
	failure.Finish(errors.New("dial https://user:password@proxy.example:443 failed\nnext"), false)
	record, _ := observer.Get(failure.ID())
	require.NotContains(t, record.Error, "password")
	require.NotContains(t, record.Error, "\n")
	require.Len(t, observer.Snapshot(TrafficQuery{Status: "failed", FlowIDs: []string{failure.ID()}}).Records, 1)
	require.Empty(t, observer.Snapshot(TrafficQuery{Protocol: "icmp"}).Records)
	cleanProxyEnv(t)
	one := testEngine(t)
	require.NoError(t, one.SetTrafficObserver(observer))
	require.Same(t, observer, one.TrafficObserver())
	require.Error(t, one.SetTrafficObserver(nil))
	require.NoError(t, one.Close())
	require.Error(t, one.SetTrafficObserver(observer))
}

func TestObservedConnectionCountsForwardedWritesAndHalfClose(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	flow := beginObserved(t, observer, "local:80", "tcp")
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	observed := &observedConn{Conn: left, flow: flow, upload: true}
	done := make(chan error, 1)
	go func() { _, err := observed.Write([]byte("ping")); done <- err }()
	data := make([]byte, 4)
	_, err := right.Read(data)
	require.NoError(t, err)
	require.NoError(t, <-done)
	record, _ := observer.Get(flow.ID())
	require.Equal(t, uint64(4), record.Upload)
	require.NoError(t, observed.CloseWrite())
	flow.Finish(context.Canceled, true)
	record, _ = observer.Get(flow.ID())
	require.Equal(t, "canceled", record.Status)
}

func TestObservationKeepsProcessEvidenceImmutableAndCountsEvictedFailures(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{Capacity: 1})
	first := beginObserved(t, observer, "first:443", "tcp")
	first.Process(processinfo.Result{Status: "matched", PID: 42, Name: "browser", Path: "/browser", Source: "validated-test", ObservedAt: time.Now(), StartedAt: time.Now().Add(-time.Hour)})
	copy, ok := observer.Get(first.ID())
	require.True(t, ok)
	require.Equal(t, uint32(42), copy.ProcessPID)
	*copy.ProcessObservedAt = time.Unix(0, 0)
	*copy.ProcessStartedAt = time.Unix(0, 0)
	stored, _ := observer.Get(first.ID())
	require.NotEqual(t, *copy.ProcessObservedAt, *stored.ProcessObservedAt)
	require.NotEqual(t, *copy.ProcessStartedAt, *stored.ProcessStartedAt)
	second := beginObserved(t, observer, "second:443", "tcp")
	first.TransferError(errors.New("broken pipe"))
	first.Finish(nil, false)
	second.Finish(nil, false)
	require.Equal(t, uint64(1), observer.Snapshot(TrafficQuery{}).Totals.Failed, "detail eviction cannot erase independent failure counts")
	third := observer.Begin(FlowRecord{Target: "timeout:443", Protocol: "tcp"})
	third.Stage("dial")
	third.Finish(&net.DNSError{Err: "timeout", IsTimeout: true}, false)
	record, _ := observer.Get(third.ID())
	require.Equal(t, "failed", record.Status, "zero-byte connection timeout is a failure, not an idle session")
}

func TestObservationHonorsAnchorAndSelectedFlowIDs(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	first := beginObserved(t, observer, "first.example:443", "tcp")
	first.AddUpload(10, 0)
	anchor := observer.Snapshot(TrafficQuery{}).Anchor
	second := beginObserved(t, observer, "second.example:443", "tcp")
	second.AddUpload(20, 0)
	selected := observer.Snapshot(TrafficQuery{FlowIDs: []string{first.ID()}})
	require.Len(t, selected.Records, 1)
	require.Equal(t, first.ID(), selected.Records[0].ID)
	selected = observer.Snapshot(TrafficQuery{Anchor: anchor})
	require.Len(t, selected.Records, 1)
	invalid := observer.Snapshot(TrafficQuery{Anchor: "unrelated-session-0001"})
	require.True(t, invalid.AnchorExpired)
	require.Empty(t, invalid.Records)
	first.Finish(nil, false)
	second.Finish(nil, false)
}

func TestCombinedObservationSnapshotIsCoherentDuringConcurrentWrites(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	flow := beginObserved(t, observer, "concurrent:443", "tcp")
	stop := make(chan struct{})
	var worker sync.WaitGroup
	worker.Add(1)
	go func() {
		defer worker.Done()
		for {
			select {
			case <-stop:
				return
			default:
				flow.AddUpload(17, 0)
				flow.AddDownload(23, 0)
			}
		}
	}()
	for range 100 {
		traffic := observer.Snapshot(TrafficQuery{})
		require.Equal(t, traffic.Totals.Upload, traffic.Records[0].Upload)
		require.Equal(t, traffic.Totals.Download, traffic.Records[0].Download)
	}
	close(stop)
	worker.Wait()
	flow.Finish(nil, false)
	invalid := observer.Snapshot(TrafficQuery{Anchor: fmt.Sprintf("%s-%020d", observer.session, observer.sequence+1)})
	require.True(t, invalid.AnchorExpired, "future anchors cannot capture subsequently created unrelated flows")
}

func TestZeroByteFailureKeepsTypedProxyStage(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	flow := observer.Begin(FlowRecord{Target: "example.com:443", Protocol: "tcp"})
	flow.Stage("dial")
	flow.Finish(&proxy.StageError{Stage: proxy.StageAuth, Err: errors.New("407 Proxy Authentication Required")}, false)
	record, ok := observer.Get(flow.ID())
	require.True(t, ok)
	require.Equal(t, "failed", record.Status)
	require.Equal(t, proxy.StageAuth, record.Stage)
	require.Equal(t, proxy.StageAuth, record.ErrorKind)
	require.Zero(t, record.Upload+record.Download)
	require.Equal(t, uint64(1), observer.Snapshot(TrafficQuery{}).Totals.Failed)
}

func TestClearingActiveHistoryPreservesIndependentAggregateTotals(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	flow := beginObserved(t, observer, "private.example:443", "tcp")
	flow.AddUpload(10, 0)
	observer.Clear()
	flow.AddDownload(20, 0)
	flow.Finish(errors.New("broken after clear"), false)
	traffic := observer.Snapshot(TrafficQuery{})
	require.Empty(t, traffic.Records, "cleared active detail must not reappear")
	require.Equal(t, uint64(30), traffic.Totals.Bytes)
}
