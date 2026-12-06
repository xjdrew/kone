package kone

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOutboundPayloadSurvivesEvictionClearAndPause(t *testing.T) {
	now := time.Unix(1000, 0)
	observer := NewTrafficObserver(ObservationOptions{Capacity: 1, PathCapacity: 1, Retention: time.Minute, Now: func() time.Time { return now }})
	proxy := observer.Begin(FlowRecord{Target: "private.example:443"})
	proxy.Decision(RoutingDecision{Outbound: "office"}, "office", "", true)
	proxy.AddUpload(10, 0)
	direct := observer.Begin(FlowRecord{Target: "direct.example:443"})
	direct.Decision(RoutingDecision{Outbound: "office"}, BuiltinDirect, "", true)
	direct.AddUpload(20, 0)
	direct.AddDownload(30, 0)
	direct.Finish(nil, false)
	// The proxy flow detail has been evicted, but actual-outbound accounting continues.
	proxy.AddDownload(40, 0)
	now = now.Add(2 * time.Minute)
	value := observer.Snapshot(TrafficQuery{Status: "active-proxy"})
	require.Empty(t, value.Records)
	require.Equal(t, uint64(1), value.ProxyActive)
	require.Equal(t, []OutboundTraffic{{Name: "direct", Upload: 20, Download: 30}, {Name: "office", Upload: 10, Download: 40}}, value.Outbounds)
	require.Equal(t, uint64(100), value.Totals.Bytes)
	observer.Clear()
	proxy.AddUpload(5, 0)
	proxy.Finish(nil, false)
	// A late decision cannot resurrect a completed connection.
	proxy.Decision(RoutingDecision{Outbound: "office"}, "office", "", true)
	observer.freeze()
	final := observer.Snapshot(TrafficQuery{})
	require.Zero(t, final.ProxyActive)
	require.Zero(t, final.Totals.Active)
	require.Equal(t, uint64(105), final.Totals.Bytes)
	require.Equal(t, uint64(15), final.Outbounds[1].Upload)
	require.Empty(t, final.Records)
	now = now.Add(time.Hour)
	require.Equal(t, final.Outbounds, observer.Snapshot(TrafficQuery{}).Outbounds)
	require.Empty(t, NewTrafficObserver(ObservationOptions{}).Snapshot(TrafficQuery{}).Outbounds)
}

func TestLiveProxyFilterUsesActualConnectedOutbound(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	add := func(expected, actual string, connected bool) *ObservedFlow {
		flow := observer.Begin(FlowRecord{Target: "fixture.example:443"})
		flow.Decision(RoutingDecision{Outbound: expected}, actual, "", connected)
		return flow
	}
	proxy := add("office", "office", true)
	fallback := add("office", BuiltinDirect, true)
	connecting := add("office", "office", false)
	closed := add("office", "office", true)
	closed.Finish(nil, false)
	value := observer.Snapshot(TrafficQuery{Status: "active-proxy"})
	require.Equal(t, 1, value.Total)
	require.Equal(t, proxy.ID(), value.Records[0].ID)
	require.Equal(t, uint64(1), value.ProxyActive)
	require.Equal(t, uint64(3), value.Totals.Active)
	fallback.Finish(nil, false)
	connecting.Finish(nil, false)
	proxy.Finish(nil, false)
	require.Zero(t, observer.Snapshot(TrafficQuery{}).ProxyActive)
}

func TestOutboundCountersRemainBoundedWithoutRecording(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	observer.SetRecording(false)
	for index := 0; index < maxTrafficOutbounds+20; index++ {
		flow := observer.Begin(FlowRecord{})
		name := fmt.Sprintf("proxy-%d", index)
		flow.Decision(RoutingDecision{Outbound: name}, name, "", true)
		flow.AddUpload(1, 0)
		flow.Finish(nil, false)
	}
	direct := observer.Begin(FlowRecord{})
	direct.Decision(RoutingDecision{Outbound: BuiltinDirect}, BuiltinDirect, "", true)
	direct.AddDownload(7, 0)
	direct.Finish(nil, false)
	value, graph := observer.Data(TrafficQuery{}, SankeyOptions{Metric: "none"})
	require.Empty(t, graph.Paths)
	require.Empty(t, graph.Nodes)
	require.Empty(t, value.Records)
	require.LessOrEqual(t, len(value.Outbounds), maxTrafficOutbounds+2)
	require.Equal(t, OutboundTraffic{Name: BuiltinDirect, Download: 7}, value.Outbounds[0])
	require.True(t, value.Outbounds[len(value.Outbounds)-1].Other)
	var upload, download uint64
	for _, outbound := range value.Outbounds {
		upload += outbound.Upload
		download += outbound.Download
	}
	require.Equal(t, value.Totals.Upload, upload)
	require.Equal(t, value.Totals.Download, download)
	require.Equal(t, uint64(maxTrafficOutbounds+20), upload)
	require.Zero(t, value.ProxyActive)
}
