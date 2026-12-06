package kone

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyRateUsesActualPayloadAndSurvivesDetailEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	observer := NewTrafficObserver(ObservationOptions{Capacity: 1, Now: func() time.Time { return now }})
	proxy := observer.Begin(FlowRecord{Protocol: "tcp"})
	proxy.Decision(RoutingDecision{Outbound: "office"}, "office", "", true)
	proxy.AddUpload(100, 0)
	proxy.AddDownload(200, 0)
	fallback := observer.Begin(FlowRecord{Protocol: "udp"})
	fallback.Decision(RoutingDecision{Outbound: "office"}, BuiltinDirect, "", true)
	fallback.AddUpload(300, 0)
	fallback.AddDownload(400, 0)
	now = now.Add(time.Second)
	totals := observer.Totals()
	require.Equal(t, float64(100), totals.ProxyUploadRate)
	require.Equal(t, float64(200), totals.ProxyDownloadRate)
	require.Equal(t, float64(400), totals.UploadRate)
	require.Equal(t, uint64(1), totals.ProxyActive)
	observer.Clear()
	proxy.AddUpload(9, 0)
	now = now.Add(time.Second)
	require.Equal(t, float64(9), observer.Totals().ProxyUploadRate)
	require.Equal(t, float64(0), observer.Totals().ProxyDownloadRate)
	proxy.Finish(nil, false)
	fallback.Finish(nil, false)
	now = now.Add(time.Second)
	require.Zero(t, observer.Totals().ProxyUploadRate)
	require.Zero(t, observer.Totals().ProxyActive)
}

func TestEndedProxyFiltersAndStoppedCursorPreserveTotals(t *testing.T) {
	observer := NewTrafficObserver(ObservationOptions{})
	for _, outbound := range []string{"office", BuiltinDirect} {
		flow := observer.Begin(FlowRecord{Protocol: "tcp", Target: outbound + ".example:443"})
		flow.Decision(RoutingDecision{Outbound: outbound}, outbound, "", false)
		flow.Finish(errors.New("connection failed"), false)
	}
	flow := observer.Begin(FlowRecord{Protocol: "tcp", Target: "office.example:443"})
	flow.Decision(RoutingDecision{Outbound: "office"}, "office", "", true)
	flow.AddUpload(5, 0)
	flow.Finish(nil, false)
	proxy := observer.Snapshot(TrafficQuery{Status: "ended", ProxyOnly: true})
	require.Equal(t, 2, proxy.Total)
	require.Equal(t, uint64(3), proxy.Totals.Started)
	require.Equal(t, uint64(5), proxy.Totals.Upload)
	observer.freeze()
	snapshot := observer.Snapshot(TrafficQuery{Limit: 500})
	first := FilterTrafficArchive(snapshot, TrafficQuery{Status: "ended", ProxyOnly: true, Limit: 1})
	require.Len(t, first.Records, 1)
	require.Equal(t, 2, first.Total)
	require.NotEmpty(t, first.NextCursor)
	second := FilterTrafficArchive(snapshot, TrafficQuery{Status: "ended", ProxyOnly: true, Limit: 1, Anchor: first.Anchor, Cursor: first.NextCursor})
	require.Len(t, second.Records, 1)
	require.NotEqual(t, first.Records[0].ID, second.Records[0].ID)
	require.Equal(t, first.Totals, second.Totals)
	require.Empty(t, FilterTrafficArchive(snapshot, TrafficQuery{Status: "active-proxy"}).Records)
	require.True(t, FilterTrafficArchive(snapshot, TrafficQuery{Cursor: "missing"}).AnchorExpired)
}

func TestFakeIPOwnershipSummaryDeduplicatesFamiliesAndRetainsRetiredPools(t *testing.T) {
	ledger, err := openFakeIPLedger(filepath.Join(t.TempDir(), "ledger"))
	require.NoError(t, err)
	defer ledger.Close()
	v4, v6, old := ledgerTable(t, "10.203.0.1/24"), ledgerTable(t, "fd00:203::1/120"), ledgerTable(t, "10.204.0.1/24")
	for _, table := range []*DnsTable{v4, v6, old} {
		require.NoError(t, ledger.register(table))
	}
	v4.Set("both.example", "office")
	v6.Set("both.example", "office")
	v6.Set("v6.example", "office")
	old.Set("old.example", "office")
	one := &One{dnsTable: v4, dnsTable6: v6, fakeIPLedger: ledger}
	count, retired := one.fakeIPOwnershipSummary()
	require.Equal(t, 2, *count)
	require.Len(t, retired, 1)
	require.Equal(t, 1, retired[0].Used)
	// Expired response metadata does not remove persistent address ownership.
	v4.records = map[string]*DomainRecord{}
	count, _ = one.fakeIPOwnershipSummary()
	require.Equal(t, 2, *count)
	require.NoError(t, ledger.Close())
	restored, err := openFakeIPLedger(ledger.directory)
	require.NoError(t, err)
	defer restored.Close()
	a, b := ledgerTable(t, "10.203.0.1/24"), ledgerTable(t, "fd00:203::1/120")
	require.NoError(t, restored.register(a))
	require.NoError(t, restored.register(b))
	one = &One{dnsTable: a, dnsTable6: b, fakeIPLedger: restored}
	count, retired = one.fakeIPOwnershipSummary()
	require.Equal(t, 2, *count)
	require.Equal(t, 1, retired[0].Used)
}
