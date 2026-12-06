package connectionhealth

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRetentionKeepsLatestAttentionAndBoundedHistory(t *testing.T) {
	ledger, err := Open("")
	require.NoError(t, err)
	now := time.Now().UTC()
	for i := 0; i < MaxAttention+5; i++ {
		_, err = ledger.Observe(fmt.Sprintf("target-%d.example", i), "", "dns_failed", Result{Time: now.Add(time.Duration(i) * time.Millisecond)})
		require.NoError(t, err)
	}
	state := ledger.Query(Query{Full: true})
	require.Equal(t, MaxAttention, state.Total)
	require.Equal(t, uint64(5), state.Evicted)
	_, exists := ledger.Get("target-0.example", "")
	require.False(t, exists)
	entry, exists := ledger.Get("target-68.example", "")
	require.True(t, exists)
	for port := 1; port <= MaxResults+8; port++ {
		entry, err = ledger.Observe(entry.Domain, "", "business_failed", Result{Protocol: "tcp", Port: uint16(port), Time: now})
		require.NoError(t, err)
	}
	require.Len(t, entry.Results, MaxResults)
	require.Equal(t, uint64(9), entry.DroppedResults)
	for i := 0; i < MaxTransitions+4; i++ {
		require.NoError(t, ledger.Resolve(entry.Domain, "", entry.Generation, "user", now))
	}
	entry, _ = ledger.Get(entry.Domain, "")
	require.Len(t, entry.Transitions, MaxTransitions)
	require.Equal(t, uint64(4), entry.DroppedTransitions)
	require.True(t, ledger.Export().Truncated)
	state = Retain(ledger.Export(), now.Add(HistoryRetention+time.Hour))
	for _, row := range state.Entries {
		require.Equal(t, "attention", row.Status)
	}
	require.Len(t, state.Entries, MaxAttention-1)
	// History has a separate count bound, independent of the attention set.
	history := State{Entries: []Incident{}}
	for i := 0; i < MaxHistory+4; i++ {
		history.Entries = append(history.Entries, Incident{ID: uint64(i + 1), Generation: 1, Domain: fmt.Sprintf("history-%d.example", i), Status: "history", Last: now, ClosedAt: now})
	}
	history = Retain(history, now)
	require.Len(t, history.Entries, MaxHistory)
	require.Equal(t, uint64(4), history.Evicted)
}

func TestStorageRejectsMissingSchemaInvalidIdentityAndOversizeWithoutReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	for _, data := range []string{`{}`, `{"schema":9,"entries":[]}`, `{"schema":1,"entries":null}`, `{"schema":1,"next_id":0,"entries":[{"id":1,"generation":1,"domain":"x.example","status":"attention"}]}`, `{"schema":1,"entries":[],"unknown":true}`, `{"schema":1,"entries":[]} {}`} {
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
		_, err := Read(path)
		require.Error(t, err, data)
		preserved, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, data, string(preserved))
	}
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, file.Truncate(MaxFileSize+1))
	require.NoError(t, file.Close())
	_, err = Read(path)
	require.ErrorContains(t, err, "size limit")
}

func TestHistoryProjectionAndAcknowledgementUseOneTransition(t *testing.T) {
	ledger, _ := Open("")
	now := time.Now().UTC()
	first, err := ledger.Observe("service.example", "", "dns_failed", Result{Time: now})
	require.NoError(t, err)
	require.NoError(t, ledger.Resolve(first.Domain, "", first.Generation, "user", now.Add(time.Second)))
	_, err = ledger.Observe(first.Domain, "", "dns_failed", Result{Time: now.Add(2 * time.Second)})
	require.NoError(t, err)
	full := ledger.Export()
	live := ledger.Query(Query{Status: "history"})
	paused := Project(full, Query{Status: "history"})
	require.Equal(t, live, paused)
	require.Equal(t, "history", paused.Entries[0].Status)
	require.Equal(t, "user", paused.Entries[0].Resolution)
	path := filepath.Join(t.TempDir(), "health.json")
	require.NoError(t, Save(path, full))
	restored, err := Read(path)
	require.NoError(t, err)
	require.Equal(t, live.Entries, Project(restored, Query{Status: "history"}).Entries)
}

func TestIdleSnapshotExpiresHistoryButKeepsUnresolvedAndAdvancesIdentity(t *testing.T) {
	now := time.Now().UTC()
	ledger, err := Open("")
	require.NoError(t, err)
	first, err := ledger.Observe("active.example", "", "failed", Result{Time: now})
	require.NoError(t, err)
	ledger.entries["old.example\x00"] = Incident{ID: 99, Generation: 1, Domain: "old.example", Status: "history", Last: now.Add(-HistoryRetention - time.Hour)}
	state := ledger.Query(Query{Full: true})
	require.Len(t, state.Entries, 1)
	require.Equal(t, uint64(1), state.Evicted)
	for i := range MaxAttention {
		_, err = ledger.Observe(fmt.Sprintf("next-%d.example", i), "", "failed", Result{Time: now.Add(time.Second)})
		require.NoError(t, err)
	}
	_, exists := ledger.Get(first.Domain, "")
	require.False(t, exists)
	reopened, err := ledger.Observe(first.Domain, "", "failed", Result{Time: now.Add(2 * time.Second)})
	require.NoError(t, err)
	require.Greater(t, reopened.ID, first.ID)
	require.Greater(t, reopened.Generation, first.Generation)
	require.ErrorIs(t, ledger.Resolve(first.Domain, "", first.Generation, "user", now), ErrStale)
}
