package connectionhealth

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHealthLedgerSurvivesRestartAndRejectsLateRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	ledger, err := Open(path)
	require.NoError(t, err)
	now := time.Now().UTC()
	result := Result{Protocol: "dns", Source: "business", Status: "failed", Stage: "dns", Time: now}
	first, err := ledger.Observe("X.COM.", "system", "dns_failed", result)
	require.NoError(t, err)
	reopened, err := Open(path)
	require.NoError(t, err)
	page := reopened.Query(Query{Offset: 0, Limit: 20})
	rows, total := page.Entries, page.Total
	require.Equal(t, 1, total)
	require.Equal(t, "attention", rows[0].Status)
	require.Equal(t, "x.com", rows[0].Domain)
	require.NoError(t, reopened.Resolve("x.com", "system", first.Generation, "retest", now.Add(time.Minute)))
	result.Time = now.Add(24 * time.Hour)
	next, err := reopened.Observe("x.com", "system", "dns_failed", result)
	require.NoError(t, err)
	require.Greater(t, next.Generation, first.Generation)
	require.Error(t, reopened.Resolve("x.com", "system", first.Generation, "retest", result.Time))
	page = reopened.Query(Query{Offset: 0, Limit: 20})
	rows = page.Entries
	require.Equal(t, "attention", rows[0].Status)
	rows[0].Results[0].Status = "modified"
	page = reopened.Query(Query{Offset: 0, Limit: 20})
	rows = page.Entries
	require.Equal(t, "failed", rows[0].Results[0].Status)
	require.NoError(t, reopened.Resolve("x.com", "system", next.Generation, "automatic", result.Time))
	page = reopened.Query(Query{Offset: 0, Limit: 20})
	rows = page.Entries
	require.Equal(t, "adjusted", rows[0].Status)
}
func TestHealthLedgerDoesNotHideStorageFailureOrCorruption(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "health.json")
	require.NoError(t, os.WriteFile(path, []byte("broken"), 0600))
	_, err := Open(path)
	require.Error(t, err)
	require.NoError(t, os.Remove(path))
	ledger, err := Open(path)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(path, 0700))
	_, err = ledger.Observe("example.com", "system", "dns_failed", Result{Time: time.Now()})
	require.Error(t, err)
	page := ledger.Query(Query{Offset: 0, Limit: 20})
	total := page.Total
	require.Zero(t, total)
}

func TestHealthLedgerKeepsPartialFailureInHistoryAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	ledger, err := Open(path)
	require.NoError(t, err)
	failure := Result{Protocol: "tcp", Port: 8443, Source: "business", Status: "failed", Time: time.Now().UTC()}
	pending, err := ledger.Record("service.example", "", "business_failed", failure, "observed")
	require.NoError(t, err)
	ledger, err = Open(path)
	require.NoError(t, err)
	page := ledger.Query(Query{Offset: 0, Limit: 100, Status: "attention", Search: ""})
	total := page.Total
	require.Zero(t, total, "an individual failure is not a confirmed unreachable target")
	working := Result{Protocol: "tcp", Port: 443, Source: "probe", Status: "reachable", Time: time.Now().UTC()}
	require.NoError(t, ledger.Refresh("service.example", "", []Result{working}, "reachable"))
	require.NoError(t, ledger.Resolve("service.example", "", pending.Generation, "reachable", time.Now()))
	ledger, err = Open(path)
	require.NoError(t, err)
	page = ledger.Query(Query{Offset: 0, Limit: 100, Status: "history", Search: ""})
	rows, total := page.Entries, page.Total
	require.Equal(t, 1, total)
	require.Equal(t, "reachable", rows[0].Resolution)
	require.Contains(t, rows[0].Results, failure)
	require.Contains(t, rows[0].Results, working)
}
