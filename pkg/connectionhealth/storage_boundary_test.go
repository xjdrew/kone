package connectionhealth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestArchiveRejectsInvalidEvidenceAndRuntimeStateWithoutRewriting(t *testing.T) {
	now := time.Now().UTC()
	base := Incident{ID: 1, Generation: 1, Domain: "service.example", Status: "attention", First: now, Last: now, Results: []Result{{Protocol: "tcp", Port: 443, Time: now}}}
	for _, scenario := range []struct {
		name   string
		change func(*Incident)
	}{
		{"status", func(e *Incident) { e.Status = "healthy-looking-invalid-value" }},
		{"too many samples", func(e *Incident) { e.Results = make([]Result, MaxResults+1) }},
		{"too many transitions", func(e *Incident) { e.Transitions = make([]Transition, MaxTransitions+1) }},
		{"oversize detail", func(e *Incident) { e.Results[0].Message = strings.Repeat("x", 4097) }},
		{"probe in flight", func(e *Incident) { e.Checking = true }},
		{"temporary route", func(e *Incident) { e.Temporary = map[uint16]string{443: "office"} }},
		{"candidate route", func(e *Incident) { e.Suggestions = map[uint16]string{443: "office"} }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			entry := base.Clone()
			scenario.change(&entry)
			data, err := json.Marshal(storedState{Schema: schema, NextID: 1, Revision: 1, Entries: []Incident{entry}})
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "health.json")
			require.NoError(t, os.WriteFile(path, data, 0600))
			_, err = Open(path)
			require.Error(t, err)
			preserved, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, data, preserved)
		})
	}
	path := filepath.Join(t.TempDir(), "health.json")
	state := State{Entries: []Incident{base}}
	require.NoError(t, Save(path, state))
	oldTime := time.Unix(1, 0)
	require.NoError(t, os.Chtimes(path, oldTime, oldTime))
	require.NoError(t, Save(path, state))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, oldTime.Unix(), info.ModTime().Unix(), "unchanged mirrors do not rewrite the archive")
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	state.Entries[0].Results[0].Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Error(t, Save(path, state), "unencodable observations must preserve the last durable state")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestEvidenceOverlayIsBoundedAndAcknowledgementsCannotCrossIdentity(t *testing.T) {
	entry := Incident{ID: 2, Generation: 7, Domain: "service.example", Status: "attention"}
	results := make([]Result, MaxResults+3)
	for i := range results {
		results[i] = Result{Protocol: "tcp", Port: uint16(i + 1), Source: "candidate"}
	}
	overlay := WithEvidence(entry, results)
	require.Len(t, overlay.Results, MaxResults)
	require.Equal(t, uint64(3), overlay.DroppedResults)
	require.Empty(t, entry.Results)
	prior, err := Resolved(entry, entry.Generation, "user", time.Now())
	require.NoError(t, err)
	prior.ID = 1
	current := State{Entries: []Incident{entry}}
	archived := State{Entries: []Incident{prior}}
	require.Equal(t, "attention", MergeAcknowledgements(current, archived).Entries[0].Status)
	prior.ID = entry.ID
	archived.Entries[0] = prior
	merged := MergeAcknowledgements(current, archived)
	require.Equal(t, "history", merged.Entries[0].Status)
	require.Equal(t, "user", merged.Entries[0].Resolution)
	require.Equal(t, "attention", current.Entries[0].Status)
}
