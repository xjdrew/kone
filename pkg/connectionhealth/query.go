package connectionhealth

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// Project applies the same query semantics to live and paused snapshots.
func Project(state State, query Query) State {
	entries := make([]Incident, 0, len(state.Entries))
	for _, entry := range state.Entries {
		if query.Status != "" && query.Status != "all" && entry.Status != query.Status && !(query.Status == "history" && len(entry.Transitions) > 0) {
			continue
		}
		if !strings.Contains(entry.Domain, strings.ToLower(query.Search)) {
			continue
		}
		entry = entry.Clone()
		if query.Status == "history" && len(entry.Transitions) > 0 {
			last := entry.Transitions[len(entry.Transitions)-1]
			entry.Status, entry.Resolution, entry.ClosedAt = "history", last.Resolution, last.Time
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool {
		if (entries[i].Status == "attention") != (entries[j].Status == "attention") {
			return entries[i].Status == "attention"
		}
		if !entries[i].Last.Equal(entries[j].Last) {
			return entries[i].Last.After(entries[j].Last)
		}
		return entries[i].ID > entries[j].ID
	})
	state.Total = len(entries)
	offset := min(max(query.Offset, 0), len(entries))
	limit := query.Limit
	if limit < 1 || limit > 100 {
		limit = 100
	}
	if query.Full {
		offset = 0
		limit = len(entries)
	}
	state.Entries = entries[offset:min(offset+limit, len(entries))]
	return state
}

// Resolved is the single state transition for both engine and paused actions.
func Resolved(entry Incident, generation uint64, resolution string, now time.Time) (Incident, error) {
	if entry.Generation != generation {
		return Incident{}, ErrStale
	}
	entry = entry.Clone()
	entry.WebUnreachable = false
	entry.Status = "history"
	if resolution == "automatic" {
		entry.Status = "adjusted"
	}
	entry.Resolution = resolution
	entry.ResolutionRevision++
	entry.Transitions = append(entry.Transitions, Transition{generation, resolution, now})
	if len(entry.Transitions) > MaxTransitions {
		entry.DroppedTransitions += uint64(len(entry.Transitions) - MaxTransitions)
		entry.Transitions = slices.Clone(entry.Transitions[len(entry.Transitions)-MaxTransitions:])
	}
	entry.ClosedAt = now
	entry.Checking = false
	entry.Suggestions = nil
	entry.Temporary = nil
	entry.Expires = time.Time{}
	return entry, nil
}

// MergeAcknowledgements preserves the complete paused user transition for the
// same incident generation. A new failure generation always takes precedence.
func MergeAcknowledgements(current, archived State) State {
	old := make(map[string]Incident, len(archived.Entries))
	for _, entry := range archived.Entries {
		if entry.Resolution == "user" {
			old[Key(entry.Domain, entry.Scope)] = entry
		}
	}
	current.Entries = slices.Clone(current.Entries)
	for i, entry := range current.Entries {
		if prior, ok := old[Key(entry.Domain, entry.Scope)]; ok && prior.ID == entry.ID && prior.Generation == entry.Generation && prior.ResolutionRevision > entry.ResolutionRevision {
			current.Entries[i] = prior.Clone()
		}
	}
	return current
}

// WithEvidence combines short-lived probe results without duplicating the
// retained sample for the same path or exceeding the per-target display bound.
func WithEvidence(entry Incident, results []Result) Incident {
	entry = entry.Clone()
	entry.Results = mergeResults(entry.Results, results, false)
	if len(entry.Results) > MaxResults {
		entry.DroppedResults += uint64(len(entry.Results) - MaxResults)
		entry.Results = entry.Results[len(entry.Results)-MaxResults:]
	}
	return entry
}
