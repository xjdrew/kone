package connectionhealth

import (
	"errors"
	"sort"
	"time"
)

const (
	MaxResults       = 32
	MaxTransitions   = 20
	MaxAttention     = 64
	MaxHistory       = 2000
	HistoryRetention = 7 * 24 * time.Hour
)

var ErrStale = errors.New("connection health evidence is stale")

func (l *Ledger) trimLocked(now time.Time) {
	attention, history := 0, 0
	for key, entry := range l.entries {
		if len(entry.Results) > MaxResults {
			entry.DroppedResults += uint64(len(entry.Results) - MaxResults)
			entry.Results = entry.Results[len(entry.Results)-MaxResults:]
			l.entries[key] = entry
		}
		if entry.Status == "attention" {
			attention++
			continue
		}
		at := entry.Last
		if entry.ClosedAt.After(at) {
			at = entry.ClosedAt
		}
		if !at.IsZero() && now.Sub(at) > HistoryRetention {
			delete(l.entries, key)
			l.evicted++
			continue
		}
		history++
	}
	// Sorting is only needed on overflow. The common update path scans for
	// expiry without allocating an index proportional to the entire history.
	for _, group := range []struct {
		attention    bool
		count, limit int
	}{{true, attention, MaxAttention}, {false, history, MaxHistory}} {
		if group.count <= group.limit {
			continue
		}
		keys := make([]string, 0, group.count)
		for key, entry := range l.entries {
			if (entry.Status == "attention") == group.attention {
				keys = append(keys, key)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := l.entries[keys[i]], l.entries[keys[j]]
			if a.Last.Equal(b.Last) {
				return a.ID > b.ID
			}
			return a.Last.After(b.Last)
		})
		for _, key := range keys[group.limit:] {
			delete(l.entries, key)
			l.evicted++
		}
	}

}

func Retain(state State, now time.Time) State {
	ledger := &Ledger{next: state.NextID, revision: state.Revision, evicted: state.Evicted, entries: make(map[string]Incident, len(state.Entries))}
	for _, entry := range state.Entries {
		ledger.entries[Key(entry.Domain, entry.Scope)] = entry
	}
	ledger.trimLocked(now)
	retained := ledger.exportLocked()
	retained.Status, retained.Error, retained.AutoEnabled, retained.Dropped = state.Status, state.Error, state.AutoEnabled, state.Dropped
	return retained
}
