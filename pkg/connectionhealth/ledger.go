package connectionhealth

import (
	"maps"
	"strings"
	"sync"
	"time"
)

type Ledger struct {
	mu                      sync.Mutex
	path                    string
	next, revision, evicted uint64
	entries                 map[string]Incident
}

func Open(path string) (*Ledger, error) {
	state, err := Read(path)
	if err != nil {
		return nil, err
	}
	ledger := &Ledger{path: path, next: state.NextID, revision: state.Revision, evicted: state.Evicted, entries: make(map[string]Incident, len(state.Entries))}
	for _, entry := range state.Entries {
		ledger.entries[Key(entry.Domain, entry.Scope)] = entry
	}
	ledger.trimLocked(time.Now())
	return ledger, nil
}

func Key(domain, scope string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".") + "\x00" + scope
}

func (l *Ledger) Get(domain, scope string) (Incident, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[Key(domain, scope)]
	return entry.Clone(), ok
}
func (l *Ledger) exportLocked() State {
	state := State{Revision: l.revision, NextID: l.next, Evicted: l.evicted, Entries: make([]Incident, 0, len(l.entries))}
	for _, entry := range l.entries {
		state.Entries = append(state.Entries, entry.Clone())
		state.Truncated = state.Truncated || entry.DroppedResults > 0 || entry.DroppedTransitions > 0
	}
	state.Total = len(state.Entries)
	state.Truncated = state.Truncated || state.Evicted > 0
	return state
}
func (l *Ledger) Export() State {
	l.mu.Lock()
	defer l.mu.Unlock()
	before := l.evicted
	l.trimLocked(time.Now())
	if l.evicted != before {
		l.revision++
	}
	return l.exportLocked()
}
func (l *Ledger) Query(query Query) State { return Project(l.Export(), query) }

// commitLocked owns mutation, retention and persistence as one transaction.
func (l *Ledger) commitLocked(now time.Time, change func()) error {
	var previous map[string]Incident
	if l.path != "" {
		previous = maps.Clone(l.entries)
	}
	next, revision, evicted := l.next, l.revision, l.evicted
	change()
	l.trimLocked(now)
	l.revision++
	if l.path != "" {
		if err := Save(l.path, l.exportLocked()); err != nil {
			l.entries, l.next, l.revision, l.evicted = previous, next, revision, evicted
			return err
		}
	}
	return nil
}
func (l *Ledger) Observe(domain, scope, reason string, result Result) (Incident, error) {
	return l.Record(domain, scope, reason, result, "attention")
}

// Record retains passive failures while a full check is still pending.
func (l *Ledger) Record(domain, scope, reason string, result Result, status string) (Incident, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := Key(domain, scope)
	entry, exists := l.entries[key]
	if exists && entry.Status != "attention" && !result.Time.After(entry.ClosedAt) {
		return entry.Clone(), nil
	}
	entry = entry.Clone()
	err := l.commitLocked(time.Now(), func() {
		if !exists {
			l.next++
			entry = Incident{ID: l.next, Domain: strings.TrimSuffix(strings.ToLower(domain), "."), Scope: scope, First: result.Time}
		}
		entry.Generation = l.revision + 1
		if entry.Status != "attention" {
			entry.Status = status
			entry.Resolution = ""
			entry.ClosedAt = time.Time{}
		}
		entry.WebUnreachable = entry.WebUnreachable || reason == "web_unreachable"
		entry.Reason, entry.Last = reason, result.Time
		entry.Count++
		entry.Results = mergeResults(entry.Results, []Result{result}, false)
		l.entries[key] = entry
	})
	if err != nil {
		return Incident{}, err
	}
	return l.entries[key].Clone(), nil
}

func mergeResults(current, incoming []Result, excludeCandidates bool) []Result {
	for _, result := range incoming {
		if excludeCandidates && result.Source == "candidate" {
			continue
		}
		match := -1
		for i, old := range current {
			if old.Protocol == result.Protocol && old.Port == result.Port && old.Source == result.Source && old.Outbound == result.Outbound {
				match = i
				break
			}
		}
		if match >= 0 {
			current = append(current[:match], current[match+1:]...)
		}
		current = append(current, result)
	}
	return current
}
func (l *Ledger) Resolve(domain, scope string, generation uint64, resolution string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := Key(domain, scope)
	entry, ok := l.entries[key]
	if !ok {
		return ErrStale
	}
	resolved, err := Resolved(entry, generation, resolution, now)
	if err != nil {
		return err
	}
	return l.commitLocked(now, func() { l.entries[key] = resolved })
}

func (l *Ledger) Refresh(domain, scope string, results []Result, webStatus string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := Key(domain, scope)
	entry, exists := l.entries[key]
	entry = entry.Clone()
	now := time.Now()
	return l.commitLocked(now, func() {
		if !exists {
			l.next++
			entry = Incident{ID: l.next, Generation: l.revision + 1, Domain: strings.TrimSuffix(strings.ToLower(domain), "."), Scope: scope, Status: "observed", First: now}
		}
		switch webStatus {
		case "reachable":
			entry.WebUnreachable = false
		case "failed":
			entry.WebUnreachable = true
		}
		entry.Results = mergeResults(entry.Results, results, true)
		entry.Last = now
		l.entries[key] = entry
	})
}
