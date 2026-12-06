package kone

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (o *TrafficObserver) sequenceOf(id string) (uint64, bool) {
	prefix := o.session + "-"
	if !strings.HasPrefix(id, prefix) {
		return 0, false
	}
	value, err := strconv.ParseUint(strings.TrimPrefix(id, prefix), 10, 64)
	return value, err == nil && value <= o.sequence
}

func matchesTraffic(record *FlowRecord, query TrafficQuery) bool {
	if len(query.FlowIDs) > 0 {
		found := false
		for _, id := range query.FlowIDs {
			if id == record.ID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if query.Protocol != "" && !strings.EqualFold(query.Protocol, record.Protocol) {
		return false
	}
	if query.Status == "active-proxy" {
		if record.Status != "active" || record.EffectiveOutbound == "" || record.EffectiveOutbound == BuiltinDirect || record.EffectiveOutbound == BuiltinReject {
			return false
		}
	} else if query.Status == "ended" {
		if record.Status != "closed" && record.Status != "failed" && record.Status != "rejected" && record.Status != "canceled" {
			return false
		}
	} else if query.Status != "" && query.Status != record.Status {
		return false
	}
	outbound := record.EffectiveOutbound
	if outbound == "" {
		outbound = record.AttemptedOutbound
	}
	if outbound == "" {
		outbound = record.ExpectedOutbound
	}
	if query.ProxyOnly && (outbound == "" || outbound == BuiltinDirect || outbound == BuiltinReject) {
		return false
	}
	if query.Outbound != "" && query.Outbound != outbound {
		return false
	}

	if query.RuleID != "" && query.RuleID != record.RuleID {
		return false
	}
	if query.Inbound != "" && query.Inbound != record.Inbound {
		return false
	}
	if query.Source != "" && !strings.Contains(strings.ToLower(record.Source), strings.ToLower(query.Source)) {
		return false
	}
	if query.Target != "" && !strings.Contains(strings.ToLower(record.Target+" "+record.Destination+" "+record.Domain+" "+record.RealDestination), strings.ToLower(query.Target)) {
		return false
	}
	if !query.Until.IsZero() && record.StartedAt.After(query.Until) {
		return false
	}
	if !query.Since.IsZero() && record.EndedAt != nil && record.EndedAt.Before(query.Since) {
		return false
	}
	if len(query.PathIDs) > 0 {
		found := false
		for _, id := range query.PathIDs {
			if record.pathID == id {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func cloneFlowRecord(record FlowRecord) FlowRecord {
	record.AuthorizedCandidates = append([]string(nil), record.AuthorizedCandidates...)
	if record.ProcessObservedAt != nil {
		value := *record.ProcessObservedAt
		record.ProcessObservedAt = &value
	}
	if record.ProcessStartedAt != nil {
		value := *record.ProcessStartedAt
		record.ProcessStartedAt = &value
	}
	if record.EndedAt != nil {
		value := *record.EndedAt
		record.EndedAt = &value
	}
	return record
}

func (o *TrafficObserver) Snapshot(query TrafficQuery) TrafficSnapshot {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.snapshotLocked(query, o.now())
}

// Totals serves the global status strip without copying flow details or building
// a graph. It uses the same counters and rate window as the traffic workspace.
func (o *TrafficObserver) Totals() TrafficTotals {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.totalsLocked(o.now())
}

func (o *TrafficObserver) snapshotLocked(query TrafficQuery, now time.Time) TrafficSnapshot {
	o.prune(now)
	if !o.frozenAt.IsZero() {
		now = o.frozenAt
	}
	anchor := o.sequence
	if query.Anchor != "" {
		parsed, ok := o.sequenceOf(query.Anchor)
		if !ok {
			result := o.emptySnapshot(now, query.Anchor)
			result.AnchorExpired = true
			result.Truncated = true
			return result
		}
		anchor = parsed
	}
	before := uint64(0)
	if query.Cursor != "" {
		parsed, ok := o.sequenceOf(query.Cursor)
		if !ok {
			result := o.emptySnapshot(now, query.Anchor)
			result.AnchorExpired = true
			result.Truncated = true
			return result
		}
		before = parsed
	}
	limit := query.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	result := o.emptySnapshot(now, fmt.Sprintf("%s-%020d", o.session, anchor))
	if query.Anchor != "" && anchor > 0 && o.recording && (len(o.order) == 0 || o.records[o.order[0]].sequence > anchor) {
		result.AnchorExpired = true
		result.Truncated = true
	}
	for index := len(o.order) - 1; index >= 0; index-- {
		record := o.records[o.order[index]]
		if record == nil || record.sequence > anchor || !matchesTraffic(record, query) {
			continue
		}
		result.Total++
		if before > 0 && record.sequence >= before {
			continue
		}
		if len(result.Records) < limit {
			result.Records = append(result.Records, cloneFlowRecord(*record))
		} else if result.NextCursor == "" && len(result.Records) > 0 {
			result.NextCursor = result.Records[len(result.Records)-1].ID
		}
	}
	return result
}

func (o *TrafficObserver) totalsLocked(now time.Time) TrafficTotals {
	totals := o.totals
	totals.ProxyActive = o.proxyActive
	totals.Bytes = totals.Upload
	addCounter(&totals.Bytes, totals.Download)
	end := now.Truncate(time.Second)
	counts := o.windowCounts(end.Add(-time.Second), end)
	totals.UploadRate, totals.DownloadRate = float64(counts.Upload), float64(counts.Download)
	for _, bucket := range o.buckets {
		if bucket.second == end.Add(-time.Second).Unix() {
			totals.ProxyUploadRate, totals.ProxyDownloadRate = float64(bucket.proxy.Upload), float64(bucket.proxy.Download)
			break
		}
	}
	return totals
}

func (o *TrafficObserver) emptySnapshot(now time.Time, anchor string) TrafficSnapshot {
	outbounds := make([]OutboundTraffic, 0, len(o.outbounds)+1)
	for _, entry := range o.outbounds {
		outbounds = append(outbounds, *entry)
	}
	sort.Slice(outbounds, func(i, j int) bool {
		if outbounds[i].Name == outbounds[j].Name {
			return false
		}
		if outbounds[i].Name == BuiltinDirect {
			return true
		}
		if outbounds[j].Name == BuiltinDirect {
			return false
		}
		return outbounds[i].Name < outbounds[j].Name
	})
	if o.otherOutbound != nil {
		outbounds = append(outbounds, *o.otherOutbound)
	}
	return TrafficSnapshot{Frozen: !o.frozenAt.IsZero(), SessionID: o.session, StartedAt: o.started, Timestamp: now, Scope: TrafficScope, Totals: o.totalsLocked(now), Outbounds: outbounds, ProxyActive: o.proxyActive, Records: []FlowRecord{}, Anchor: anchor, Capacity: o.capacity, RetentionSeconds: int64(o.retention / time.Second), DroppedDetails: o.dropped, Recording: o.recording, Truncated: o.dropped > 0 || !o.recording || o.paths["other"] != nil}
}

func (o *TrafficObserver) Get(id string) (FlowRecord, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.prune(o.now())
	record, ok := o.records[id]
	if !ok {
		return FlowRecord{}, false
	}
	return cloneFlowRecord(*record), true
}

func (o *TrafficObserver) WindowDurations() []time.Duration {
	return []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}
}

func (o *TrafficObserver) windowCounts(since, until time.Time) pathCounts {
	var result pathCounts
	for _, bucket := range o.buckets {
		if bucket.second < since.Unix() || bucket.second >= until.Unix() {
			continue
		}
		addCounter(&result.Upload, bucket.counts.Upload)
		addCounter(&result.Download, bucket.counts.Download)
		addCounter(&result.Connections, bucket.counts.Connections)
		addCounter(&result.Failures, bucket.counts.Failures)
	}
	return result
}

func sortPaths(paths []SankeyPath) {
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Value != paths[j].Value {
			return paths[i].Value > paths[j].Value
		}
		return paths[i].ID < paths[j].ID
	})
}

// FilterTrafficArchive applies record filters and cursor pagination to retained
// stopped evidence. Totals remain cumulative and never derive from this subset.
func FilterTrafficArchive(value TrafficSnapshot, query TrafficQuery) TrafficSnapshot {
	records := value.Records
	value.Records = []FlowRecord{}
	value.Total, value.NextCursor = 0, ""
	value.Totals.UploadRate, value.Totals.DownloadRate = 0, 0
	value.Totals.ProxyUploadRate, value.Totals.ProxyDownloadRate = 0, 0
	normalizeID := func(id string) (string, bool) {
		prefix := value.SessionID + "-"
		if !strings.HasPrefix(id, prefix) {
			return "", false
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(id, prefix), 10, 64)
		return fmt.Sprintf("%s%020d", prefix, n), err == nil
	}
	if query.Anchor != "" {
		id, ok := normalizeID(query.Anchor)
		if !ok || id > value.Anchor {
			value.AnchorExpired, value.Truncated = true, true
			return value
		}
		value.Anchor = id
		if value.Recording && len(records) > 0 && records[len(records)-1].ID > value.Anchor {
			value.AnchorExpired, value.Truncated = true, true
			return value
		}
	}
	if query.Cursor != "" {
		id, ok := normalizeID(query.Cursor)
		if !ok || id > value.Anchor {
			value.AnchorExpired, value.Truncated = true, true
			return value
		}
		query.Cursor = id
	}

	limit := query.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if query.Status == "active-proxy" || query.Status == "active" || query.Status == "connecting" {
		value.ProxyActive, value.Totals.ProxyActive, value.Totals.Active = 0, 0, 0
		return value
	}
	cursorFound := query.Cursor == ""
	for _, record := range records {
		if record.ID == query.Cursor {
			cursorFound = true
		}
		if record.ID > value.Anchor || !matchesTraffic(&record, query) {
			continue
		}
		value.Total++
		if query.Cursor != "" && record.ID >= query.Cursor {
			continue
		}
		if len(value.Records) < limit {
			value.Records = append(value.Records, cloneFlowRecord(record))
		} else if value.NextCursor == "" {
			value.NextCursor = value.Records[len(value.Records)-1].ID
		}
	}
	if !cursorFound {
		value.AnchorExpired, value.Truncated = true, true
		value.Records = []FlowRecord{}
		value.NextCursor = ""
	}
	return value
}
