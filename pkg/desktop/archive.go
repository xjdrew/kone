package desktop

import (
	"time"

	"github.com/xjdrew/kone/pkg/kone"
)

// Cached totals survive a pause, while expired/cleared targets, source addresses
// and process identities do not. Immutable replacement keeps concurrent readers
// from observing a partially redacted archive.
func anonymousArchive(source *StopReply, clearDNS bool) *StopReply {
	copy := *source
	copy.Traffic = source.Traffic.Clone()
	copy.DNS = source.DNS.Clone()
	traffic := &copy.Traffic
	traffic.DroppedDetails += uint64(len(traffic.Records))
	traffic.Records = []kone.FlowRecord{}
	traffic.Total, traffic.NextCursor = 0, ""
	traffic.Truncated, traffic.AnchorExpired = true, true
	if clearDNS {
		copy.DNS.Queries = []kone.DNSQueryEvent{}
		copy.DNS.Status.CacheEntries = 0
	}
	return &copy
}

func (e *RemoteEngine) cachedArchive() (*StopReply, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	archive := e.archive
	if e.closed && archive != nil {
		now := time.Now()
		traffic := archive.Traffic
		if !e.archiveAnonymous && traffic.RetentionSeconds > 0 {
			cutoff := now.Add(-time.Duration(traffic.RetentionSeconds) * time.Second)
			copy := *archive
			changed := false
			var kept []kone.FlowRecord
			for _, record := range traffic.Records {
				ended := record.UpdatedAt
				if record.EndedAt != nil {
					ended = *record.EndedAt
				}
				if !ended.Before(cutoff) {
					kept = append(kept, record)
				}
			}
			if len(kept) != len(traffic.Records) {
				changed = true
				copy.Traffic.Records = kept
				copy.Traffic.Total = len(kept)
				copy.Traffic.NextCursor = ""
				copy.Traffic.DroppedDetails += uint64(len(traffic.Records) - len(kept))
				copy.Traffic.Truncated, copy.Traffic.AnchorExpired = true, true
			}
			if changed {
				archive = &copy
			}
		}
		if retention := archive.DNS.Status.HistoryRetentionSeconds; retention > 0 && len(archive.DNS.Queries) > 0 {
			var kept []kone.DNSQueryEvent
			for _, event := range archive.DNS.Queries {
				if now.Before(event.Time.Add(time.Duration(retention) * time.Second)) {
					kept = append(kept, event)
				}
			}
			if len(kept) != len(archive.DNS.Queries) {
				copy := *archive
				copy.DNS = archive.DNS.Clone()
				copy.DNS.Queries = kept
				archive = &copy
			}
		}
		e.archive = archive
	}
	return archive, e.closed
}

func (reply DNSReply) Clone() DNSReply {
	reply.Status = reply.Status.Clone()
	reply.Queries = append([]kone.DNSQueryEvent{}, reply.Queries...)
	for i := range reply.Queries {
		reply.Queries[i] = reply.Queries[i].Clone()
	}
	return reply
}
