package kone

// freezeObservation runs only after flow admission, workers and protocol stacks
// have stopped. Recording preferences do not call this hook.
func (one *One) freezeObservation() { one.TrafficObserver().freeze() }

func (observer *TrafficObserver) freeze() {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if observer.frozenAt.IsZero() {
		observer.frozenAt = observer.now()
	}
}

func (one *One) GeoIPData() (GeoIPRuntimeStatus, error) { return one.GeoIPStatus(), nil }

func (one *One) TrafficData(query TrafficQuery) (TrafficSnapshot, error) {
	return one.TrafficObserver().Snapshot(query), nil
}
func (one *One) FlowRecord(id string) (FlowRecord, bool, error) {
	record, ok := one.TrafficObserver().Get(id)
	return record, ok, nil
}
func (one *One) DNSData() (DNSRuntimeStatus, []DNSQueryEvent, error) {
	return one.DNSStatus(), one.DNSQueries(), nil
}
func (one *One) ClearObservation() error {
	one.TrafficObserver().Clear()
	one.ClearDNSQueries()
	one.ClearDNSCache()

	return nil
}
