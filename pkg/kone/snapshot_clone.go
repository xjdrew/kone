package kone

import "slices"

func (snapshot TrafficSnapshot) Clone() TrafficSnapshot {
	snapshot.Records = slices.Clone(snapshot.Records)
	for i, record := range snapshot.Records {
		snapshot.Records[i] = cloneFlowRecord(record)
	}
	snapshot.Outbounds = slices.Clone(snapshot.Outbounds)
	return snapshot
}
func (event DNSQueryEvent) Clone() DNSQueryEvent {
	event.AttemptedResolvers = slices.Clone(event.AttemptedResolvers)
	event.VirtualAddresses = slices.Clone(event.VirtualAddresses)
	event.RealAddresses = slices.Clone(event.RealAddresses)
	event.Answers = slices.Clone(event.Answers)
	return event
}
func (status DNSRuntimeStatus) Clone() DNSRuntimeStatus {
	status.FakeIPPools = slices.Clone(status.FakeIPPools)
	status.RetiredPoolStatus = slices.Clone(status.RetiredPoolStatus)
	status.RetiredPools = slices.Clone(status.RetiredPools)
	status.Servers = slices.Clone(status.Servers)
	status.SearchDomains = slices.Clone(status.SearchDomains)
	status.Warnings = slices.Clone(status.Warnings)
	status.Rules = slices.Clone(status.Rules)
	for i := range status.Rules {
		status.Rules[i].Servers = slices.Clone(status.Rules[i].Servers)
	}
	return status
}
func (record FlowRecord) Clone() FlowRecord { return cloneFlowRecord(record) }
