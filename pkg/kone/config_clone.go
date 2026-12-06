package kone

import "slices"

// Clone returns an independent configuration, including runtime DNS context.
func (cfg *KoneConfig) Clone() *KoneConfig {
	if cfg == nil {
		return nil
	}
	copy := *cfg
	copy.Policy.Smart.Candidates = slices.Clone(cfg.Policy.Smart.Candidates)
	copy.Outbounds = slices.Clone(cfg.Outbounds)
	for i := range copy.Outbounds {
		if value := copy.Outbounds[i].Enabled; value != nil {
			enabled := *value
			copy.Outbounds[i].Enabled = &enabled
		}
		if value := copy.Outbounds[i].CheckEnabled; value != nil {
			checkEnabled := *value
			copy.Outbounds[i].CheckEnabled = &checkEnabled
		}
		if value := copy.Outbounds[i].CheckTLS; value != nil {
			checkTLS := *value
			copy.Outbounds[i].CheckTLS = &checkTLS
		}
	}
	copy.Rule = slices.Clone(cfg.Rule)
	for i := range copy.Rule {
		copy.Rule[i].Ports = slices.Clone(cfg.Rule[i].Ports)
	}
	copy.DNS.Servers = slices.Clone(cfg.DNS.Servers)
	copy.DNS.RetiredPools = slices.Clone(cfg.DNS.RetiredPools)
	copy.DNS.SystemContext = cloneDNSSystemContext(cfg.DNS.SystemContext)
	copy.DNS.Rules = slices.Clone(cfg.DNS.Rules)
	for i := range copy.DNS.Rules {
		copy.DNS.Rules[i].Servers = slices.Clone(cfg.DNS.Rules[i].Servers)
	}
	if data, ok := cfg.source.([]byte); ok {
		copy.source = slices.Clone(data)
	}
	return &copy
}
