// Package connectionhealth owns bounded incident history and its transitions.
package connectionhealth

import (
	"maps"
	"time"
)

// Result records one observation, rather than inferring application success
// from a successful probe of a different port or outbound.
type Result struct {
	DNSCode string `json:"dns_code,omitempty"`
	Message string `json:"message,omitempty"`

	Address string `json:"address,omitempty"`

	Protocol   string    `json:"protocol"`
	Port       uint16    `json:"port"`
	Source     string    `json:"source"`
	Outbound   string    `json:"outbound"`
	Status     string    `json:"status"`
	Stage      string    `json:"stage"`
	DurationMS int64     `json:"duration_ms"`
	Time       time.Time `json:"time"`
}
type Transition struct {
	Generation uint64    `json:"generation"`
	Resolution string    `json:"resolution"`
	Time       time.Time `json:"time"`
}
type Incident struct {
	WebUnreachable     bool         `json:"web_unreachable,omitempty"`
	ResolutionRevision uint64       `json:"resolution_revision,omitempty"`
	Transitions        []Transition `json:"transitions,omitempty"`

	Checking           bool   `json:"checking"`
	DroppedTransitions uint64 `json:"dropped_transitions,omitempty"`
	DroppedResults     uint64 `json:"dropped_results,omitempty"`

	Suggestions map[uint16]string `json:"suggestions,omitempty"`
	Temporary   map[uint16]string `json:"temporary,omitempty"`
	Expires     time.Time         `json:"expires,omitzero"`

	ID         uint64    `json:"id"`
	Generation uint64    `json:"generation"`
	Domain     string    `json:"domain"`
	Scope      string    `json:"scope"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Count      uint64    `json:"count"`
	Results    []Result  `json:"results"`
	ClosedAt   time.Time `json:"closed_at,omitzero"`
	Resolution string    `json:"resolution,omitempty"`
}

func (e Incident) Clone() Incident {
	e.Results = append([]Result{}, e.Results...)
	e.Transitions = append([]Transition(nil), e.Transitions...)
	e.Suggestions = maps.Clone(e.Suggestions)
	e.Temporary = maps.Clone(e.Temporary)
	return e
}

type Query struct {
	Full   bool // Internal coherent snapshot; never taken directly from HTTP input.
	Offset int
	Limit  int
	Status string
	Search string
}
type State struct {
	Revision    uint64     `json:"revision"`
	NextID      uint64     `json:"-"`
	Evicted     uint64     `json:"evicted"`
	Truncated   bool       `json:"truncated"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	AutoEnabled bool       `json:"auto_enabled"`
	Entries     []Incident `json:"entries"`
	Total       int        `json:"total"`
	Dropped     uint64     `json:"dropped"`
}
type Action struct {
	Temporary  map[uint16]string `json:"temporary,omitempty"`
	Action     string            `json:"action"`
	Domain     string            `json:"domain"`
	Scope      string            `json:"scope"`
	Generation uint64            `json:"generation"`
	Version    uint64            `json:"version"`
}
