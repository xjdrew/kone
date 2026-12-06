package connectionhealth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"time"

	"github.com/xjdrew/kone/pkg/internal/atomicfile"
)

const MaxFileSize = 32 << 20
const schema = 1

type storedState struct {
	Schema   int        `json:"schema"`
	NextID   uint64     `json:"next_id"`
	Revision uint64     `json:"revision"`
	Evicted  uint64     `json:"evicted"`
	Entries  []Incident `json:"entries"`
}

func Read(path string) (State, error) {
	state := State{Status: "paused", Entries: []Incident{}}
	if path == "" {
		return state, nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxFileSize+1))
	if err != nil {
		return state, err
	}
	if len(data) > MaxFileSize {
		return state, errors.New("connection health state exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var stored storedState
	if err = decoder.Decode(&stored); err != nil {
		return state, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return state, errors.New("connection health state must contain one JSON document")
	}
	if stored.Schema != schema || stored.Entries == nil {
		return state, errors.New("unsupported or incomplete connection health state")
	}
	state.NextID, state.Revision, state.Evicted, state.Entries = stored.NextID, stored.Revision, stored.Evicted, stored.Entries
	if err = validateState(state); err != nil {
		return State{}, err
	}
	return Retain(state, time.Now()), nil
}
func validateState(state State) error {
	if len(state.Entries) > MaxAttention+MaxHistory {
		return errors.New("connection health entry count exceeds limit")
	}
	ids := make(map[uint64]bool, len(state.Entries))
	keys := make(map[string]bool, len(state.Entries))
	for _, entry := range state.Entries {
		key := Key(entry.Domain, entry.Scope)
		if entry.ID == 0 || entry.ID > state.NextID || ids[entry.ID] || entry.Generation == 0 || entry.Generation > state.Revision || entry.Domain == "" || len(entry.Domain) > 253 || Key(entry.Domain, entry.Scope) != entry.Domain+"\x00"+entry.Scope || len(entry.Scope) > 1024 || keys[key] {
			return errors.New("invalid connection health identity")
		}
		switch entry.Status {
		case "attention", "history", "adjusted", "observed":
		default:
			return errors.New("invalid connection health status")
		}
		if entry.Checking || len(entry.Suggestions) > 0 || len(entry.Temporary) > 0 || !entry.Expires.IsZero() {
			return errors.New("connection health archive contains transient runtime state")
		}
		if len(entry.Results) > MaxResults || len(entry.Transitions) > MaxTransitions {
			return errors.New("connection health evidence exceeds limit")
		}
		for _, result := range entry.Results {
			if len(result.Message) > 4096 || len(result.Outbound) > 256 || len(result.Address) > 256 || len(result.Source) > 64 || len(result.Stage) > 128 {
				return errors.New("connection health result exceeds size limit")
			}
		}
		ids[entry.ID], keys[key] = true, true
	}
	return nil
}

// Save stores incident state only. Probe queues and temporary routing choices
// belong to the running engine and cannot be revived by reading an archive.
func Save(path string, state State) error {
	state.Entries = append([]Incident{}, state.Entries...)
	for i, entry := range state.Entries {
		state.NextID = max(state.NextID, entry.ID)
		state.Revision = max(state.Revision, entry.Generation)
		entry = entry.Clone()
		entry.Checking = false
		entry.Suggestions = nil
		entry.Temporary = nil
		entry.Expires = time.Time{}
		if entry.Results == nil {
			entry.Results = []Result{}
		}
		state.Entries[i] = entry
	}
	state = Retain(state, time.Now())
	slices.SortFunc(state.Entries, func(a, b Incident) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	if err := validateState(state); err != nil {
		return err
	}
	data, err := json.Marshal(storedState{schema, state.NextID, state.Revision, state.Evicted, state.Entries})
	if err != nil {
		return err
	}
	if len(data) > MaxFileSize {
		return errors.New("connection health state exceeds size limit")
	}
	if file, err := os.Open(path); err == nil {
		previous, readErr := io.ReadAll(io.LimitReader(file, MaxFileSize+1))
		file.Close()
		if readErr == nil && bytes.Equal(previous, data) {
			return nil
		}
	}
	return atomicfile.Write(path, data)
}
