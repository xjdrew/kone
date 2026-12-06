package control

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"time"

	"github.com/xjdrew/kone/pkg/connectionhealth"
	"github.com/xjdrew/kone/pkg/kone"
)

var errHealthRuleConflict = errors.New("an existing manual rule conflicts with this selection")

type connectionHealthOwner interface {
	HealthData(connectionhealth.Query) (connectionhealth.State, error)
	HealthAction(connectionhealth.Action) (connectionhealth.Incident, error)
}

func (c *Controller) healthArchivePath() string {
	return filepath.Join(c.directory, "connection-health.json")
}
func (c *Controller) archivedHealth() (connectionhealth.State, error) {
	c.healthArchiveMu.Lock()
	defer c.healthArchiveMu.Unlock()
	return c.readArchivedHealth()
}
func (c *Controller) readArchivedHealth() (connectionhealth.State, error) {
	return connectionhealth.Read(c.healthArchivePath())
}
func (c *Controller) mirrorConnectionHealth(ctx context.Context) {
	timer := time.NewTicker(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			c.mu.Lock()
			engine, running := c.engine, c.state == "running"
			c.mu.Unlock()
			owner, ok := engine.(connectionHealthOwner)
			if !ok || !running {
				continue
			}
			state, err := owner.HealthData(connectionhealth.Query{Full: true})
			if err != nil {
				continue
			}
			// Acknowledgements made while paused remain authoritative for that incident
			// generation. New failures have a different generation and are not suppressed.
			archived, _ := c.archivedHealth()
			acknowledged := map[string]connectionhealth.Incident{}
			for _, old := range archived.Entries {
				if old.Resolution == "user" {
					acknowledged[old.Domain+"\x00"+old.Scope] = old
				}
			}
			for i, entry := range state.Entries {
				if old, exists := acknowledged[entry.Domain+"\x00"+entry.Scope]; exists && old.ID == entry.ID && old.Generation == entry.Generation && entry.Status == "attention" {
					if _, err := owner.HealthAction(connectionhealth.Action{Action: "handled", Domain: entry.Domain, Scope: entry.Scope, Generation: entry.Generation}); err == nil {
						state.Entries[i] = old
					}
				}
			}
			_ = c.saveHealthArchive(state)
		}
	}
}
func (c *Controller) connectionHealthRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		c.actions.Lock()
		defer c.actions.Unlock()
	}
	c.mu.Lock()
	engine, running, current, runningVersion := c.engine, c.state == "running", cloneDocument(c.doc), c.runningVersion
	c.mu.Unlock()
	owner, ok := engine.(connectionHealthOwner)
	if r.Method == http.MethodGet {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if offset < 0 {
			offset = 0
		}
		if limit < 1 || limit > 100 {
			limit = 100
		}
		var state connectionhealth.State
		var err error
		if ok && running {
			state, err = owner.HealthData(connectionhealth.Query{Offset: offset, Limit: limit, Status: r.URL.Query().Get("status"), Search: r.URL.Query().Get("search")})
		} else {
			state, err = c.archivedHealth()
			state.AutoEnabled = current.Config.Policy.Smart.AutoEnabled
			state = connectionhealth.Project(state, connectionhealth.Query{Offset: offset, Limit: limit, Status: r.URL.Query().Get("status"), Search: r.URL.Query().Get("search")})
		}
		if err != nil {
			apiError(w, 503, "health_unavailable", "Connection health state could not be read; preserve the state files")
			return
		}
		c.mu.Lock()
		archiveError := c.healthArchiveError
		c.mu.Unlock()
		if archiveError != "" {
			state.Error = archiveError
		}
		state.Entries = jsonArray(state.Entries)
		for i := range state.Entries {
			state.Entries[i].Results = jsonArray(state.Entries[i].Results)
		}
		writeJSON(w, 200, state)
		return
	}
	var action connectionhealth.Action
	if err := readJSON(w, r, &action); err != nil {
		apiError(w, 400, "request", err.Error())
		return
	}
	if action.Action == "rule_applied" && (!running || action.Version != current.Version || action.Version != runningVersion) {
		apiError(w, 409, "health_stale", "The selected rule version is not running")
		return
	}
	if !ok || !running {
		if action.Action != "handled" {
			apiError(w, 409, "health_paused", "Enable proxy before checking or adjusting a target")
			return
		}
		state, err := c.archivedHealth()
		if err != nil {
			apiError(w, 503, "health_unavailable", "Health history cannot be read")
			return
		}
		found := false
		for i, e := range state.Entries {
			if e.Domain == action.Domain && e.Scope == action.Scope && e.Generation == action.Generation {
				resolved, resolveErr := connectionhealth.Resolved(e, action.Generation, "user", c.now())
				if resolveErr != nil {
					apiError(w, 409, "health_stale", resolveErr.Error())
					return
				}
				state.Entries[i] = resolved
				state.Revision++
				found = true
			}
		}
		if !found {
			apiError(w, 409, "health_stale", "Health incident changed")
			return
		}
		if err = c.saveHealthArchive(state); err != nil {
			apiError(w, 500, "health_unavailable", "Health history cannot be saved")
			return
		}
		writeJSON(w, 200, state)
		return
	}
	entry, err := owner.HealthAction(action)
	if err != nil {
		apiError(w, 409, "health_stale", err.Error())
		return
	}
	if action.Action != "pin" {
		writeJSON(w, 200, entry)
		return
	}
	c.mu.Lock()
	current = cloneDocument(c.doc)
	c.mu.Unlock()
	if action.Version != current.Version {
		apiError(w, 409, "version_conflict", "Configuration changed")
		return
	}
	save, err := healthRuleSave(current, entry)
	if err != nil {
		code := "health_stale"
		if errors.Is(err, errHealthRuleConflict) {
			code = "health_conflict"
		}
		apiError(w, 409, code, err.Error())
		return
	}
	if _, err = owner.HealthAction(action); err != nil {
		apiError(w, 409, "health_stale", err.Error())
		return
	}
	saved, err := c.saveLocked(save)
	if err != nil {
		apiError(w, 409, "version_conflict", err.Error())
		return
	}
	if saved.applied && saved.applyError == "" {
		_, _ = owner.HealthAction(connectionhealth.Action{Action: "rule_applied", Domain: entry.Domain, Scope: entry.Scope, Generation: entry.Generation})
	}
	writeJSON(w, 200, saved.response())
}
func healthRuleSave(current Document, entry connectionhealth.Incident) (SaveRequest, error) {
	cfg := cloneDocument(current).Config
	if len(entry.Suggestions) == 0 {
		return SaveRequest{}, errors.New("no verified scope to pin")
	}
	schema, pattern := "DOMAIN", entry.Domain
	if ip, err := netip.ParseAddr(entry.Domain); err == nil {
		if ip.Is4() {
			schema = "IP-CIDR"
			pattern = ip.String() + "/32"
		} else {
			schema = "IP-CIDR6"
			pattern = ip.String() + "/128"
		}
	}
	for port, outbound := range entry.Suggestions {
		exists := false
		for _, rule := range cfg.Rule {
			if rule.Schema == schema && rule.Pattern == pattern && rule.ExpiresAt == "" && rule.Protocol == "tcp" && len(rule.Ports) == 1 && rule.Ports[0] == port {
				if rule.Outbound != outbound {
					return SaveRequest{}, errHealthRuleConflict
				}
				exists = true
			}
		}
		if exists {
			continue
		}
		rule := kone.RuleConfig{ID: "rule-health-" + strconv.FormatUint(entry.ID, 10) + "-" + strconv.Itoa(int(port)), Schema: schema, Pattern: pattern, Protocol: "tcp", Ports: []uint16{port}, Outbound: outbound, Source: "user"}
		index := len(cfg.Rule)
		if index > 0 && cfg.Rule[index-1].Schema == "FINAL" {
			index--
		}
		cfg.Rule = append(cfg.Rule, kone.RuleConfig{})
		copy(cfg.Rule[index+1:], cfg.Rule[index:])
		cfg.Rule[index] = rule
	}
	credentials := map[string]CredentialAction{}
	for _, o := range cfg.Outbounds {
		credentials[o.Name] = CredentialAction{Action: "preserve"}
	}
	return SaveRequest{BaseVersion: current.Version, Config: jsonConfig(cfg), Inbound: current.Inbound, CredentialActions: credentials}, nil
}

func (c *Controller) snapshotConnectionHealth(engine Engine) {
	owner, ok := engine.(connectionHealthOwner)
	if !ok {
		return
	}
	state, err := owner.HealthData(connectionhealth.Query{Full: true})
	if err != nil {
		return
	}
	_ = c.saveHealthArchive(state)
}

func (c *Controller) saveHealthArchive(state connectionhealth.State) error {
	c.healthArchiveMu.Lock()
	defer c.healthArchiveMu.Unlock()
	old, err := c.readArchivedHealth()
	if err == nil {
		state = connectionhealth.MergeAcknowledgements(state, old)
		err = connectionhealth.Save(c.healthArchivePath(), state)
	}
	c.mu.Lock()
	if err != nil {
		c.healthArchiveError = err.Error()
	} else {
		c.healthArchiveError = ""
	}
	c.mu.Unlock()
	return err
}
