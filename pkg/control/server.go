package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"
	"github.com/xjdrew/kone/pkg/geoip"
	"github.com/xjdrew/kone/pkg/kone"
	"github.com/xjdrew/kone/pkg/locale"
	web "github.com/xjdrew/kone/web"
)

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func apiError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "params": map[string]any{}, "message": message, "details": message, "request_id": randomID("request")}})
}

func writeOperation(w http.ResponseWriter, operation Operation) {
	if operation.ID == "" {
		apiError(w, 429, "operation_limit", operation.Error)
		return
	}
	writeJSON(w, 202, operation)
}
func readJSON(w http.ResponseWriter, r *http.Request, value any) error {
	defer r.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return errors.New("invalid JSON request or unknown fields")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("request must contain one JSON value")
	}
	return nil
}

func (c *Controller) Handler() http.Handler {
	assets, err := fs.Sub(web.Files, "dist")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(assets))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		if !c.validOrigin(r) {
			apiError(w, 403, "origin", "Access from this host or origin is not allowed")
			return
		}
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			writeJSON(w, 200, map[string]any{"control": "ready"})
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				apiError(w, 405, "method", "Method not allowed")
				return
			}
			if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.Path, "\\") {
				http.NotFound(w, r)
				return
			}
			if r.URL.Path == "/" {
				w.Header().Set("Cache-Control", "no-cache")
			}
			files.ServeHTTP(w, r)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
		if !c.allowRequest(r, path == "session" || path == "auth/password") {
			apiError(w, 429, "rate_limit", "Request limit reached; retry later")
			return
		}
		if path == "auth" && r.Method == http.MethodGet {
			c.authInformation(w, r)
			return
		}
		if path == "session" && r.Method == http.MethodPost {
			c.createSession(w, r)
			return
		}
		session, ok := c.authorize(r)
		if !ok {
			apiError(w, 401, "unauthorized", "Sign in with the management password")
			return
		}
		if path == "auth/password" && r.Method == http.MethodPost {
			c.setupPassword(w, r, session)
			return
		}
		if (!c.passwordConfigured() && !session.Local) || session.Role == "setup" {
			apiError(w, 403, "setup_required", "Set the management password from the local tray before using the console")
			return
		}
		if path == "session/logout" && r.Method == http.MethodPost {
			c.revoke(session.ID)
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName(r), Value: "", Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
			writeJSON(w, 200, map[string]any{"logged_out": true})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && session.Role != "admin" {
			apiError(w, 403, "read_only", "This session is read-only")
			return
		}
		c.route(w, r, path, session)
	})
}

func (c *Controller) route(w http.ResponseWriter, r *http.Request, path string, session *Session) {
	respondError := func(err error) {
		status := 400
		code := "request"
		if errors.Is(err, ErrConflict) {
			status = 409
			code = "version_conflict"
		}
		if errors.Is(err, ErrCaptureLocked) {
			status = 409
			code = "capture_locked"
		}
		if errors.Is(err, ErrDiagnosticRateLimit) {
			status, code = 429, "diagnostic_rate_limit"
		}
		c.mu.Lock()
		message := safeMessage(err, c.doc.Config)
		c.mu.Unlock()
		apiError(w, status, code, message)
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) > 128 {
		apiError(w, 400, "request", "Idempotency key is too long")
		return
	}
	if key != "" {
		key = session.ID + ":" + key
	}
	switch {
	case path == "policy" && r.Method == http.MethodGet:
		writeJSON(w, 200, c.policyState())
	case path == "policy/preview" && r.Method == http.MethodPost:
		c.policyRoute(w, r, false)
	case path == "policy" && r.Method == http.MethodPut:
		c.policyRoute(w, r, true)
	case path == "auth/password" && r.Method == http.MethodPut:
		c.changePassword(w, r, session)
	case path == "state" && r.Method == http.MethodGet:
		state := c.State()
		c.mu.Lock()
		observer := c.observer
		source := c.dataSource
		c.mu.Unlock()
		value := map[string]any{"state": state.State, "control_state": state.ControlState, "data_state": state.DataState, "host": state.Host, "role": session.Role, "remote_session": session.Remote, "local_access": session.Local, "password_configured": c.passwordConfigured(), "capabilities": state.Capabilities, "version": state.Version, "saved_version": state.SavedVersion, "running_version": state.RunningVersion, "confirmed_version": state.ConfirmedVersion, "last_error": state.LastError, "config_error": state.ConfigError, "scope": state.Scope, "time": state.Time, "session_id": session.ID, "csrf_token": session.csrf, "capture_locked": state.CaptureLocked}
		if session.Local {
			value["locale"] = locale.HostLanguage()
		}
		if observer != nil {
			totals := observer.Totals()
			available := true
			if source != nil {
				traffic, _, err := source.TrafficData(kone.TrafficQuery{Limit: 1}, kone.SankeyOptions{Metric: "none"})
				available = err == nil
				totals = traffic.Totals
			}
			if state.DataState != "running" {
				totals.UploadRate, totals.DownloadRate = 0, 0
				totals.ProxyUploadRate, totals.ProxyDownloadRate = 0, 0
			}
			if available {
				value["totals"] = totals
			}
		}
		writeJSON(w, 200, value)
	case path == "readiness" && r.Method == http.MethodGet:
		writeJSON(w, 200, c.Readiness(r.Context()))
	case path == "outbounds/health" && r.Method == http.MethodGet:
		c.outboundHealthRoute(w, r)
	case path == "outbounds/test" && r.Method == http.MethodPost:
		c.testOutboundRoute(w, r, key)
	case path == "config" && r.Method == http.MethodGet:
		writeJSON(w, 200, c.Document())
	case path == "logs" && r.Method == http.MethodGet:
		c.logsRoute(w, r)
	case path == "recovery" && r.Method == http.MethodGet:
		writeJSON(w, 200, c.RecoveryStatus(r.Context()))
	case path == "geoip" && r.Method == http.MethodGet:
		value, err := c.geoIPStatus()
		if err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case path == "geoip" && r.Method == http.MethodPut:
		c.geoIPRoute(w, r, false)
	case path == "geoip/rollback" && r.Method == http.MethodPost:
		c.geoIPRoute(w, r, true)
	case path == "config" && r.Method == http.MethodPut:
		var request SaveRequest
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		value, err := c.Save(request)
		if err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case path == "config/validate" && r.Method == http.MethodPost:
		var request SaveRequest
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		value, err := c.Validate(request)
		if err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case (path == "config/import" || path == "config/import/validate") && r.Method == http.MethodPost:
		c.importConfiguration(w, r, path == "config/import/validate")
	case path == "config/defaults" && r.Method == http.MethodPost:
		if session.Remote || !localRemote(r) {
			apiError(w, 403, "local_only", "Reset all configuration from the local KONE console")
			return
		}
		var request struct {
			BaseVersion uint64 `json:"base_version"`
		}
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		value, err := c.ResetConfiguration(r.Context(), request.BaseVersion)
		if err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case path == "config/undo" && r.Method == http.MethodPost:
		var request struct {
			BaseVersion uint64 `json:"base_version"`
		}
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		value, err := c.Undo(request.BaseVersion)
		if err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case path == "config/apply" && r.Method == http.MethodPost:
		op := c.beginOperation("apply", key, 20*time.Second, func(ctx context.Context) (any, error) { return nil, c.Apply(ctx) })
		writeOperation(w, op)
	case strings.HasPrefix(path, "lifecycle/") && r.Method == http.MethodPost:
		action := strings.TrimPrefix(path, "lifecycle/")
		if action == "preflight" {
			writeJSON(w, 200, c.Preflight(r.Context()))
			return
		}
		var actionFn func(context.Context) error
		switch action {
		case "start", "resume":
			actionFn = c.Start
		case "pause", "stop":
			actionFn = c.Pause
		case "restart":
			actionFn = func(ctx context.Context) error {
				if err := c.Pause(ctx); err != nil {
					return err
				}
				return c.Start(ctx)
			}
		case "recover":
			if session.Remote || !localRemote(r) {
				apiError(w, 403, "local_only", "Confirm network recovery from the local KONE console")
				return
			}
			var request struct {
				Confirm bool `json:"confirm"`
			}
			if err := readJSON(w, r, &request); err != nil {
				respondError(err)
				return
			}
			if !request.Confirm {
				apiError(w, 400, "confirmation_required", "Explicitly confirm recovery of verified KONE network records")
				return
			}
			actionFn = c.Recover
		case "exit":
			actionFn = func(context.Context) error { c.cancel(); return nil }
		default:
			apiError(w, 404, "not_found", "Unknown lifecycle action")
			return
		}
		writeOperation(w, c.beginOperation(action, key, 40*time.Second, func(ctx context.Context) (any, error) {
			err := actionFn(ctx)
			if action == "recover" {
				return c.RecoveryStatus(ctx), err
			}
			return nil, err
		}))
	case path == "traffic" && r.Method == http.MethodGet:
		query := trafficQuery(r)
		window := time.Second
		if n, err := strconv.Atoi(r.URL.Query().Get("window")); err == nil && n > 0 && n <= 60 {
			window = time.Duration(n) * time.Second
		}
		metric := r.URL.Query().Get("metric")
		if metric == "" {
			metric = "total"
		}
		c.mu.Lock()
		observer := c.observer
		source := c.dataSource
		c.mu.Unlock()
		options := kone.SankeyOptions{Window: window, Metric: metric, Limit: 24}
		if source != nil {
			traffic, sankey, err := source.TrafficData(query, options)
			if err != nil {
				apiError(w, 503, "data_unavailable", "Capture statistics are unavailable; refresh state or pause capture")
				return
			}
			traffic.Records = jsonArray(traffic.Records)
			traffic.Outbounds = jsonArray(traffic.Outbounds)
			sankey.Nodes = jsonArray(sankey.Nodes)
			sankey.Links = jsonArray(sankey.Links)
			sankey.Paths = jsonArray(sankey.Paths)
			writeJSON(w, 200, map[string]any{"traffic": traffic, "sankey": sankey})
		} else {
			writeJSON(w, 200, map[string]any{"traffic": observer.Snapshot(query), "sankey": observer.Sankey(query, options)})
		}
	case path == "flows" && r.Method == http.MethodGet:
		c.mu.Lock()
		observer := c.observer
		source := c.dataSource
		c.mu.Unlock()
		if source != nil {
			traffic, _, err := source.TrafficData(trafficQuery(r), kone.SankeyOptions{Metric: "none"})
			if err != nil {
				apiError(w, 503, "data_unavailable", "Capture statistics are unavailable")
				return
			}
			traffic.Records = jsonArray(traffic.Records)
			traffic.Outbounds = jsonArray(traffic.Outbounds)
			writeJSON(w, 200, traffic)
			return
		}
		writeJSON(w, 200, observer.Snapshot(trafficQuery(r)))
	case strings.HasPrefix(path, "flows/") && r.Method == http.MethodGet:
		c.mu.Lock()
		observer := c.observer
		source := c.dataSource
		c.mu.Unlock()
		id := strings.TrimPrefix(path, "flows/")
		record, ok := observer.Get(id)
		if source != nil {
			var err error
			record, ok, err = source.FlowRecord(id)
			if err != nil {
				apiError(w, 503, "data_unavailable", "Capture detail is unavailable")
				return
			}
		}
		if ok {
			writeJSON(w, 200, record)
			return
		}
		apiError(w, 410, "expired", "This flow detail has expired; it was not replaced with a newer sample")
	case path == "connection-health" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		c.connectionHealthRoute(w, r)
	case path == "smart" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		c.smartRoute(w, r)
	case path == "dns/status" && r.Method == http.MethodGet:
		c.mu.Lock()
		source, frozen := c.dataSource, c.state != "running"
		c.mu.Unlock()
		if source == nil {
			writeJSON(w, 200, map[string]any{"available": false, "frozen": frozen})
			return
		}
		status, _, err := source.DNSData()
		if err != nil {
			apiError(w, 503, "data_unavailable", "DNS status is unavailable")
			return
		}
		writeJSON(w, 200, map[string]any{"available": true, "frozen": frozen, "status": status})

	case path == "dns" && r.Method == http.MethodGet:
		c.mu.Lock()
		source := c.dataSource
		c.mu.Unlock()
		if source != nil {
			status, queries, err := source.DNSData()
			if err != nil {
				apiError(w, 503, "data_unavailable", "DNS observations are unavailable")
				return
			}
			writeJSON(w, 200, map[string]any{"status": status, "queries": queries})
		} else {
			writeJSON(w, 200, map[string]any{"status": map[string]any{"active": false}, "queries": []any{}})
		}
	case path == "diagnostics" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"operations": c.Operations()})
	case path == "dns/configuration" && r.Method == http.MethodGet:
		c.mu.Lock()
		cfg, source := cloneDocument(c.doc).Config.DNS, c.dataSource
		if c.engine == nil || c.state != "running" {
			source = nil
		}
		c.mu.Unlock()
		interfaces, interfaceErr := localAccessInterfaces()
		var defaults kone.DNSDefaults
		var status kone.DNSRuntimeStatus
		if source != nil {
			var err error
			status, _, err = source.DNSData()
			if err != nil {
				respondError(err)
				return
			}
			defaults = kone.DNSDefaults{Servers: status.Servers, Source: "running", PublicFallback: status.PublicFallback, Warnings: status.Warnings}
		} else {
			defaults = kone.InspectDNSDefaults(cfg)
		}
		writeJSON(w, 200, map[string]any{"defaults": defaults, "status": status, "running": source != nil, "interfaces": privateInterfaces(interfaces), "interfaces_unavailable": interfaceErr != nil})
	case path == "diagnostics/dns" && r.Method == http.MethodPost:
		var request struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		op, err := c.DiagnoseProtocol(request.Name, nil, kone.DiagnosticOptions{Protocol: "dns", DNSName: request.Name, DNSType: request.Type}, key)
		if err != nil {
			respondError(err)
			return
		}
		writeOperation(w, op)
	case path == "diagnostics" && r.Method == http.MethodPost:
		var request struct {
			Target    string   `json:"target"`
			Outbounds []string `json:"outbounds"`
			kone.DiagnosticOptions
		}
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		op, err := c.DiagnoseProtocol(request.Target, request.Outbounds, request.DiagnosticOptions, key)
		if err != nil {
			respondError(err)
			return
		}
		writeOperation(w, op)
	case strings.HasPrefix(path, "diagnostics/") && strings.HasSuffix(path, "/cancel") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "diagnostics/"), "/cancel")
		if err := c.cancelOperation(id); err != nil {
			respondError(err)
			return
		}
		writeJSON(w, 200, map[string]any{"canceled": true})
	case path == "operations" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"operations": c.Operations()})
	case strings.HasPrefix(path, "operations/") && r.Method == http.MethodGet:
		id := strings.TrimPrefix(path, "operations/")
		for _, op := range c.Operations() {
			if op.ID == id {
				writeJSON(w, 200, op)
				return
			}
		}
		apiError(w, 404, "not_found", "Operation expired or unknown")
	case path == "rules/simulate" && r.Method == http.MethodPost:
		c.simulate(w, r)
	case path == "rules/target" && r.Method == http.MethodGet:
		target, err := suggestRuleTarget(r.URL.Query().Get("target"))
		if err != nil {
			apiError(w, 400, "target", err.Error())
			return
		}
		writeJSON(w, 200, target)
	case path == "rules/exact" && r.Method == http.MethodPost:
		c.exactRule(w, r)
	case path == "sessions" && r.Method == http.MethodGet:
		if session.Role != "admin" {
			apiError(w, 403, "read_only", "Owner authorization is required")
			return
		}
		writeJSON(w, 200, map[string]any{"sessions": c.sessionList()})
	case strings.HasPrefix(path, "sessions/") && strings.HasSuffix(path, "/revoke") && r.Method == http.MethodPost:
		id := strings.TrimSuffix(strings.TrimPrefix(path, "sessions/"), "/revoke")
		writeJSON(w, 200, map[string]any{"revoked": c.revoke(id)})
	case path == "export" && r.Method == http.MethodGet:
		c.mu.Lock()
		data, err := c.doc.Config.RedactedTOML()
		c.mu.Unlock()
		if err != nil {
			respondError(err)
			return
		}
		w.Header().Set("Content-Type", "application/toml")
		w.Header().Set("Content-Disposition", "attachment; filename=kone-redacted.toml")
		_, _ = w.Write(data)
	case path == "privacy/clear" && r.Method == http.MethodPost:
		c.mu.Lock()
		observer := c.observer
		source := c.dataSource
		c.mu.Unlock()
		if source != nil {
			if err := source.ClearObservation(); err != nil {
				apiError(w, 503, "data_unavailable", "Could not clear capture observations")
				return
			}
		} else {
			observer.Clear()
		}
		writeJSON(w, 200, map[string]any{"cleared": true, "network_changed": false})
	case path == "access/lan" && r.Method == http.MethodPost:
		if !c.localAccess(r) {
			apiError(w, 403, "local_owner", "LAN access is controlled on the KONE host")
			return
		}
		var request struct {
			Enabled bool   `json:"enabled"`
			Address string `json:"address"`
			HTTPS   *bool  `json:"https"`
		}
		if err := readJSON(w, r, &request); err != nil {
			respondError(err)
			return
		}
		https := request.HTTPS == nil || *request.HTTPS
		value, err := c.SetRemoteAccess(request.Enabled, request.Address, https)
		if err != nil {
			var failure *accessError
			if errors.As(err, &failure) {
				apiError(w, 400, failure.code, failure.Error())
				return
			}
			respondError(err)
			return
		}
		writeJSON(w, 200, value)
	case path == "access/lan" && r.Method == http.MethodGet:
		writeJSON(w, 200, c.LANStatus())
	case path == "access/certificate" && r.Method == http.MethodGet:
		if !localRemote(r) || session.Role != "admin" {
			apiError(w, 403, "local_owner", "Download the certificate on the KONE host")
			return
		}
		data, err := os.ReadFile(filepath.Join(c.directory, "lan-ca.pem"))
		if err != nil {
			respondError(err)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", "attachment; filename=kone-local-ca.pem")
		_, _ = w.Write(data)
	default:
		apiError(w, 404, "not_found", "Unknown API route or method")
	}
}

func trafficQuery(r *http.Request) kone.TrafficQuery {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	since, _ := time.Parse(time.RFC3339Nano, q.Get("since"))
	until, _ := time.Parse(time.RFC3339Nano, q.Get("until"))
	return kone.TrafficQuery{ProxyOnly: q.Get("proxy_only") == "true", Protocol: q.Get("protocol"), Status: q.Get("status"), Outbound: q.Get("outbound"), RuleID: q.Get("rule_id"), Inbound: q.Get("inbound"), Target: q.Get("target"), Source: q.Get("source"), Cursor: q.Get("cursor"), Anchor: q.Get("anchor"), Since: since, Until: until, Limit: limit, PathIDs: strings.FieldsFunc(q.Get("path_ids"), func(r rune) bool { return r == ',' }), FlowIDs: strings.FieldsFunc(q.Get("flow_ids"), func(r rune) bool { return r == ',' })}
}

func (c *Controller) Serve(ctx context.Context, address string, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return errors.New("local control must listen on a loopback IP; enable authenticated remote access separately")
	}
	lock, err := lockInstance(filepath.Join(c.directory, "instance.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	c.mu.Lock()
	c.address = listener.Addr().String()
	c.mu.Unlock()
	server := &http.Server{Handler: c.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
	stop := context.AfterFunc(ctx, func() { c.cancel() })
	defer stop()
	go func() {
		<-c.ctx.Done()
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(stopCtx)
	}()
	if ready != nil {
		access, err := c.LocalAccessURL()
		if err != nil {
			return err
		}
		ready(access)
	}
	monitorCtx, stopMonitor := context.WithCancel(c.ctx)
	defer stopMonitor()
	go c.monitorOutbounds(monitorCtx, outboundHealthTTL)
	go c.mirrorConnectionHealth(monitorCtx)
	err = server.Serve(listener)
	closeErr := c.Close()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return errors.Join(err, closeErr)
}

func (c *Controller) simulate(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Target   string `json:"target"`
		Protocol string `json:"protocol"`
		Port     uint16 `json:"port"`
	}
	if err := readJSON(w, r, &request); err != nil {
		apiError(w, 400, "request", err.Error())
		return
	}
	c.mu.Lock()
	doc := cloneDocument(c.doc)
	c.mu.Unlock()
	repository, err := geoip.OpenRepository(filepath.Join(c.directory, "geoip"))
	if err != nil {
		apiError(w, 400, "geoip", "Saved GeoIP data needs repair before simulating rules")
		return
	}
	decision, err := kone.ExplainRoutingWithGeoIP(doc.Config, repository.Current(), request.Target, request.Protocol, request.Port)
	if err != nil && decision.Outbound == "" {
		apiError(w, 400, "decision", safeMessage(err, doc.Config))
		return
	}
	decision.ConfigVersion = doc.Version
	writeJSON(w, 200, decision)
}

func (c *Controller) exactRule(w http.ResponseWriter, r *http.Request) {
	var request struct {
		BaseVersion      uint64 `json:"base_version"`
		Target           string `json:"target"`
		Outbound         string `json:"outbound"`
		Protocol         string `json:"protocol"`
		Port             uint16 `json:"port"`
		TemporarySeconds int64  `json:"temporary_seconds,omitempty"`
	}
	if err := readJSON(w, r, &request); err != nil {
		apiError(w, 400, "request", err.Error())
		return
	}
	if request.Target == "" || len(request.Target) > 253 || strings.ContainsAny(request.Target, " /\\\x00\r\n\t") {
		apiError(w, 400, "target", "Use an exact hostname or IP")
		return
	}
	c.mu.Lock()
	doc := cloneDocument(c.doc)
	c.mu.Unlock()
	rule := kone.RuleConfig{ID: randomID("rule"), Source: "one-click", Schema: "DOMAIN", Pattern: strings.ToLower(strings.TrimSuffix(request.Target, ".")), Outbound: request.Outbound, Protocol: request.Protocol}
	if address, err := netip.ParseAddr(request.Target); err == nil {
		if !address.Is4() {
			if doc.Config.Core.IPv6Network == "" || !kone.SupportsIPv6Capture() {
				apiError(w, 400, "unsupported", "Configure IPv6 capture on a supported platform before adding an IPv6 rule")
				return
			}
			rule.Schema = "IP-CIDR6"
			rule.Pattern = address.String() + "/128"
		} else {
			rule.Schema = "IP-CIDR"
			rule.Pattern = address.String() + "/32"
		}
	} else if _, valid := dns.IsDomainName(dns.Fqdn(rule.Pattern)); !valid || rule.Pattern == "" || strings.ContainsAny(rule.Pattern, ":?#@*") {
		apiError(w, 400, "target", "Use an exact DNS hostname or IP address")
		return
	}
	if request.TemporarySeconds != 0 {
		if rule.Schema != "DOMAIN" || request.TemporarySeconds < 60 || request.TemporarySeconds > 86400 {
			apiError(w, 400, "temporary_rule", "Temporary rules require a domain and a duration from 60 to 86400 seconds")
			return
		}
		rule.ExpiresAt = c.now().Add(time.Duration(request.TemporarySeconds) * time.Second).UTC().Format(time.RFC3339)
	}
	if request.Port != 0 {
		rule.Ports = []uint16{request.Port}
	}
	for _, existing := range doc.Config.Rule {
		if existing.Schema == rule.Schema && strings.EqualFold(existing.Pattern, rule.Pattern) && existing.Protocol == rule.Protocol && slices.Equal(existing.Ports, rule.Ports) {
			apiError(w, 409, "duplicate_rule", "An exact rule already exists; edit it instead")
			return
		}
	}
	doc.Config.Rule = append([]kone.RuleConfig{rule}, doc.Config.Rule...)
	data, _ := doc.Config.RedactedTOML()
	var config map[string]any
	_ = toml.Unmarshal(data, &config)
	value, err := c.Save(SaveRequest{BaseVersion: request.BaseVersion, Config: config, Inbound: doc.Inbound})
	if err != nil {
		apiError(w, 409, "save", safeMessage(err, doc.Config))
		return
	}
	writeJSON(w, 200, map[string]any{"saved": value, "applied": false, "rule_id": rule.ID, "verification": "Apply explicitly, then verify a new connection"})
}
