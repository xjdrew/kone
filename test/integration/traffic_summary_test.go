package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xjdrew/kone/pkg/control"
	"github.com/xjdrew/kone/pkg/kone"
)

type summaryEngine struct {
	*isolatedEngine
	observer *kone.TrafficObserver
}

func (e *summaryEngine) SetTrafficObserver(observer *kone.TrafficObserver) error {
	e.observer = observer
	return nil
}

func TestManagementTrafficSummaryAndLiveProxyConnections(t *testing.T) {
	// Real control lifecycle and HTTP with synthetic flow admission: no TUN,
	// host DNS or external network is touched by the capture engine.
	var engine *summaryEngine
	c, err := control.New(control.Options{
		Directory: t.TempDir(),
		Factory: func(*kone.KoneConfig) (control.Engine, error) {
			engine = &summaryEngine{isolatedEngine: &isolatedEngine{ready: make(chan struct{}), stop: make(chan struct{})}}
			return engine, nil
		},
		Preflight:                func(context.Context, *kone.KoneConfig) kone.PreflightReport { return kone.PreflightReport{Ready: true} },
		InspectSystemDNSRecovery: func(context.Context) ([]kone.SystemDNSRecoveryEntry, error) { return nil, nil },
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	server := httptest.NewServer(c.Handler())
	defer server.Close()
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := server.Client()
	client.Jar = jar
	response, err := client.Post(server.URL+"/api/v1/session", "application/json", strings.NewReader(`{}`))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&session))
	response.Body.Close()
	get := func(path string, destination any) {
		result, e := client.Get(server.URL + "/api/v1/" + path)
		require.NoError(t, e)
		defer result.Body.Close()
		require.Equal(t, http.StatusOK, result.StatusCode)
		require.NoError(t, json.NewDecoder(result.Body).Decode(destination))
	}
	require.NoError(t, c.Start(t.Context()))
	proxy := engine.observer.Begin(kone.FlowRecord{Protocol: "tcp", Target: "proxy.example:443"})
	proxy.Decision(kone.RoutingDecision{Outbound: "office"}, "office", "", true)
	proxy.AddUpload(20, 0)
	direct := engine.observer.Begin(kone.FlowRecord{Protocol: "udp", Target: "fallback.example:53"})
	direct.Decision(kone.RoutingDecision{Outbound: "office"}, "direct", "", true)
	direct.AddUpload(10, 1)
	var snapshot kone.TrafficSnapshot
	get("flows?status=active-proxy&limit=20", &snapshot)
	require.Equal(t, 1, snapshot.Total)
	require.Equal(t, proxy.ID(), snapshot.Records[0].ID)
	require.Equal(t, uint64(1), snapshot.ProxyActive)
	require.Equal(t, []kone.OutboundTraffic{{Name: "direct", Upload: 10}, {Name: "office", Upload: 20}}, snapshot.Outbounds)
	var state struct {
		Totals kone.TrafficTotals `json:"totals"`
	}
	get("state", &state)
	require.Equal(t, uint64(2), state.Totals.Active)
	require.Equal(t, uint64(30), state.Totals.Upload)
	proxy.Finish(nil, false)
	direct.Finish(nil, false)
	clear, err := http.NewRequest("POST", server.URL+"/api/v1/privacy/clear", strings.NewReader(`{}`))
	require.NoError(t, err)
	clear.Header.Set("X-CSRF-Token", session.CSRF)
	result, err := client.Do(clear)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, result.StatusCode)
	result.Body.Close()
	require.NoError(t, c.Pause(t.Context()))
	var paused kone.TrafficSnapshot
	get("flows", &paused)
	require.Empty(t, paused.Records)
	require.Equal(t, snapshot.Outbounds, paused.Outbounds)
	require.Equal(t, uint64(30), paused.Totals.Upload)
	require.Zero(t, paused.ProxyActive)
	require.NoError(t, c.Start(t.Context()))
	var restarted kone.TrafficSnapshot
	get("flows", &restarted)
	require.NotEqual(t, snapshot.SessionID, restarted.SessionID)
	require.Zero(t, restarted.Totals.Upload)
	require.Empty(t, restarted.Outbounds)
}
