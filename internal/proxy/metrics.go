package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// ServerMetrics holds atomic point-in-time counters and state for one guarded MCP server.
type ServerMetrics struct {
	ServerName              string `json:"server_name"`
	State                   State  `json:"state"`
	CallsAllowed            uint64 `json:"calls_allowed"`
	CallsBlockedNotAllowed  uint64 `json:"calls_blocked_not_allowed"`
	CallsBlockedStepUp      uint64 `json:"calls_blocked_step_up"`
	CallsBlockedSchema      uint64 `json:"calls_blocked_schema"`
	CallsBlockedQuarantined uint64 `json:"calls_blocked_quarantined"`
	CallsBlockedUnverified  uint64 `json:"calls_blocked_unverified"`
	StepUpApproved          uint64 `json:"step_up_approved"`
	Quarantines             uint64 `json:"quarantines"`
}

// WritePrometheusMetrics renders Prometheus text exposition format (0.0.4) with zero external dependencies.
func WritePrometheusMetrics(w io.Writer, snapshots []ServerMetrics) {
	sorted := append([]ServerMetrics(nil), snapshots...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ServerName < sorted[j].ServerName
	})

	_, _ = fmt.Fprintln(w, "# HELP agbom_server_state Current quarantine state machine status (1 for active state).")
	_, _ = fmt.Fprintln(w, "# TYPE agbom_server_state gauge")
	states := []State{StateUnverified, StateVerifying, StateActive, StateQuarantined}
	for _, m := range sorted {
		lbl := escapePromLabel(m.ServerName)
		for _, st := range states {
			v := 0
			if m.State == st {
				v = 1
			}
			_, _ = fmt.Fprintf(w, "agbom_server_state{server=\"%s\",state=\"%s\"} %d\n", lbl, escapePromLabel(string(st)), v)
		}
	}

	_, _ = fmt.Fprintln(w, "# HELP agbom_tool_calls_allowed_total Total tools/call requests authorized by the signed AgBOM.")
	_, _ = fmt.Fprintln(w, "# TYPE agbom_tool_calls_allowed_total counter")
	for _, m := range sorted {
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_allowed_total{server=\"%s\"} %d\n", escapePromLabel(m.ServerName), m.CallsAllowed)
	}

	_, _ = fmt.Fprintln(w, "# HELP agbom_tool_calls_blocked_total Total tools/call requests blocked by agbom-gate.")
	_, _ = fmt.Fprintln(w, "# TYPE agbom_tool_calls_blocked_total counter")
	for _, m := range sorted {
		lbl := escapePromLabel(m.ServerName)
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_blocked_total{server=\"%s\",reason=\"not_allowed\"} %d\n", lbl, m.CallsBlockedNotAllowed)
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_blocked_total{server=\"%s\",reason=\"step_up_denied\"} %d\n", lbl, m.CallsBlockedStepUp)
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_blocked_total{server=\"%s\",reason=\"schema_violation\"} %d\n", lbl, m.CallsBlockedSchema)
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_blocked_total{server=\"%s\",reason=\"quarantined\"} %d\n", lbl, m.CallsBlockedQuarantined)
		_, _ = fmt.Fprintf(w, "agbom_tool_calls_blocked_total{server=\"%s\",reason=\"unverified\"} %d\n", lbl, m.CallsBlockedUnverified)
	}

	_, _ = fmt.Fprintln(w, "# HELP agbom_step_up_approved_total Total step-up gated tools/call requests approved by HITL webhook.")
	_, _ = fmt.Fprintln(w, "# TYPE agbom_step_up_approved_total counter")
	for _, m := range sorted {
		_, _ = fmt.Fprintf(w, "agbom_step_up_approved_total{server=\"%s\"} %d\n", escapePromLabel(m.ServerName), m.StepUpApproved)
	}

	_, _ = fmt.Fprintln(w, "# HELP agbom_quarantines_total Total fail-closed quarantine transitions triggered by hash or protocol drift.")
	_, _ = fmt.Fprintln(w, "# TYPE agbom_quarantines_total counter")
	for _, m := range sorted {
		_, _ = fmt.Fprintf(w, "agbom_quarantines_total{server=\"%s\"} %d\n", escapePromLabel(m.ServerName), m.Quarantines)
	}
}

func escapePromLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s)
}

func serveHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}
}

func serveReadyz(w http.ResponseWriter, r *http.Request, snapshots []ServerMetrics) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	servers := make(map[string]State, len(snapshots))
	anyHealthy := false
	for _, s := range snapshots {
		servers[s.ServerName] = s.State
		if s.State != StateQuarantined {
			anyHealthy = true
		}
	}
	status := "ready"
	code := http.StatusOK
	if len(snapshots) > 0 && !anyHealthy {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if r.Method == http.MethodGet {
		b, _ := json.Marshal(map[string]any{
			"status":  status,
			"servers": servers,
		})
		_, _ = w.Write(append(b, '\n'))
	}
}

func serveMetrics(w http.ResponseWriter, r *http.Request, snapshots []ServerMetrics) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		WritePrometheusMetrics(w, snapshots)
	}
}

// Handler returns an http.Handler for single-server HTTP proxy mode that exposes
// /healthz, /readyz, and /metrics alongside the MCP Streamable HTTP endpoint (/mcp and /).
func (p *HTTPQuarantineProxy) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", serveHealthz)
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		serveReadyz(w, r, []ServerMetrics{p.MetricsSnapshot()})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		serveMetrics(w, r, []ServerMetrics{p.MetricsSnapshot()})
	})
	mux.Handle("/mcp", p)
	mux.Handle("/", p)
	return mux
}

// MetricsSnapshot returns the current metrics snapshot for this HTTP proxy.
func (p *HTTPQuarantineProxy) MetricsSnapshot() ServerMetrics {
	return p.core.MetricsSnapshot()
}
