package reconcile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/secops/agbom-gate/internal/bom"
	"github.com/secops/agbom-gate/internal/telemetry"
)

func TestReconcileSurfaceAwarePromptsAndResourcesAndFormats(t *testing.T) {
	declared := &bom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []bom.Component{
			{
				Type: "service",
				Name: "secops-mcp",
				Properties: []bom.Property{
					{Name: bom.PropToolsListSHA256, Value: "1111111111111111"},
					{Name: bom.PropPromptsListSHA256, Value: "2222222222222222"},
					{Name: bom.PropResourcesListSHA256, Value: "3333333333333333"},
					{Name: bom.PropAllowedTools, Value: "get_ticket"},
				},
			},
		},
	}

	// Clean snapshots across tools, prompts, and resources (both NDJSON & OTLP) must NOT trigger false-positive drift.
	otlpClean, err := telemetry.BuildOTLPPayload("agbom-gate", telemetry.ACSEvent{
		EventType:    "agbom/snapshot",
		Severity:     "INFO",
		ServerName:   "secops-mcp",
		Surface:      "resources",
		ObservedHash: "3333333333333333",
	})
	if err != nil {
		t.Fatalf("BuildOTLPPayload: %v", err)
	}
	cleanRaw := strings.Join([]string{
		`{"event_type":"agbom/snapshot","server_name":"secops-mcp","surface":"tools","observed_hash":"1111111111111111"}`,
		`{"event_type":"agbom/snapshot","server_name":"secops-mcp","surface":"prompts","observed_hash":"2222222222222222"}`,
		string(otlpClean),
	}, "\n")
	cleanObs, err := ParseTelemetry([]byte(cleanRaw))
	if err != nil {
		t.Fatalf("ParseTelemetry clean: %v", err)
	}
	cleanRes := Reconcile(declared, cleanObs)
	if cleanRes.ExitCode != 0 {
		t.Fatalf("expected clean surface-aware reconciliation exit 0, got %d:\n%s", cleanRes.ExitCode, cleanRes.Markdown)
	}

	// Drifted prompts hash must be reported specifically as prompts_list_sha256 drift.
	driftObs, err := ParseTelemetry([]byte(`{"event_type":"agbom/snapshot","server_name":"secops-mcp","surface":"prompts","observed_hash":"9999999999999999"}` + "\n"))
	if err != nil {
		t.Fatalf("ParseTelemetry drift: %v", err)
	}
	driftRes := Reconcile(declared, driftObs)
	if driftRes.ExitCode != 2 || !strings.Contains(driftRes.Markdown, "prompts_list_sha256") {
		t.Fatalf("expected prompts_list_sha256 drift, got exit=%d:\n%s", driftRes.ExitCode, driftRes.Markdown)
	}

	// Verify JSON & SARIF output renderers.
	jsonBytes, err := driftRes.JSON()
	if err != nil {
		t.Fatalf("driftRes.JSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil || parsed["status"] != "DRIFT_DETECTED" {
		t.Fatalf("unexpected reconcile JSON: %s (%v)", string(jsonBytes), err)
	}
	sarifBytes, err := driftRes.SARIF("agbom.json")
	if err != nil {
		t.Fatalf("driftRes.SARIF: %v", err)
	}
	if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) || !strings.Contains(string(sarifBytes), "RUNTIME_HASH_DRIFT") {
		t.Fatalf("unexpected reconcile SARIF: %s", string(sarifBytes))
	}

	// Nil BOM input must not panic.
	if nilRes := Reconcile(nil, nil); nilRes.ExitCode != 0 {
		t.Fatalf("expected Reconcile(nil, nil) exit 0, got %d", nilRes.ExitCode)
	}
}
