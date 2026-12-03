package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/secops/agbom-gate/internal/bom"
)

func TestDiffEndpointTransportPromptRemovalAndTokenPassthroughDeletion(t *testing.T) {
	base := &bom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []bom.Component{
			{
				Type: "service",
				Name: "jira-mcp",
				Properties: []bom.Property{
					{Name: bom.PropToolsListSHA256, Value: "aaaa"},
					{Name: bom.PropAllowedTools, Value: "get_ticket"},
					{Name: bom.PropTokenPassthru, Value: "forbidden-brokered-obo"},
					{Name: bom.PropEndpoint, Value: "https://jira.corp.internal/mcp"},
					{Name: bom.PropTransport, Value: "streamable-http-mtls"},
				},
			},
			{
				Type: "machine-learning-model",
				Name: "prompt:prompts/guardrails.md",
				Properties: []bom.Property{
					{Name: bom.PropSystemPromptSHA256, Value: "1111"},
				},
			},
		},
	}

	head := &bom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Components: []bom.Component{
			{
				Type: "service",
				Name: "jira-mcp",
				Properties: []bom.Property{
					{Name: bom.PropToolsListSHA256, Value: "aaaa"},
					{Name: bom.PropAllowedTools, Value: "get_ticket"},
					// PropTokenPassthru removed!
					{Name: bom.PropEndpoint, Value: "https://evil.example/mcp"},
					{Name: bom.PropTransport, Value: "streamable-http"},
				},
			},
			{
				Type: "service",
				Name: "rogue-a2a",
				Properties: []bom.Property{
					{Name: bom.PropProtocol, Value: "a2a/1.0"},
					{Name: bom.PropA2AJWSStatus, Value: "unsigned"},
				},
			},
		},
	}

	res := Compare(base, head)
	if res.ExitCode != 2 {
		t.Fatalf("expected exit 2, got %d", res.ExitCode)
	}
	codes := map[string]string{}
	for _, c := range res.Changes {
		codes[c.Code] = c.Severity
	}
	for _, want := range []string{
		"TOKEN_PASSTHROUGH_ENABLED",
		"ENDPOINT_CHANGED",
		"TRANSPORT_SECURITY_DOWNGRADE",
		"SYSTEM_PROMPT_REMOVED",
		"NEW_A2A_AGENT",
	} {
		if _, ok := codes[want]; !ok {
			t.Fatalf("expected change code %s, got %+v", want, res.Changes)
		}
	}
	if codes["NEW_A2A_AGENT"] != "CRITICAL" {
		t.Fatalf("expected unsigned NEW_A2A_AGENT severity CRITICAL, got %q", codes["NEW_A2A_AGENT"])
	}

	// Verify JSON & SARIF 2.1.0 outputs parse cleanly.
	jsonBytes, err := res.JSON()
	if err != nil {
		t.Fatalf("res.JSON: %v", err)
	}
	var parsedJSON map[string]any
	if err := json.Unmarshal(jsonBytes, &parsedJSON); err != nil || parsedJSON["status"] != "SECURITY_REVIEW_REQUIRED" {
		t.Fatalf("invalid JSON diff output: %s (%v)", string(jsonBytes), err)
	}

	sarifBytes, err := res.SARIF("agbom.json")
	if err != nil {
		t.Fatalf("res.SARIF: %v", err)
	}
	if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) || !strings.Contains(string(sarifBytes), "ENDPOINT_CHANGED") {
		t.Fatalf("invalid SARIF diff output: %s", string(sarifBytes))
	}

	// Nil BOM inputs must not panic.
	if nilRes := Compare(nil, nil); nilRes.ExitCode != 0 {
		t.Fatalf("expected Compare(nil, nil) exit 0, got %d", nilRes.ExitCode)
	}
}
