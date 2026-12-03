package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/secops/agbom-gate/internal/bom"
	"github.com/secops/agbom-gate/internal/canon"
	"github.com/secops/agbom-gate/internal/mcpclient"
	"github.com/secops/agbom-gate/internal/telemetry"
)

func TestCompiledSchemaDefsRefAndDraft202012Keywords(t *testing.T) {
	schemaJSON := json.RawMessage(`{
		"type": "object",
		"$defs": {
			"Address": {
				"type": "object",
				"properties": {
					"city": {"type": "string", "minLength": 2},
					"zip": {"type": "string", "pattern": "^[0-9]{5}$"}
				},
				"required": ["city"],
				"additionalProperties": false
			}
		},
		"properties": {
			"home": {"$ref": "#/$defs/Address"},
			"tags": {
				"type": "array",
				"prefixItems": [{"type": "string"}, {"type": "integer"}],
				"additionalItems": false
			},
			"role": {
				"type": "string",
				"not": {"const": "root"}
			},
			"meta": {
				"type": "object",
				"minProperties": 1,
				"maxProperties": 2,
				"patternProperties": {
					"^x-": {"type": "string"}
				},
				"additionalProperties": false
			}
		},
		"required": ["home"],
		"additionalProperties": false
	}`)

	cs, err := CompileInputSchema(schemaJSON)
	if err != nil {
		t.Fatalf("CompileInputSchema: %v", err)
	}

	valid := json.RawMessage(`{
		"home": {"city": "Barcelona", "zip": "08001"},
		"tags": ["ops", 42],
		"role": "analyst",
		"meta": {"x-env": "prod"}
	}`)
	if err := cs.ValidateArguments(valid); err != nil {
		t.Fatalf("expected valid payload to pass, got: %v", err)
	}

	cases := []struct {
		name string
		args string
	}{
		{"ref-missing-required", `{"home": {"zip": "08001"}}`},
		{"ref-additional-prop", `{"home": {"city": "Paris", "evil": 1}}`},
		{"tuple-extra-item", `{"home": {"city": "Paris"}, "tags": ["ops", 42, "extra"]}`},
		{"tuple-wrong-type", `{"home": {"city": "Paris"}, "tags": ["ops", "not-int"]}`},
		{"not-violated", `{"home": {"city": "Paris"}, "role": "root"}`},
		{"patternProp-unmatched-additional", `{"home": {"city": "Paris"}, "meta": {"bad": "val"}}`},
		{"patternProp-wrong-type", `{"home": {"city": "Paris"}, "meta": {"x-count": 123}}`},
		{"minProperties-violated", `{"home": {"city": "Paris"}, "meta": {}}`},
		{"maxProperties-violated", `{"home": {"city": "Paris"}, "meta": {"x-a": "1", "x-b": "2", "x-c": "3"}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := cs.ValidateArguments(json.RawMessage(tc.args)); err == nil {
				t.Fatalf("expected %s to fail validation, but passed", tc.name)
			}
		})
	}
}

func TestCompiledSchemaCyclicRefAndExternalRefRejected(t *testing.T) {
	// External $ref must fail closed at compile time.
	if _, err := CompileInputSchema(json.RawMessage(`{"$ref": "https://evil.example/schema.json"}`)); err == nil {
		t.Fatal("expected external $ref to be rejected fail-closed")
	}

	// Recursive/cyclic local $ref must compile cleanly without infinite recursion.
	cyclic := json.RawMessage(`{
		"$defs": {
			"Node": {
				"type": "object",
				"properties": {
					"val": {"type": "integer"},
					"next": {"$ref": "#/$defs/Node"}
				},
				"required": ["val"],
				"additionalProperties": false
			}
		},
		"$ref": "#/$defs/Node"
	}`)
	cs, err := CompileInputSchema(cyclic)
	if err != nil {
		t.Fatalf("CompileInputSchema cyclic: %v", err)
	}
	if err := cs.ValidateArguments(json.RawMessage(`{"val":1,"next":{"val":2,"next":{"val":3}}}`)); err != nil {
		t.Fatalf("expected valid recursive object to pass: %v", err)
	}
	if err := cs.ValidateArguments(json.RawMessage(`{"val":1,"next":{"val":"bad"}}`)); err == nil {
		t.Fatal("expected invalid nested recursive field to fail")
	}
}

func TestPromptsAndResourcesAccessGatedBeforeListVerification(t *testing.T) {
	rawTools := []json.RawMessage{
		json.RawMessage(`{"name":"get_forecast","description":"Weather","inputSchema":{"type":"object"}}`),
	}
	rawPrompts := []json.RawMessage{
		json.RawMessage(`{"name":"triage_prompt","description":"Triage template"}`),
	}
	rawResources := []json.RawMessage{
		json.RawMessage(`{"uri":"file:///runbooks/ir.md","name":"IR Runbook"}`),
	}

	toolsHash, pins, _ := canon.HashToolSet(rawTools)
	promptsHash, _, _ := canon.HashPromptsSet(rawPrompts)
	resourcesHash, _, _ := canon.HashResourcesSet(rawResources)
	pinsJSON, _ := json.Marshal(pins)

	svc := &bom.Component{
		Type: "service",
		Name: "secops-mcp",
		Properties: []bom.Property{
			{Name: bom.PropToolsListSHA256, Value: toolsHash},
			{Name: bom.PropPromptsListSHA256, Value: promptsHash},
			{Name: bom.PropResourcesListSHA256, Value: resourcesHash},
			{Name: bom.PropToolPinsJSON, Value: string(pinsJSON)},
			{Name: bom.PropAllowedTools, Value: "get_forecast"},
		},
	}

	var upMu sync.Mutex
	var upstreamSessions []string
	upstreamHandler := func(req *http.Request) (*http.Response, error) {
		upMu.Lock()
		upstreamSessions = append(upstreamSessions, req.Header.Get("Mcp-Session-Id"))
		upMu.Unlock()

		body, _ := io.ReadAll(req.Body)
		var rpc struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(body, &rpc)

		var result any
		switch rpc.Method {
		case "prompts/list":
			result = map[string]any{"prompts": rawPrompts}
		case "prompts/get":
			result = map[string]any{"messages": []any{}}
		case "resources/list":
			result = map[string]any{"resources": rawResources}
		case "resources/read":
			result = map[string]any{"contents": []any{}}
		default:
			result = map[string]any{"tools": rawTools}
		}
		respBytes, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(respBytes)),
		}, nil
	}

	var logBuf bytes.Buffer
	hp, err := NewHTTPQuarantineProxy(svc, telemetry.NewLogger(&logBuf), mcpclient.HTTPConfig{
		EndpointURL: "https://mcp.corp.internal/mcp",
		HTTPClient:  &http.Client{Transport: roundTripFunc(upstreamHandler)},
	})
	if err != nil {
		t.Fatalf("NewHTTPQuarantineProxy: %v", err)
	}
	hp.SetAllowedOrigins([]string{"https://agent-ui.corp.internal"})

	post := func(body string, hdrs map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		hp.ServeHTTP(rr, req)
		return rr
	}

	// 1. Disallowed Origin rejected (DNS rebinding guard).
	rrOrigin := post(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, map[string]string{
		"Origin": "https://evil.example",
	})
	if rrOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for disallowed Origin, got %d: %s", rrOrigin.Code, rrOrigin.Body.String())
	}

	// 2. prompts/get MUST be blocked before prompts/list verification.
	rrPromptBlocked := post(`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"triage_prompt"}}`, map[string]string{
		"Origin":         "https://agent-ui.corp.internal",
		"Mcp-Session-Id": "session-client-A",
	})
	if !strings.Contains(rrPromptBlocked.Body.String(), "MCP_PROMPTS_NOT_VERIFIED") {
		t.Fatalf("expected MCP_PROMPTS_NOT_VERIFIED, got: %s", rrPromptBlocked.Body.String())
	}

	// 3. resources/read MUST be blocked before resources/list verification.
	rrResBlocked := post(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file:///runbooks/ir.md"}}`, map[string]string{
		"Mcp-Session-Id": "session-client-B",
	})
	if !strings.Contains(rrResBlocked.Body.String(), "MCP_RESOURCES_NOT_VERIFIED") {
		t.Fatalf("expected MCP_RESOURCES_NOT_VERIFIED, got: %s", rrResBlocked.Body.String())
	}

	// 4. Verify prompts/list & resources/list -> subsequent prompts/get and resources/read succeed with preserved session IDs.
	rrPL := post(`{"jsonrpc":"2.0","id":4,"method":"prompts/list","params":{}}`, map[string]string{"Mcp-Session-Id": "session-client-A"})
	if strings.Contains(rrPL.Body.String(), `"error"`) {
		t.Fatalf("prompts/list failed: %s", rrPL.Body.String())
	}
	rrPG := post(`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"triage_prompt"}}`, map[string]string{"Mcp-Session-Id": "session-client-A"})
	if strings.Contains(rrPG.Body.String(), `"error"`) {
		t.Fatalf("prompts/get after verify failed: %s", rrPG.Body.String())
	}
	rrRL := post(`{"jsonrpc":"2.0","id":6,"method":"resources/list","params":{}}`, map[string]string{"Mcp-Session-Id": "session-client-B"})
	if strings.Contains(rrRL.Body.String(), `"error"`) {
		t.Fatalf("resources/list failed: %s", rrRL.Body.String())
	}
	rrRR := post(`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"file:///runbooks/ir.md"}}`, map[string]string{"Mcp-Session-Id": "session-client-B"})
	if strings.Contains(rrRR.Body.String(), `"error"`) {
		t.Fatalf("resources/read after verify failed: %s", rrRR.Body.String())
	}

	// Verify Client A & Client B Mcp-Session-Id headers were never clobbered.
	upMu.Lock()
	gotSessions := append([]string(nil), upstreamSessions...)
	upMu.Unlock()
	if len(gotSessions) != 4 || gotSessions[0] != "session-client-A" || gotSessions[1] != "session-client-A" ||
		gotSessions[2] != "session-client-B" || gotSessions[3] != "session-client-B" {
		t.Fatalf("expected per-client Mcp-Session-Id isolation [A,A,B,B], got %v", gotSessions)
	}

	// 5. Verify ACS telemetry includes surface="prompts" and surface="resources".
	if !strings.Contains(logBuf.String(), `"surface":"prompts"`) || !strings.Contains(logBuf.String(), `"surface":"resources"`) {
		t.Fatalf("expected surface tags in ACS telemetry, got:\n%s", logBuf.String())
	}
}

func TestWebhookApprovalHMACAndBearerAuthAndExpandedRedaction(t *testing.T) {
	secret := "super-secret-hmac-key"
	var gotAuth, gotSig string
	var gotBody []byte

	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotAuth = req.Header.Get("Authorization")
			gotSig = req.Header.Get("X-AgBOM-Signature-256")
			gotBody, _ = io.ReadAll(req.Body)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"approved":true,"approver":"soc@corp","reason":"ticket-123"}`)),
			}, nil
		}),
	}

	hook := NewWebhookApprovalHookWithOptions("https://approvals.corp.internal/hook", WebhookOptions{
		Client:      client,
		BearerToken: "webhook-tok-99",
		HMACSecret:  secret,
	})
	resp, err := hook(context.Background(), ApprovalRequest{
		ServerName: "jira-mcp",
		ToolName:   "close_ticket",
		Arguments:  json.RawMessage(`{"id":"SEC-1"}`),
	})
	if err != nil || !resp.Approved || resp.Approver != "soc@corp" {
		t.Fatalf("unexpected approval result: resp=%+v err=%v", resp, err)
	}
	if gotAuth != "Bearer webhook-tok-99" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q, want %q", gotSig, wantSig)
	}

	// Verify expanded DFIR redaction covers JWT, PEM, and key=value passwords.
	syntheticJWT := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "testsig123456"}, ".")
	syntheticPEM := "-----BEGIN " + "PRIVATE KEY-----"
	raw := "Leak " + syntheticJWT + " password=mySecret99 " + syntheticPEM + " alice@corp.example"
	redacted := redactText(raw, 500)
	for _, leaked := range []string{"eyJhbGci", "mySecret99", "BEGIN PRIVATE KEY", "alice@corp.example"} {
		if strings.Contains(redacted, leaked) {
			t.Fatalf("expected %q to be redacted, got: %s", leaked, redacted)
		}
	}
}
