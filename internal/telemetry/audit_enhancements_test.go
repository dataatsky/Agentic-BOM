package telemetry

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestOTLPExporterEnvHeadersAndSurfaceAttribute(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer%20secret-tok,x-tenant=secops")

	parsed := ParseOTLPHeaders("Authorization=Bearer%20secret-tok, x-tenant=secops, badpair")
	if parsed["Authorization"] != "Bearer secret-tok" || parsed["x-tenant"] != "secops" {
		t.Fatalf("unexpected parsed OTLP headers: %+v", parsed)
	}

	var mu sync.Mutex
	var gotAuth, gotTenant, gotBody string
	client := &http.Client{
		Transport: otlpRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			mu.Lock()
			gotAuth = req.Header.Get("Authorization")
			gotTenant = req.Header.Get("x-tenant")
			gotBody = string(raw)
			mu.Unlock()
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("{}")),
			}, nil
		}),
	}

	exp := NewOTLPExporterWithClient("http://collector.internal:4318", "agbom-gate", client)
	exp.ExportEvent(ACSEvent{
		EventType:  "agbom/snapshot",
		Severity:   "INFO",
		ServerName: "jira-mcp",
		Surface:    "prompts",
	})
	_ = exp.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer secret-tok" || gotTenant != "secops" {
		t.Fatalf("expected OTLP env headers to be sent, got auth=%q tenant=%q", gotAuth, gotTenant)
	}
	if !strings.Contains(gotBody, `"agbom.surface"`) || !strings.Contains(gotBody, `"prompts"`) {
		t.Fatalf("expected agbom.surface=prompts in OTLP payload, got: %s", gotBody)
	}
}

type otlpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f otlpRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
