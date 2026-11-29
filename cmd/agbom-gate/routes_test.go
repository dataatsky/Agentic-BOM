package main

import (
	"path/filepath"
	"testing"

	"github.com/secops/agbom-gate/internal/mcpclient"
)

func TestLoadGatewayRoutesFromExampleFile(t *testing.T) {
	t.Setenv("JIRA_MCP_OBO_TOKEN", "obo-jira-secret")

	examplePath := filepath.Join("..", "..", "examples", "routes.json")
	routes, err := loadGatewayRoutes("", examplePath, mcpclient.HTTPConfig{
		TLSCAPath: "/etc/agbom/certs/default-ca.crt",
	})
	if err != nil {
		t.Fatalf("loadGatewayRoutes(examples/routes.json): %v", err)
	}
	if len(routes) != 3 {
		t.Fatalf("expected 3 routes from examples/routes.json, got %d", len(routes))
	}

	jira, ok := routes["jira-mcp"]
	if !ok {
		t.Fatalf("expected jira-mcp route")
	}
	if jira.EndpointURL != "https://jira-mcp.corp.internal/mcp" {
		t.Fatalf("unexpected jira endpoint: %q", jira.EndpointURL)
	}
	if jira.OBOToken != "obo-jira-secret" {
		t.Fatalf("expected env OBO token to resolve, got %q", jira.OBOToken)
	}
	if jira.TLSCertPath != "/etc/agbom/certs/client.crt" {
		t.Fatalf("expected per-route tls_cert override, got %q", jira.TLSCertPath)
	}

	weather, ok := routes["weather-mcp"]
	if !ok {
		t.Fatalf("expected weather-mcp route")
	}
	if weather.TLSCAPath != "/etc/agbom/certs/default-ca.crt" {
		t.Fatalf("expected weather-mcp to inherit default TLSCAPath, got %q", weather.TLSCAPath)
	}
}
