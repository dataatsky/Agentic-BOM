package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/secops/agbom-gate/internal/bom"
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

func TestBuildHardenedHTTPServerInboundTLSAndExternalSignCmd(t *testing.T) {
	dir := t.TempDir()

	// Generate self-signed server cert + client CA for inbound TLS/mTLS test.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agbom-gateway.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600)

	// Missing key must fail closed.
	if _, _, err := buildHardenedHTTPServer(":8443", http.NotFoundHandler(), certPath, "", ""); err == nil {
		t.Fatal("expected error when --server-tls-key is missing")
	}

	// Valid inbound HTTPS + client CA enables TLS 1.2+ mTLS.
	srv, useTLS, err := buildHardenedHTTPServer(":8443", http.NotFoundHandler(), certPath, keyPath, certPath)
	if err != nil {
		t.Fatalf("buildHardenedHTTPServer: %v", err)
	}
	if !useTLS || srv.TLSConfig == nil {
		t.Fatal("expected TLSConfig to be enabled")
	}
	if srv.TLSConfig.MinVersion != tls.VersionTLS12 || srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected TLS 1.2+ with RequireAndVerifyClientCert, got min=%x auth=%v", srv.TLSConfig.MinVersion, srv.TLSConfig.ClientAuth)
	}

	// Test --sign-cmd external KMS/Sigstore hook round-trip with Ed25519 signature.
	pub, edPriv, err := bom.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`)
	expectedEnv, err := bom.SignPayload(bom.PayloadTypeCycloneDX, payload, edPriv)
	if err != nil {
		t.Fatalf("SignPayload: %v", err)
	}
	sigB64 := expectedEnv.Signatures[0].Sig

	// External signer script verifies it receives PAE on stdin and prints base64 signature to stdout.
	helperScript := filepath.Join(dir, "kms-sign.sh")
	scriptBody := "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '" + sigB64 + "'\n"
	if err := os.WriteFile(helperScript, []byte(scriptBody), 0700); err != nil {
		t.Fatalf("write helper script: %v", err)
	}

	extEnv, err := signWithExternalCommand(context.Background(), helperScript, "kms://test-key-1", bom.PayloadTypeCycloneDX, payload)
	if err != nil {
		t.Fatalf("signWithExternalCommand: %v", err)
	}
	if extEnv.Signatures[0].KeyID != "kms://test-key-1" {
		t.Fatalf("expected keyid kms://test-key-1, got %q", extEnv.Signatures[0].KeyID)
	}
	rawSig, _ := base64.StdEncoding.DecodeString(extEnv.Signatures[0].Sig)
	if len(rawSig) == 0 {
		t.Fatal("expected non-empty decoded signature")
	}
	if err := bom.VerifyEnvelopeAnyKey(extEnv, payload, pub); err != nil {
		t.Fatalf("VerifyEnvelopeAnyKey on external sign-cmd output failed: %v", err)
	}
}
