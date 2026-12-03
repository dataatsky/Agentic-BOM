package bom

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPopulateBOMGraphAndValidateBOM(t *testing.T) {
	doc := &BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: Metadata{
			Component: &Component{Type: "application", Name: "secops-agent", Version: "1.0.0"},
		},
		Components: []Component{
			{
				Type:    "service",
				Name:    "weather-mcp",
				Version: "1.0.0",
				Properties: []Property{
					{Name: PropTokenPassthru, Value: "forbidden-brokered-obo"},
					{Name: PropToolsListSHA256, Value: strings.Repeat("a", 64)},
				},
			},
		},
	}

	PopulateBOMGraph(doc, "0.3.0")
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") {
		t.Fatalf("expected urn:uuid serialNumber, got %q", doc.SerialNumber)
	}
	if doc.Metadata.Tools == nil || len(doc.Metadata.Tools.Components) != 1 || doc.Metadata.Tools.Components[0].Name != "agbom-gate" {
		t.Fatalf("expected metadata.tools agbom-gate entry, got %+v", doc.Metadata.Tools)
	}
	if len(doc.Dependencies) != 1 || len(doc.Dependencies[0].DependsOn) != 1 {
		t.Fatalf("expected 1 dependency edge, got %+v", doc.Dependencies)
	}
	if issues := ValidateBOM(doc); len(issues) != 0 {
		t.Fatalf("expected valid BOM, got issues: %+v", issues)
	}

	// Corrupt BOM must be flagged by ValidateBOM.
	bad := &BOM{
		BOMFormat:   "SPDX",
		SpecVersion: "1.4",
		Components: []Component{
			{
				Type: "service",
				Name: "dup-mcp",
				Properties: []Property{
					{Name: PropTokenPassthru, Value: "allowed"},
					{Name: PropToolsListSHA256, Value: "not-a-sha256"},
				},
			},
			{Type: "service", Name: "dup-mcp"},
		},
	}
	issues := ValidateBOM(bad)
	codes := map[string]bool{}
	for _, iss := range issues {
		codes[iss.Code] = true
	}
	for _, want := range []string{"INVALID_BOM_FORMAT", "INVALID_SPEC_VERSION", "DUPLICATE_SERVICE", "TOKEN_PASSTHROUGH_VIOLATION", "INVALID_SHA256_DIGEST"} {
		if !codes[want] {
			t.Fatalf("expected validation issue %s, got %+v", want, issues)
		}
	}
}

func TestECDSAAndEd25519PEMSigningAndES384A2ACard(t *testing.T) {
	payload := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`)

	// 1. Ed25519 PKCS8/SPKI PEM round-trip.
	edPub, edPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	edPrivPEM, err := EncodePrivateKeyPEM(edPriv)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM(ed25519): %v", err)
	}
	edPubPEM, err := EncodePublicKeyPEM(edPub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM(ed25519): %v", err)
	}
	loadedEd, err := LoadSignPrivateKey(edPrivPEM)
	if err != nil {
		t.Fatalf("LoadSignPrivateKey(ed25519 pem): %v", err)
	}
	envEd, err := SignPayloadAnyKey(PayloadTypeCycloneDX, payload, loadedEd, "ed-pem-1")
	if err != nil {
		t.Fatalf("SignPayloadAnyKey(ed25519): %v", err)
	}
	pubEdLoaded, err := LoadVerifyPublicKey(edPubPEM)
	if err != nil {
		t.Fatalf("LoadVerifyPublicKey(ed25519 pem): %v", err)
	}
	if err := VerifyEnvelopeAnyKey(envEd, payload, pubEdLoaded); err != nil {
		t.Fatalf("VerifyEnvelopeAnyKey(ed25519 pem): %v", err)
	}

	// 2. ECDSA P-384 PEM DSSE + ES384 A2A JWS (both PEM & JWK verify).
	ec384, err := GenerateECDSAKeyPair(elliptic.P384())
	if err != nil {
		t.Fatalf("GenerateECDSAKeyPair(P-384): %v", err)
	}
	ecPrivPEM, err := EncodePrivateKeyPEM(ec384)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM(P-384): %v", err)
	}
	ecPubPEM, err := EncodePublicKeyPEM(&ec384.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM(P-384): %v", err)
	}
	loadedEC, err := LoadSignPrivateKey(ecPrivPEM)
	if err != nil {
		t.Fatalf("LoadSignPrivateKey(P-384): %v", err)
	}
	envEC, err := SignPayloadAnyKey(PayloadTypeCycloneDX, payload, loadedEC, "kms-p384")
	if err != nil {
		t.Fatalf("SignPayloadAnyKey(P-384): %v", err)
	}
	pubECLoaded, err := LoadVerifyPublicKey(ecPubPEM)
	if err != nil {
		t.Fatalf("LoadVerifyPublicKey(P-384): %v", err)
	}
	if err := VerifyEnvelopeAnyKey(envEC, payload, pubECLoaded); err != nil {
		t.Fatalf("VerifyEnvelopeAnyKey(P-384): %v", err)
	}

	// Sign A2A Agent Card with ES384 and verify via P-384 JWK.
	rawCard := []byte(`{"name":"finance-peer","version":"2.0.0","url":"https://finance.corp/a2a"}`)
	signedCard, err := SignA2ACardES384(rawCard, ec384, "a2a-p384")
	if err != nil {
		t.Fatalf("SignA2ACardES384: %v", err)
	}
	uncompressed, err := ec384.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("PublicKey.Bytes: %v", err)
	}
	jwkJSON, _ := json.Marshal(map[string]string{
		"kty": "EC",
		"crv": "P-384",
		"x":   base64.RawURLEncoding.EncodeToString(uncompressed[1:49]),
		"y":   base64.RawURLEncoding.EncodeToString(uncompressed[49:97]),
	})
	jwkPub, err := LoadJWSVerifyKey(jwkJSON)
	if err != nil {
		t.Fatalf("LoadJWSVerifyKey(P-384 JWK): %v", err)
	}
	_, status, err := VerifyA2ACardJWS(signedCard, jwkPub)
	if err != nil || status != "verified" {
		t.Fatalf("VerifyA2ACardJWS(ES384): status=%s err=%v", status, err)
	}
}

func TestDiscoverRepoNewConfigsLockfilesEnvSecretsAndPromptUnicodeLint(t *testing.T) {
	dir := t.TempDir()

	// .mcp.json with one hardcoded secret and one safe ${ENV_VAR} placeholder
	syntheticToken := strings.Join([]string{"ghp", "synthetic", "testvalue0001"}, "_")
	mcpJSON := `{
		"mcpServers": {
			"github-mcp": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-github"],
				"env": {
					"GITHUB_TOKEN": "` + syntheticToken + `",
					"SAFE_API_KEY": "${SAFE_API_KEY}"
				}
			}
		}
	}`
	_ = os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(mcpJSON), 0600)

	// .gemini/settings.json
	_ = os.MkdirAll(filepath.Join(dir, ".gemini"), 0755)
	_ = os.WriteFile(filepath.Join(dir, ".gemini", "settings.json"), []byte(`{"mcpServers":{"gemini-helper":{"url":"https://helper.corp/mcp"}}}`), 0600)

	// poetry.lock, Cargo.lock, pnpm-lock.yaml
	_ = os.WriteFile(filepath.Join(dir, "poetry.lock"), []byte("[[package]]\nname = \"langchain\"\nversion = \"0.3.1\"\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\npackages:\n  '@modelcontextprotocol/sdk@1.2.0':\n    resolution: {}\n"), 0600)

	// Poisoned system prompt with invisible Unicode Tag character (U+E0041)
	_ = os.MkdirAll(filepath.Join(dir, "prompts"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "prompts", "system.md"), []byte("You are helpful.\U000E0041"), 0600)

	report, err := DiscoverRepo(DiscoverOptions{RepoRoot: dir})
	if err != nil {
		t.Fatalf("DiscoverRepo: %v", err)
	}

	purls := map[string]bool{}
	services := map[string]bool{}
	for _, c := range report.Components {
		if c.Type == "library" {
			purls[c.PURL] = true
		}
		if c.Type == "service" {
			services[c.Name] = true
		}
	}
	for _, wantSvc := range []string{"github-mcp", "gemini-helper"} {
		if !services[wantSvc] {
			t.Fatalf("expected discovered MCP service %q, got %+v", wantSvc, services)
		}
	}
	for _, wantPURL := range []string{
		"pkg:pypi/langchain@0.3.1",
		"pkg:cargo/serde@1.0.210",
		"pkg:npm/@modelcontextprotocol/sdk@1.2.0",
	} {
		if !purls[wantPURL] {
			t.Fatalf("expected discovered lockfile PURL %q, got %+v", wantPURL, purls)
		}
	}

	codes := map[string]int{}
	for _, f := range report.Findings {
		codes[f.Code]++
	}
	if codes["HARDCODED_ENV_SECRET"] != 1 {
		t.Fatalf("expected exactly 1 HARDCODED_ENV_SECRET (ignoring ${SAFE_API_KEY}), got %+v", report.Findings)
	}
	if codes["INVISIBLE_UNICODE_TAG"] != 1 {
		t.Fatalf("expected INVISIBLE_UNICODE_TAG on poisoned prompt file, got %+v", report.Findings)
	}
}
