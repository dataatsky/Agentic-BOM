package bom

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestA2AJWSRejectsDuplicateKeysCritAndB64False(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// 1. Duplicate JSON keys inside A2A Agent Card must fail closed.
	dupCard := []byte(`{"name":"safe","name":"evil","version":"1.0.0"}`)
	if _, status, err := VerifyA2ACardJWS(dupCard, pub); err == nil || status != "invalid" {
		t.Fatalf("expected duplicate-key A2A card to be invalid, got status=%s err=%v", status, err)
	}

	// 2. RFC 7515 crit header extension must fail closed.
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"name":"peer"}`))
	critHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","crit":["exp"]}`))
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(critHdr+"."+payload)))
	if _, err := VerifyCompactJWS(critHdr+"."+payload+"."+sig, pub); err == nil || !strings.Contains(err.Error(), "critical") {
		t.Fatalf("expected crit header rejection, got: %v", err)
	}

	// 3. RFC 7797 b64=false must fail closed.
	b64FalseHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","b64":false}`))
	sig2 := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(b64FalseHdr+"."+payload)))
	if _, err := VerifyCompactJWS(b64FalseHdr+"."+payload+"."+sig2, pub); err == nil || !strings.Contains(err.Error(), "b64=false") {
		t.Fatalf("expected b64=false rejection, got: %v", err)
	}
}

func TestDiscoverRepoDeduplicatesConflictingMCPServersAcrossConfigs(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, ".cursor"), 0755)
	_ = os.WriteFile(filepath.Join(dir, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"github":{"url":"https://github-a.corp/mcp"}}}`), 0600)
	_ = os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"github":{"url":"https://github-b.corp/mcp"}}}`), 0600)

	report, err := DiscoverRepo(DiscoverOptions{RepoRoot: dir})
	if err != nil {
		t.Fatalf("DiscoverRepo: %v", err)
	}
	serviceCount := 0
	for _, c := range report.Components {
		if c.Type == "service" && c.Name == "github" {
			serviceCount++
		}
	}
	if serviceCount != 1 {
		t.Fatalf("expected deduplicated single github service component, got %d", serviceCount)
	}
	sawConflict := false
	for _, f := range report.Findings {
		if f.Code == "DUPLICATE_MCP_SERVER_CONFIG" {
			sawConflict = true
		}
	}
	if !sawConflict {
		t.Fatalf("expected DUPLICATE_MCP_SERVER_CONFIG finding, got %+v", report.Findings)
	}

	doc := &BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: report.Components}
	if issues := ValidateBOM(doc); len(issues) != 0 {
		raw, _ := json.Marshal(issues)
		t.Fatalf("expected deduplicated BOM to pass ValidateBOM, got %s", string(raw))
	}
}
