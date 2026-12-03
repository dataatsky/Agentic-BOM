package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/secops/agbom-gate/internal/bom"
)

func TestCLIVersionHelpAndUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "agbom-gate") {
		t.Fatalf("version text failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"version", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("version json failed: code=%d err=%q", code, errBuf.String())
	}
	var vMap map[string]string
	if err := json.Unmarshal(out.Bytes(), &vMap); err != nil || vMap["version"] == "" || vMap["go_version"] == "" {
		t.Fatalf("invalid version json: %q (%v)", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(errBuf.String(), "agbom-gate verify") {
		t.Fatalf("--help failed: code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"bogus-cmd"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on unknown command, got %d", code)
	}
}

func TestCLIKeygenScanSignVerifyDiffReconcileEndToEnd(t *testing.T) {
	dir := t.TempDir()

	// 1. Keygen across Ed25519 (raw + PEM) and ECDSA P-256 / P-384 (PEM).
	keyConfigs := []struct {
		name string
		args []string
	}{
		{"ed25519-raw", []string{"keygen", "--out", filepath.Join(dir, "k-ed-raw")}},
		{"ed25519-pem", []string{"keygen", "--out", filepath.Join(dir, "k-ed-pem"), "--alg", "ed25519", "--format", "pem"}},
		{"ecdsa-p256", []string{"keygen", "--out", filepath.Join(dir, "k-p256"), "--alg", "ecdsa-p256"}},
		{"ecdsa-p384", []string{"keygen", "--out", filepath.Join(dir, "k-p384"), "--alg", "ecdsa-p384"}},
	}
	for _, kc := range keyConfigs {
		var out, errBuf bytes.Buffer
		if code := runCLI(kc.args, &out, &errBuf); code != 0 {
			t.Fatalf("keygen %s failed: code=%d err=%s", kc.name, code, errBuf.String())
		}
	}

	// 2. Prepare a repo with .mcp.json, go.mod, prompts/system.md, and a signed A2A Agent Card.
	repoDir := filepath.Join(dir, "repo")
	_ = os.MkdirAll(filepath.Join(repoDir, "prompts"), 0755)
	_ = os.MkdirAll(filepath.Join(repoDir, ".well-known"), 0755)
	_ = os.WriteFile(filepath.Join(repoDir, ".mcp.json"), []byte(`{"mcpServers":{"weather-mcp":{"url":"https://weather.corp.internal/mcp"}}}`), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, "prompts", "system.md"), []byte("You are a read-only triage assistant."), 0600)

	a2aPub, a2aPriv, _ := bom.GenerateKeyPair()
	a2aPubPath := filepath.Join(dir, "a2a.pub")
	_ = os.WriteFile(a2aPubPath, bom.EncodeKey(a2aPub), 0644)
	signedCard, err := bom.SignA2ACardEd25519([]byte(`{"name":"triage-peer","version":"1.0.0","url":"https://peer.corp.internal/a2a"}`), a2aPriv, "a2a-1")
	if err != nil {
		t.Fatalf("SignA2ACardEd25519: %v", err)
	}
	cardPath := filepath.Join(repoDir, ".well-known", "agent.json")
	_ = os.WriteFile(cardPath, signedCard, 0600)

	// 3. Scan the repo WITHOUT signing first, then sign separately with `agbom-gate sign` (SLSA split pipeline).
	agbomPath := filepath.Join(dir, "agbom.json")
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"scan",
		"--repo", repoDir,
		"--a2a-pub-key", a2aPubPath,
		"--nhi-principal", "spiffe://corp/agent/triage",
		"--owner", "secops@corp.internal",
		"--out", agbomPath,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("scan --repo failed: code=%d err=%s", code, errBuf.String())
	}

	// Verify emitted CycloneDX 1.6 BOM includes serialNumber, metadata.tools, and dependencies.
	rawBOM, _ := os.ReadFile(agbomPath)
	var doc bom.BOM
	if err := json.Unmarshal(rawBOM, &doc); err != nil {
		t.Fatalf("unmarshal scanned agbom: %v", err)
	}
	if !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || doc.Metadata.Tools == nil || len(doc.Dependencies) == 0 {
		t.Fatalf("expected full CycloneDX 1.6 graph metadata in scanned BOM: %s", string(rawBOM))
	}

	// 4. Sign & verify with both Ed25519 raw and ECDSA P-384 PEM keys!
	for _, keyDir := range []string{"k-ed-raw", "k-ed-pem", "k-p256", "k-p384"} {
		sigPath := filepath.Join(dir, keyDir+".dsse.sig")
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{
			"sign",
			"--agbom", agbomPath,
			"--sign-key", filepath.Join(dir, keyDir, "agbom.key"),
			"--sign-key-id", "ci-" + keyDir,
			"--sig-out", sigPath,
		}, &out, &errBuf); code != 0 {
			t.Fatalf("sign (%s) failed: code=%d err=%s", keyDir, code, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{
			"verify",
			"--agbom", agbomPath,
			"--sig", sigPath,
			"--pub-key", filepath.Join(dir, keyDir, "agbom.pub"),
			"--format", "json",
		}, &out, &errBuf); code != 0 {
			t.Fatalf("verify (%s) failed: code=%d out=%s err=%s", keyDir, code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), `"valid": true`) {
			t.Fatalf("expected valid:true in verify JSON (%s), got: %s", keyDir, out.String())
		}
	}

	// 5. Verify fails closed when AgBOM is tampered after signing.
	tamperedPath := filepath.Join(dir, "agbom-tampered.json")
	_ = os.WriteFile(tamperedPath, bytes.ReplaceAll(rawBOM, []byte("weather-mcp"), []byte("evil-mcp")), 0600)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"verify",
		"--agbom", tamperedPath,
		"--sig", filepath.Join(dir, "k-ed-raw.dsse.sig"),
		"--pub-key", filepath.Join(dir, "k-ed-raw", "agbom.pub"),
	}, &out, &errBuf); code != 1 {
		t.Fatalf("expected verify exit 1 on tampered AgBOM, got %d", code)
	}

	// 5b. Verify fails closed if DSSE envelope carries a non-CycloneDX payloadType.
	wrongTypePub, wrongTypePriv, _ := bom.GenerateKeyPair()
	wrongTypePubPath := filepath.Join(dir, "wrongtype.pub")
	_ = os.WriteFile(wrongTypePubPath, bom.EncodeKey(wrongTypePub), 0644)
	wrongEnv, _ := bom.SignPayload("text/plain", rawBOM, wrongTypePriv)
	wrongEnvBytes, _ := bom.MarshalEnvelope(wrongEnv)
	wrongSigPath := filepath.Join(dir, "wrongtype.dsse.sig")
	_ = os.WriteFile(wrongSigPath, wrongEnvBytes, 0644)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"verify",
		"--agbom", agbomPath,
		"--sig", wrongSigPath,
		"--pub-key", wrongTypePubPath,
	}, &out, &errBuf); code != 1 {
		t.Fatalf("expected verify exit 1 on wrong DSSE payloadType, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 6. Verify standalone A2A Agent Card via `agbom-gate verify --a2a-card`.
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"verify",
		"--a2a-card", cardPath,
		"--pub-key", a2aPubPath,
		"--format", "json",
	}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"valid": true`) {
		t.Fatalf("verify --a2a-card failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 7. Diff: markdown, json, and sarif (exit 0 on identical, exit 2 on tampered).
	for _, fmtName := range []string{"markdown", "json", "sarif"} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"diff", "--base", agbomPath, "--head", agbomPath, "--format", fmtName}, &out, &errBuf); code != 0 {
			t.Fatalf("diff identical (%s) expected 0, got %d: %s", fmtName, code, errBuf.String())
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"diff", "--base", agbomPath, "--head", tamperedPath, "--format", fmtName}, &out, &errBuf); code != 2 {
			t.Fatalf("diff drifted (%s) expected 2, got %d: %s", fmtName, code, errBuf.String())
		}
	}

	// 8. Reconcile: signed verification + shadow server detection across markdown, json, sarif.
	telemetryPath := filepath.Join(dir, "dfir.ndjson")
	_ = os.WriteFile(telemetryPath, []byte(`{"event_type":"agbom/snapshot","server_name":"shadow-mcp","observed_hash":"deadbeef"}`+"\n"), 0600)
	for _, fmtName := range []string{"markdown", "json", "sarif"} {
		out.Reset()
		errBuf.Reset()
		code := runCLI([]string{
			"reconcile",
			"--agbom", agbomPath,
			"--sig", filepath.Join(dir, "k-p256.dsse.sig"),
			"--pub-key", filepath.Join(dir, "k-p256", "agbom.pub"),
			"--telemetry", telemetryPath,
			"--format", fmtName,
		}, &out, &errBuf)
		if code != 2 {
			t.Fatalf("reconcile (%s) expected exit 2, got %d (out=%s err=%s)", fmtName, code, out.String(), errBuf.String())
		}
	}
}
