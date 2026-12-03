package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/secops/agbom-gate/internal/bom"
	"github.com/secops/agbom-gate/internal/canon"
	"github.com/secops/agbom-gate/internal/diff"
	"github.com/secops/agbom-gate/internal/mcpclient"
	"github.com/secops/agbom-gate/internal/proxy"
	"github.com/secops/agbom-gate/internal/reconcile"
	"github.com/secops/agbom-gate/internal/telemetry"
)

// Build-time metadata injected via -ldflags.
var (
	version   = "0.3.0-dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		writeUsage(stderr)
		return 1
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "sign":
		return runSign(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "reconcile":
		return runReconcile(args[1:], stdout, stderr)
	case "proxy":
		return runProxy(args[1:], stderr)
	case "version", "-v", "--version":
		return runVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		writeUsage(stderr)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		writeUsage(stderr)
		return 1
	}
}

func writeUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, `agbom-gate — Signed CycloneDX 1.6 AgBOM Scanner, Signer, Verifier, PR Authority Diff, Reconciler & MCP Quarantine Proxy

Usage:
  agbom-gate keygen    --out <dir> [--alg ed25519|ecdsa-p256|ecdsa-p384] [--format raw|pem]
  agbom-gate scan      (--cmd <binary> [--args "..."] | --url <https://...> | --repo <dir> [--probe-discovered])
                       [--server-name <name>] [--allowed-tools "a,b"] [--step-up-tools "c"]
                       [--prompt-files "p1.md,p2.md"] [--a2a-pub-key <key>] [--require-signed-a2a=true]
                       [--tls-cert <crt> --tls-key <key> --tls-ca <ca>]
                       [--obo-token-env <VAR> | --obo-token-cmd "..." [--obo-token-ttl 60s]]
                       [--nhi-principal <spiffe://...>] [--owner <email>]
                       [--sign-key <key> | --sign-cmd "..." [--sign-key-id <id>]] --out agbom.json [--sig-out agbom.dsse.sig]
  agbom-gate sign      --agbom <agbom.json> (--sign-key <key> | --sign-cmd "...") [--sign-key-id <id>] [--sig-out agbom.dsse.sig]
  agbom-gate verify    (--agbom <agbom.json> --sig <agbom.dsse.sig> | --a2a-card <agent.json>) --pub-key <key> [--format text|json]
  agbom-gate diff      --base <base-agbom.json> --head <head-agbom.json> [--format markdown|json|sarif]
  agbom-gate reconcile --agbom <agbom.json> [--sig <agbom.dsse.sig> --pub-key <agbom.pub>] --telemetry <path[,path2]> [--format markdown|json|sarif]
  agbom-gate proxy     --agbom <agbom.json> --sig <agbom.dsse.sig> --pub-key <agbom.pub>
                       (--server-name <name> --cmd <binary> [--args "..."] |
                        --server-name <name> --listen <addr> --upstream-url <https://...> |
                        --listen <addr> (--routes "srv1=https://..." | --routes-file routes.json))
                       [--server-tls-cert <crt> --server-tls-key <key> [--server-tls-client-ca <ca>]]
                       [--allowed-origins "https://app.corp.internal"]
                       [--approval-webhook <https://...> [--approval-webhook-token-env <VAR>] [--approval-webhook-secret-env <VAR>]]
                       [--tls-cert <crt> --tls-key <key> --tls-ca <ca>]
                       [--obo-token-env <VAR> | --obo-token-cmd "..." [--obo-token-ttl 60s]]
                       [--telemetry-log <path>] [--otlp-endpoint <http://collector:4318>]
  agbom-gate version   [--json]
`)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]string{
			"version":    version,
			"commit":     commit,
			"build_date": buildDate,
			"go_version": runtime.Version(),
			"platform":   runtime.GOOS + "/" + runtime.GOARCH,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "agbom-gate %s (commit=%s, built=%s, %s %s/%s)\n",
		version, commit, buildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return 0
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", ".", "Output directory for agbom.key and agbom.pub")
	alg := fs.String("alg", "ed25519", "Signing algorithm: ed25519, ecdsa-p256, or ecdsa-p384")
	format := fs.String("format", "", "Key output format: raw (Ed25519 default) or pem (PKCS8/SPKI, ECDSA default)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if err := os.MkdirAll(*outDir, 0755); err != nil {
		return errOut(stderr, "mkdir out: %v", err)
	}

	algLower := strings.ToLower(strings.TrimSpace(*alg))
	fmtLower := strings.ToLower(strings.TrimSpace(*format))

	var privBytes, pubBytes []byte
	var algLabel string

	switch algLower {
	case "ed25519":
		algLabel = "Ed25519"
		if fmtLower == "" {
			fmtLower = "raw"
		}
		if fmtLower != "raw" && fmtLower != "pem" {
			return errOut(stderr, "unsupported --format %q (expected raw or pem)", *format)
		}
		pub, priv, err := bom.GenerateKeyPair()
		if err != nil {
			return errOut(stderr, "keygen: %v", err)
		}
		if fmtLower == "pem" {
			privBytes, err = bom.EncodePrivateKeyPEM(priv)
			if err != nil {
				return errOut(stderr, "encode private key pem: %v", err)
			}
			pubBytes, err = bom.EncodePublicKeyPEM(pub)
			if err != nil {
				return errOut(stderr, "encode public key pem: %v", err)
			}
		} else {
			privBytes = bom.EncodeKey(priv)
			pubBytes = bom.EncodeKey(pub)
		}

	case "ecdsa-p256", "ecdsa-p384":
		if fmtLower == "" {
			fmtLower = "pem"
		}
		if fmtLower != "pem" {
			return errOut(stderr, "ECDSA keys require --format pem (got %q)", *format)
		}
		curve := elliptic.P256()
		algLabel = "ECDSA P-256"
		if algLower == "ecdsa-p384" {
			curve = elliptic.P384()
			algLabel = "ECDSA P-384"
		}
		priv, err := bom.GenerateECDSAKeyPair(curve)
		if err != nil {
			return errOut(stderr, "keygen ecdsa: %v", err)
		}
		privBytes, err = bom.EncodePrivateKeyPEM(priv)
		if err != nil {
			return errOut(stderr, "encode private key pem: %v", err)
		}
		pubBytes, err = bom.EncodePublicKeyPEM(&priv.PublicKey)
		if err != nil {
			return errOut(stderr, "encode public key pem: %v", err)
		}

	default:
		return errOut(stderr, "unsupported --alg %q (expected ed25519, ecdsa-p256, or ecdsa-p384)", *alg)
	}

	privPath := filepath.Join(*outDir, "agbom.key")
	pubPath := filepath.Join(*outDir, "agbom.pub")
	if err := os.WriteFile(privPath, privBytes, 0600); err != nil {
		return errOut(stderr, "write private key: %v", err)
	}
	if err := os.WriteFile(pubPath, pubBytes, 0644); err != nil {
		return errOut(stderr, "write public key: %v", err)
	}
	_, _ = fmt.Fprintf(stdout, "Generated %s keypair (%s):\n  private: %s\n  public:  %s\n", algLabel, fmtLower, privPath, pubPath)
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverName := fs.String("server-name", "mcp-server", "Logical MCP server name")
	cmdBin := fs.String("cmd", "", "Stdio MCP server executable")
	cmdArgs := fs.String("args", "", "Arguments for MCP server (supports single/double quotes)")
	endpointURL := fs.String("url", "", "Streamable HTTP MCP endpoint URL")
	repoDir := fs.String("repo", "", "Optional repository root to discover MCP configs, lockfiles, data stores, A2A cards, and prompts")
	probeDiscovered := fs.Bool("probe-discovered", false, "Automatically probe discovered MCP targets in --repo to pin live tools/list SHA-256 hashes (only run on trusted repositories)")
	promptFiles := fs.String("prompt-files", "", "Optional comma-separated system prompt file paths to hash")
	a2aPubKeyPath := fs.String("a2a-pub-key", "", "Public key (PEM/JWK/base64) to verify discovered A2A Agent Card JWS")
	requireSignedA2A := fs.Bool("require-signed-a2a", true, "Fail scan if a discovered A2A Agent Card is unsigned or has an invalid JWS")
	allowedTools := fs.String("allowed-tools", "", "Comma-separated allowlisted tool names (or '*' for explicit wildcard)")
	stepUpTools := fs.String("step-up-tools", "", "Comma-separated tools requiring HITL step-up")
	nhiPrincipal := fs.String("nhi-principal", "", "Optional SPIFFE/NHI principal recorded in AgBOM metadata")
	owner := fs.String("owner", "", "Optional owner email/team recorded in AgBOM metadata")
	tlsCert := fs.String("tls-cert", "", "Client mTLS certificate PEM path")
	tlsKey := fs.String("tls-key", "", "Client mTLS private key PEM path")
	tlsCA := fs.String("tls-ca", "", "Custom CA bundle PEM path")
	oboTokenEnv := fs.String("obo-token-env", "", "Environment variable name containing externally brokered OBO token")
	oboTokenCmd := fs.String("obo-token-cmd", "", "Command that prints a short-lived brokered OBO token to stdout")
	oboTokenTTL := fs.Duration("obo-token-ttl", 0, "Optional TTL cache duration for --obo-token-cmd (e.g. 60s)")
	allowInsecureLocalhost := fs.Bool("allow-insecure-localhost", false, "Allow http:// endpoints strictly on localhost/127.0.0.1/::1")
	signKeyPath := fs.String("sign-key", "", "Optional Ed25519 or ECDSA (PEM/raw) private key file to sign DSSE envelope")
	signCmd := fs.String("sign-cmd", "", "Optional external KMS/Vault/Cosign signing command (receives DSSEv1 PAE on stdin, prints raw or base64 signature on stdout)")
	signKeyID := fs.String("sign-key-id", "", "Optional DSSE keyid recorded with --sign-key or --sign-cmd")
	outPath := fs.String("out", "agbom.json", "Output CycloneDX 1.6 AgBOM file")
	sigOutPath := fs.String("sig-out", "agbom.dsse.sig", "Output DSSE signature envelope file")
	failOnLint := fs.Bool("fail-on-lint", true, "Fail scan if CRITICAL lint findings are detected")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if *signKeyPath != "" && *signCmd != "" {
		return errOut(stderr, "specify only one of --sign-key or --sign-cmd")
	}
	if *cmdBin == "" && *endpointURL == "" && *repoDir == "" {
		return errOut(stderr, "one of --cmd, --url, or --repo is required")
	}

	var components []bom.Component
	directScannedServices := map[string]struct{}{}
	hasCritical := false
	totalTools := 0
	compositeSummary := ""

	baseHTTPCfg := mcpclient.HTTPConfig{
		TLSCertPath:            *tlsCert,
		TLSKeyPath:             *tlsKey,
		TLSCAPath:              *tlsCA,
		OBOToken:               resolveEnvToken(*oboTokenEnv),
		OBOTokenCmd:            *oboTokenCmd,
		OBOTokenTTL:            *oboTokenTTL,
		AllowInsecureLocalhost: *allowInsecureLocalhost,
	}
	if baseHTTPCfg.OBOTokenTTL > 0 {
		baseHTTPCfg.OBOTokenCache = mcpclient.NewOBOTokenCache()
	}

	reportFindings := func(findings []canon.Finding) {
		for _, f := range findings {
			_, _ = fmt.Fprintf(stderr, "[LINT %s] %s (%s @ %s): %s\n", f.Severity, f.Code, f.ToolName, f.FieldPath, f.Message)
			if f.Severity == "CRITICAL" {
				hasCritical = true
			}
		}
	}

	// 1. Direct live MCP scan (stdio or Streamable HTTP)
	if *cmdBin != "" || *endpointURL != "" {
		var snap *mcpclient.ServerSnapshot
		var err error
		transport := "stdio"
		if *endpointURL != "" {
			transport = "streamable-http"
			if *tlsCert != "" {
				transport = "streamable-http-mtls"
			}
			cfg := baseHTTPCfg
			cfg.EndpointURL = *endpointURL
			snap, err = mcpclient.FetchSnapshotHTTP(context.Background(), cfg)
		} else {
			splitArgs, splitErr := mcpclient.SplitCommandArgs(*cmdArgs)
			if splitErr != nil {
				return errOut(stderr, "parse --args: %v", splitErr)
			}
			snap, err = mcpclient.FetchSnapshotStdio(*cmdBin, splitArgs)
		}
		if err != nil {
			return errOut(stderr, "scan MCP server failed: %v", err)
		}
		rawTools := snap.Tools

		findings, err := canon.LintToolSet(rawTools)
		if err != nil {
			return errOut(stderr, "lint toolset error: %v", err)
		}
		reportFindings(findings)

		if len(snap.Prompts) > 0 {
			pf, err := canon.LintNamedItems(snap.Prompts, "name")
			if err != nil {
				return errOut(stderr, "lint prompts error: %v", err)
			}
			reportFindings(pf)
		}
		if len(snap.Resources) > 0 {
			rf, err := canon.LintNamedItems(snap.Resources, "uri")
			if err != nil {
				return errOut(stderr, "lint resources error: %v", err)
			}
			reportFindings(rf)
		}

		compHash, pins, err := canon.HashToolSet(rawTools)
		if err != nil {
			return errOut(stderr, "canonical hashing failed: %v", err)
		}
		pinsJSON, _ := json.Marshal(pins)
		totalTools += len(pins)
		compositeSummary = compHash

		props := []bom.Property{
			{Name: bom.PropProtocol, Value: "mcp/2026-07"},
			{Name: bom.PropTransport, Value: transport},
			{Name: bom.PropTokenPassthru, Value: "forbidden-brokered-obo"},
			{Name: bom.PropAllowedTools, Value: *allowedTools},
			{Name: bom.PropStepUpTools, Value: *stepUpTools},
			{Name: bom.PropToolsListSHA256, Value: compHash},
			{Name: bom.PropToolPinsJSON, Value: string(pinsJSON)},
		}
		if snap.HasPromptsCap || len(snap.Prompts) > 0 {
			pHash, _, err := canon.HashPromptsSet(snap.Prompts)
			if err != nil {
				return errOut(stderr, "canonical prompt hashing failed: %v", err)
			}
			props = append(props, bom.Property{Name: bom.PropPromptsListSHA256, Value: pHash})
		}
		if snap.HasResourcesCap || len(snap.Resources) > 0 {
			rHash, _, err := canon.HashResourcesSet(snap.Resources)
			if err != nil {
				return errOut(stderr, "canonical resource hashing failed: %v", err)
			}
			props = append(props, bom.Property{Name: bom.PropResourcesListSHA256, Value: rHash})
		}
		if *endpointURL != "" {
			props = append(props, bom.Property{Name: bom.PropEndpoint, Value: *endpointURL})
		}
		components = append(components, bom.Component{
			Type:       "service",
			Name:       *serverName,
			Version:    "1.0.0",
			Properties: props,
		})
		directScannedServices[*serverName] = struct{}{}
	}

	// 2. Repo Discovery (MCP configs, lockfiles, data stores, A2A Agent Cards + JWS, system prompts)
	if *repoDir != "" {
		var a2aPub crypto.PublicKey
		if *a2aPubKeyPath != "" {
			rawPub, err := os.ReadFile(*a2aPubKeyPath)
			if err != nil {
				return errOut(stderr, "read a2a pub key: %v", err)
			}
			a2aPub, err = bom.LoadJWSVerifyKey(rawPub)
			if err != nil {
				return errOut(stderr, "parse a2a pub key: %v", err)
			}
		}
		var explicitPrompts []string
		for _, p := range strings.Split(*promptFiles, ",") {
			if tp := strings.TrimSpace(p); tp != "" {
				explicitPrompts = append(explicitPrompts, tp)
			}
		}
		report, err := bom.DiscoverRepo(bom.DiscoverOptions{
			RepoRoot:         *repoDir,
			PromptFiles:      explicitPrompts,
			A2APublicKey:     a2aPub,
			RequireSignedA2A: *requireSignedA2A,
		})
		if err != nil {
			return errOut(stderr, "repo discovery failed: %v", err)
		}
		reportFindings(report.Findings)

		// Optional live probing of discovered MCP targets with cross-server tool shadowing lint.
		if *probeDiscovered && len(report.MCPTargets) > 0 {
			probedSnaps := make(map[string]*mcpclient.ServerSnapshot, len(report.MCPTargets))
			var allPeerNames []string
			for _, target := range report.MCPTargets {
				if _, alreadyScanned := directScannedServices[target.Name]; alreadyScanned {
					continue
				}
				var snap *mcpclient.ServerSnapshot
				var err error
				if target.Transport == "streamable-http" && target.URL != "" {
					cfg := baseHTTPCfg
					cfg.EndpointURL = target.URL
					snap, err = mcpclient.FetchSnapshotHTTP(context.Background(), cfg)
				} else if target.Command != "" {
					snap, err = mcpclient.FetchSnapshotStdio(target.Command, target.Args)
				} else {
					continue
				}
				if err != nil {
					return errOut(stderr, "probe discovered MCP server %q failed: %v", target.Name, err)
				}
				probedSnaps[target.Name] = snap
				for _, rt := range snap.Tools {
					var env struct {
						Name string `json:"name"`
					}
					if json.Unmarshal(rt, &env) == nil && env.Name != "" {
						allPeerNames = append(allPeerNames, env.Name)
					}
				}
			}

			for i := range report.Components {
				c := &report.Components[i]
				if c.Type != "service" {
					continue
				}
				snap, ok := probedSnaps[c.Name]
				if !ok {
					continue
				}
				rawTools := snap.Tools
				findings, err := canon.LintToolSet(rawTools, allPeerNames...)
				if err != nil {
					return errOut(stderr, "lint probed server %q: %v", c.Name, err)
				}
				reportFindings(findings)
				if len(snap.Prompts) > 0 {
					pf, err := canon.LintNamedItems(snap.Prompts, "name")
					if err != nil {
						return errOut(stderr, "lint probed prompts for %q: %v", c.Name, err)
					}
					reportFindings(pf)
				}
				if len(snap.Resources) > 0 {
					rf, err := canon.LintNamedItems(snap.Resources, "uri")
					if err != nil {
						return errOut(stderr, "lint probed resources for %q: %v", c.Name, err)
					}
					reportFindings(rf)
				}

				compHash, pins, err := canon.HashToolSet(rawTools)
				if err != nil {
					return errOut(stderr, "hash probed server %q: %v", c.Name, err)
				}
				pinsJSON, _ := json.Marshal(pins)
				c.Version = "1.0.0"
				if strings.TrimSpace(*allowedTools) != "" {
					c.SetProperty(bom.PropAllowedTools, *allowedTools)
				} else {
					names := make([]string, 0, len(pins))
					for _, p := range pins {
						names = append(names, p.Name)
					}
					c.SetProperty(bom.PropAllowedTools, strings.Join(names, ","))
				}
				if strings.TrimSpace(*stepUpTools) != "" {
					c.SetProperty(bom.PropStepUpTools, *stepUpTools)
				}
				c.SetProperty(bom.PropToolsListSHA256, compHash)
				c.SetProperty(bom.PropToolPinsJSON, string(pinsJSON))
				if snap.HasPromptsCap || len(snap.Prompts) > 0 {
					pHash, _, err := canon.HashPromptsSet(snap.Prompts)
					if err != nil {
						return errOut(stderr, "hash probed prompts for %q: %v", c.Name, err)
					}
					c.SetProperty(bom.PropPromptsListSHA256, pHash)
				}
				if snap.HasResourcesCap || len(snap.Resources) > 0 {
					rHash, _, err := canon.HashResourcesSet(snap.Resources)
					if err != nil {
						return errOut(stderr, "hash probed resources for %q: %v", c.Name, err)
					}
					c.SetProperty(bom.PropResourcesListSHA256, rHash)
				}
				totalTools += len(pins)
				compositeSummary = compHash
			}
		}

		// Deduplicate against any service already scanned directly via --cmd / --url.
		for _, c := range report.Components {
			if c.Type == "service" {
				if _, dup := directScannedServices[c.Name]; dup {
					continue
				}
			}
			components = append(components, c)
		}
	}

	if hasCritical && *failOnLint {
		return errOut(stderr, "scan aborted: CRITICAL static injection/unicode findings detected")
	}

	var metaProps []bom.Property
	if *owner != "" {
		metaProps = append(metaProps, bom.Property{Name: bom.PropOwner, Value: *owner})
	}
	if *nhiPrincipal != "" {
		metaProps = append(metaProps, bom.Property{Name: bom.PropNHIPrincipal, Value: *nhiPrincipal})
	}

	doc := bom.BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: bom.Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Component: &bom.Component{
				Type:    "application",
				Name:    "agbom-governed-agent",
				Version: "1.0.0",
			},
			Properties: metaProps,
		},
		Components: components,
	}
	bom.PopulateBOMGraph(&doc, version)

	docBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return errOut(stderr, "marshal agbom: %v", err)
	}
	if err := os.WriteFile(*outPath, docBytes, 0644); err != nil {
		return errOut(stderr, "write agbom: %v", err)
	}
	if compositeSummary != "" {
		_, _ = fmt.Fprintf(stdout, "Wrote AgBOM (%d components, %d tools, composite sha256=%s) -> %s\n", len(components), totalTools, compositeSummary, *outPath)
	} else {
		_, _ = fmt.Fprintf(stdout, "Wrote AgBOM (%d discovered components) -> %s\n", len(components), *outPath)
	}

	if *signKeyPath != "" || strings.TrimSpace(*signCmd) != "" {
		if err := signPayloadToFile(docBytes, *signKeyPath, *signCmd, *signKeyID, *sigOutPath, stdout); err != nil {
			return errOut(stderr, "%v", err)
		}
	}
	return 0
}

func runSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agbomPath := fs.String("agbom", "agbom.json", "Path to CycloneDX 1.6 AgBOM file to sign")
	signKeyPath := fs.String("sign-key", "", "Ed25519 or ECDSA (PEM/raw) private key file")
	signCmd := fs.String("sign-cmd", "", "External KMS/Vault/Cosign signing command (receives DSSEv1 PAE on stdin)")
	signKeyID := fs.String("sign-key-id", "", "Optional DSSE keyid recorded in signature envelope")
	sigOutPath := fs.String("sig-out", "agbom.dsse.sig", "Output DSSE signature envelope file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if (*signKeyPath == "" && strings.TrimSpace(*signCmd) == "") || (*signKeyPath != "" && strings.TrimSpace(*signCmd) != "") {
		return errOut(stderr, "specify exactly one of --sign-key or --sign-cmd")
	}

	docBytes, err := os.ReadFile(*agbomPath)
	if err != nil {
		return errOut(stderr, "read agbom: %v", err)
	}
	if _, err := canon.DecodeStrictJSON(docBytes); err != nil {
		return errOut(stderr, "strict json validation failed for %s: %v", *agbomPath, err)
	}
	var doc bom.BOM
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		return errOut(stderr, "parse agbom: %v", err)
	}
	if issues := bom.ValidateBOM(&doc); len(issues) > 0 {
		for _, iss := range issues {
			_, _ = fmt.Fprintf(stderr, "[VALIDATION] %s (%s): %s\n", iss.Code, iss.Target, iss.Message)
		}
		return errOut(stderr, "refusing to sign invalid AgBOM (%d validation issue(s))", len(issues))
	}

	if err := signPayloadToFile(docBytes, *signKeyPath, *signCmd, *signKeyID, *sigOutPath, stdout); err != nil {
		return errOut(stderr, "%v", err)
	}
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agbomPath := fs.String("agbom", "agbom.json", "Path to CycloneDX 1.6 AgBOM file")
	sigPath := fs.String("sig", "agbom.dsse.sig", "Path to DSSE signature envelope")
	a2aCardPath := fs.String("a2a-card", "", "Optional path to standalone A2A Agent Card to verify instead of an AgBOM")
	pubKeyPath := fs.String("pub-key", "agbom.pub", "Path to Ed25519 or ECDSA public key (raw/PEM/JWK)")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	fmtLower := strings.ToLower(strings.TrimSpace(*format))
	if fmtLower != "text" && fmtLower != "json" {
		return errOut(stderr, "unsupported --format %q (expected text or json)", *format)
	}

	// Mode B: Standalone A2A Agent Card JWS verification.
	if strings.TrimSpace(*a2aCardPath) != "" {
		rawCard, err := os.ReadFile(*a2aCardPath)
		if err != nil {
			return errOut(stderr, "read a2a card: %v", err)
		}
		rawPub, err := os.ReadFile(*pubKeyPath)
		if err != nil {
			return errOut(stderr, "read pub key: %v", err)
		}
		pubKey, err := bom.LoadJWSVerifyKey(rawPub)
		if err != nil {
			return errOut(stderr, "decode pub key: %v", err)
		}
		canonical, status, vErr := bom.VerifyA2ACardJWS(rawCard, pubKey)
		if status != "verified" || vErr != nil {
			if fmtLower == "json" {
				b, _ := json.MarshalIndent(map[string]any{
					"valid":  false,
					"target": *a2aCardPath,
					"status": status,
					"error":  fmt.Sprint(vErr),
				}, "", "  ")
				_, _ = fmt.Fprintln(stdout, string(b))
			} else {
				_, _ = fmt.Fprintf(stderr, "FAIL: A2A Agent Card %s verification failed (status=%s): %v\n", *a2aCardPath, status, vErr)
			}
			return 1
		}
		sum := sha256.Sum256(canonical)
		cardSHA := hex.EncodeToString(sum[:])
		if fmtLower == "json" {
			b, _ := json.MarshalIndent(map[string]any{
				"valid":       true,
				"target":      *a2aCardPath,
				"status":      status,
				"card_sha256": cardSHA,
			}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
		} else {
			_, _ = fmt.Fprintf(stdout, "VERIFIED A2A Agent Card %s (status=%s, canonical_sha256=%s)\n", *a2aCardPath, status, cardSHA)
		}
		return 0
	}

	// Mode A: Signed CycloneDX 1.6 AgBOM DSSE + structural verification.
	agbomBytes, err := os.ReadFile(*agbomPath)
	if err != nil {
		return errOut(stderr, "read agbom: %v", err)
	}
	env, err := verifySignedBytesErr(agbomBytes, *sigPath, *pubKeyPath)
	if err != nil {
		if fmtLower == "json" {
			b, _ := json.MarshalIndent(map[string]any{
				"valid":  false,
				"target": *agbomPath,
				"error":  err.Error(),
			}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
		} else {
			_, _ = fmt.Fprintf(stderr, "FAIL: %v\n", err)
		}
		return 1
	}

	if _, err := canon.DecodeStrictJSON(agbomBytes); err != nil {
		return errOut(stderr, "strict json validation failed: %v", err)
	}
	var doc bom.BOM
	if err := json.Unmarshal(agbomBytes, &doc); err != nil {
		return errOut(stderr, "parse agbom json: %v", err)
	}
	issues := bom.ValidateBOM(&doc)
	if len(issues) > 0 {
		if fmtLower == "json" {
			b, _ := json.MarshalIndent(map[string]any{
				"valid":  false,
				"target": *agbomPath,
				"issues": issues,
			}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
		} else {
			for _, iss := range issues {
				_, _ = fmt.Fprintf(stderr, "FAIL [%s] (%s): %s\n", iss.Code, iss.Target, iss.Message)
			}
		}
		return 1
	}

	keyID := ""
	if len(env.Signatures) > 0 {
		keyID = env.Signatures[0].KeyID
	}
	sum := sha256.Sum256(agbomBytes)
	payloadSHA := hex.EncodeToString(sum[:])

	serviceCount := 0
	for _, c := range doc.Components {
		if c.Type == "service" {
			serviceCount++
		}
	}

	if fmtLower == "json" {
		b, _ := json.MarshalIndent(map[string]any{
			"valid":          true,
			"target":         *agbomPath,
			"bom_format":     doc.BOMFormat,
			"spec_version":   doc.SpecVersion,
			"serial_number":  doc.SerialNumber,
			"key_id":         keyID,
			"payload_sha256": payloadSHA,
			"components":     len(doc.Components),
			"services":       serviceCount,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "VERIFIED AgBOM %s (CycloneDX %s, keyid=%s, %d components / %d services, sha256=%s)\n",
		*agbomPath, doc.SpecVersion, keyID, len(doc.Components), serviceCount, payloadSHA)
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	basePath := fs.String("base", "", "Base agbom.json path")
	headPath := fs.String("head", "", "Head agbom.json path")
	format := fs.String("format", "markdown", "Output format: markdown, json, or sarif")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if *basePath == "" || *headPath == "" {
		return errOut(stderr, "--base and --head are required")
	}
	baseBOM, err := loadBOMErr(*basePath)
	if err != nil {
		return errOut(stderr, "%v", err)
	}
	headBOM, err := loadBOMErr(*headPath)
	if err != nil {
		return errOut(stderr, "%v", err)
	}

	res := diff.Compare(baseBOM, headBOM)
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "markdown", "md":
		_, _ = fmt.Fprint(stdout, res.Markdown)
	case "json":
		b, err := res.JSON()
		if err != nil {
			return errOut(stderr, "marshal diff json: %v", err)
		}
		_, _ = fmt.Fprintln(stdout, string(b))
	case "sarif":
		b, err := res.SARIF(*headPath)
		if err != nil {
			return errOut(stderr, "marshal diff sarif: %v", err)
		}
		_, _ = fmt.Fprintln(stdout, string(b))
	default:
		return errOut(stderr, "unsupported --format %q (expected markdown, json, or sarif)", *format)
	}
	return res.ExitCode
}

func runReconcile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agbomPath := fs.String("agbom", "agbom.json", "Path to declared CycloneDX AgBOM")
	sigPath := fs.String("sig", "", "Optional DSSE signature envelope to verify before reconciling")
	pubKeyPath := fs.String("pub-key", "", "Optional public key (required if --sig is set)")
	telemetryPaths := fs.String("telemetry", "", "Comma-separated paths to ACS NDJSON or OTLP JSON trace files")
	format := fs.String("format", "markdown", "Output format: markdown, json, or sarif")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if *telemetryPaths == "" {
		return errOut(stderr, "--telemetry is required")
	}

	agbomBytes, err := os.ReadFile(*agbomPath)
	if err != nil {
		return errOut(stderr, "read agbom: %v", err)
	}
	if *sigPath != "" || *pubKeyPath != "" {
		if *sigPath == "" || *pubKeyPath == "" {
			return errOut(stderr, "both --sig and --pub-key must be provided when verifying signature")
		}
		if _, err := verifySignedBytesErr(agbomBytes, *sigPath, *pubKeyPath); err != nil {
			return errOut(stderr, "FAIL-CLOSED VERIFY ABORT: %v", err)
		}
	}

	var doc bom.BOM
	if err := json.Unmarshal(agbomBytes, &doc); err != nil {
		return errOut(stderr, "parse agbom json: %v", err)
	}

	var allObs []reconcile.Observation
	for _, p := range strings.Split(*telemetryPaths, ",") {
		path := strings.TrimSpace(p)
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return errOut(stderr, "read telemetry %s: %v", path, err)
		}
		obs, err := reconcile.ParseTelemetry(raw)
		if err != nil {
			return errOut(stderr, "parse telemetry %s: %v", path, err)
		}
		allObs = append(allObs, obs...)
	}

	res := reconcile.Reconcile(&doc, allObs)
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "markdown", "md":
		_, _ = fmt.Fprint(stdout, res.Markdown)
	case "json":
		b, err := res.JSON()
		if err != nil {
			return errOut(stderr, "marshal reconcile json: %v", err)
		}
		_, _ = fmt.Fprintln(stdout, string(b))
	case "sarif":
		b, err := res.SARIF(*agbomPath)
		if err != nil {
			return errOut(stderr, "marshal reconcile sarif: %v", err)
		}
		_, _ = fmt.Fprintln(stdout, string(b))
	default:
		return errOut(stderr, "unsupported --format %q (expected markdown, json, or sarif)", *format)
	}
	return res.ExitCode
}

func runProxy(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agbomPath := fs.String("agbom", "agbom.json", "Path to signed CycloneDX AgBOM")
	sigPath := fs.String("sig", "agbom.dsse.sig", "Path to DSSE signature envelope")
	pubKeyPath := fs.String("pub-key", "agbom.pub", "Path to pinned Ed25519/ECDSA public key")
	serverName := fs.String("server-name", "", "MCP server component name inside AgBOM (single-server mode)")
	cmdBin := fs.String("cmd", "", "Upstream stdio MCP server binary")
	cmdArgs := fs.String("args", "", "Arguments for upstream MCP server (supports single/double quotes)")
	listenAddr := fs.String("listen", "", "Listen address (e.g. 127.0.0.1:8080) for Streamable HTTP proxy/gateway mode")
	upstreamURL := fs.String("upstream-url", "", "Upstream Streamable HTTP MCP endpoint URL (single-server HTTP mode)")
	routesSpec := fs.String("routes", "", "Comma-separated multi-server gateway routes: name1=https://...,name2=https://...")
	routesFile := fs.String("routes-file", "", "Optional JSON file defining multi-server gateway routes with per-route TLS/OBO overrides")
	serverTLSCert := fs.String("server-tls-cert", "", "Optional inbound HTTPS server certificate PEM path for --listen")
	serverTLSKey := fs.String("server-tls-key", "", "Optional inbound HTTPS server private key PEM path for --listen")
	serverTLSClientCA := fs.String("server-tls-client-ca", "", "Optional client CA bundle PEM path to require inbound mTLS on --listen")
	allowedOrigins := fs.String("allowed-origins", "", "Optional comma-separated Origin allowlist for Streamable HTTP DNS-rebinding defense")
	approvalWebhook := fs.String("approval-webhook", "", "Optional HTTPS/HTTP webhook URL for HITL step-up approval callbacks")
	approvalTokenEnv := fs.String("approval-webhook-token-env", "", "Optional env var name containing Bearer token for --approval-webhook")
	approvalSecretEnv := fs.String("approval-webhook-secret-env", "", "Optional env var name containing HMAC-SHA256 secret for --approval-webhook (X-AgBOM-Signature-256)")
	tlsCert := fs.String("tls-cert", "", "Client mTLS certificate PEM path for upstream HTTPS")
	tlsKey := fs.String("tls-key", "", "Client mTLS private key PEM path for upstream HTTPS")
	tlsCA := fs.String("tls-ca", "", "Custom CA bundle PEM path for upstream HTTPS")
	oboTokenEnv := fs.String("obo-token-env", "", "Environment variable name containing externally brokered OBO token")
	oboTokenCmd := fs.String("obo-token-cmd", "", "Command that prints a short-lived brokered OBO token to stdout")
	oboTokenTTL := fs.Duration("obo-token-ttl", 0, "Optional TTL cache duration for --obo-token-cmd (e.g. 60s)")
	allowInsecureLocalhost := fs.Bool("allow-insecure-localhost", false, "Allow http:// upstream strictly on localhost/127.0.0.1/::1")
	telemetryLog := fs.String("telemetry-log", "", "Optional file path for ACS DFIR NDJSON logs (defaults to stderr)")
	otlpEndpoint := fs.String("otlp-endpoint", "", "Optional OTLP/HTTP endpoint (defaults to OTEL_EXPORTER_OTLP_ENDPOINT)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	gatewayMode := strings.TrimSpace(*routesSpec) != "" || strings.TrimSpace(*routesFile) != ""
	httpMode := gatewayMode || *listenAddr != "" || *upstreamURL != ""
	if gatewayMode && *listenAddr == "" {
		return errOut(stderr, "--listen is required with --routes or --routes-file")
	}
	if !gatewayMode && *serverName == "" {
		return errOut(stderr, "--server-name is required (or use --routes / --routes-file for multi-server HTTP gateway mode)")
	}
	if httpMode && !gatewayMode && (*listenAddr == "" || *upstreamURL == "") {
		return errOut(stderr, "both --listen and --upstream-url are required for single-server Streamable HTTP proxy mode")
	}
	if !httpMode && *cmdBin == "" {
		return errOut(stderr, "either --cmd (stdio mode), --listen + --upstream-url, or --listen + --routes/--routes-file is required")
	}

	agbomBytes, err := os.ReadFile(*agbomPath)
	if err != nil {
		return errOut(stderr, "read agbom: %v", err)
	}
	if _, err := verifySignedBytesErr(agbomBytes, *sigPath, *pubKeyPath); err != nil {
		return errOut(stderr, "FAIL-CLOSED BOOT ABORT: %v", err)
	}
	if _, err := canon.DecodeStrictJSON(agbomBytes); err != nil {
		return errOut(stderr, "FAIL-CLOSED BOOT ABORT: strict json validation failed: %v", err)
	}

	var doc bom.BOM
	if err := json.Unmarshal(agbomBytes, &doc); err != nil {
		return errOut(stderr, "parse agbom json: %v", err)
	}
	if issues := bom.ValidateBOM(&doc); len(issues) > 0 {
		for _, iss := range issues {
			_, _ = fmt.Fprintf(stderr, "[BOOT VALIDATION] %s (%s): %s\n", iss.Code, iss.Target, iss.Message)
		}
		return errOut(stderr, "FAIL-CLOSED BOOT ABORT: invalid AgBOM (%d validation issue(s))", len(issues))
	}
	nhiPrincipal, _ := doc.GetMetadataProperty(bom.PropNHIPrincipal)

	var logWriter = stderr
	if *telemetryLog != "" {
		f, err := os.OpenFile(*telemetryLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return errOut(stderr, "open telemetry log: %v", err)
		}
		defer func() { _ = f.Close() }()
		logWriter = f
	}

	logger := telemetry.NewLogger(logWriter)
	ep := strings.TrimSpace(*otlpEndpoint)
	if ep == "" {
		ep = strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}
	if ep != "" {
		var otlpClient *http.Client
		if *tlsCA != "" || *tlsCert != "" {
			if c, err := mcpclient.BuildHTTPClient(mcpclient.HTTPConfig{
				TLSCertPath: *tlsCert,
				TLSKeyPath:  *tlsKey,
				TLSCAPath:   *tlsCA,
				Timeout:     3 * time.Second,
			}); err == nil {
				otlpClient = c
			}
		}
		logger.WithSink(telemetry.NewOTLPExporterWithClient(ep, "agbom-gate", otlpClient))
		defer func() { _ = logger.Close() }()
	}

	baseHTTPCfg := mcpclient.HTTPConfig{
		TLSCertPath:            *tlsCert,
		TLSKeyPath:             *tlsKey,
		TLSCAPath:              *tlsCA,
		OBOToken:               resolveEnvToken(*oboTokenEnv),
		OBOTokenCmd:            *oboTokenCmd,
		OBOTokenTTL:            *oboTokenTTL,
		AllowInsecureLocalhost: *allowInsecureLocalhost,
	}

	var approvalHook proxy.ApprovalHook
	if strings.TrimSpace(*approvalWebhook) != "" {
		if err := mcpclient.ValidateEndpointURL(*approvalWebhook, *allowInsecureLocalhost); err != nil {
			return errOut(stderr, "invalid --approval-webhook: %v", err)
		}
		webhookCfg := mcpclient.HTTPConfig{
			EndpointURL:            *approvalWebhook,
			TLSCertPath:            *tlsCert,
			TLSKeyPath:             *tlsKey,
			TLSCAPath:              *tlsCA,
			AllowInsecureLocalhost: *allowInsecureLocalhost,
			Timeout:                10 * time.Second,
		}
		webhookClient, err := mcpclient.BuildHTTPClient(webhookCfg)
		if err != nil {
			return errOut(stderr, "configure approval webhook TLS client: %v", err)
		}
		approvalHook = proxy.NewWebhookApprovalHookWithOptions(*approvalWebhook, proxy.WebhookOptions{
			Client:      webhookClient,
			BearerToken: resolveEnvToken(*approvalTokenEnv),
			HMACSecret:  resolveEnvToken(*approvalSecretEnv),
		})
	}

	originList := splitCSV(*allowedOrigins)

	if gatewayMode {
		routes, err := loadGatewayRoutes(*routesSpec, *routesFile, baseHTTPCfg)
		if err != nil {
			return errOut(stderr, "%v", err)
		}
		gw, err := proxy.NewHTTPGateway(&doc, logger, routes, approvalHook)
		if err != nil {
			return errOut(stderr, "init http gateway: %v", err)
		}
		if len(originList) > 0 {
			gw.SetAllowedOrigins(originList)
		}
		srv, useTLS, err := buildHardenedHTTPServer(*listenAddr, gw, *serverTLSCert, *serverTLSKey, *serverTLSClientCA)
		if err != nil {
			return errOut(stderr, "configure http gateway tls: %v", err)
		}
		scheme := "http"
		if useTLS {
			scheme = "https"
		}
		_, _ = fmt.Fprintf(stderr, "agbom-gate multi-server HTTP gateway listening on %s://%s (%d routes)\n", scheme, *listenAddr, len(routes))
		if err := serveHTTPGracefully(srv, useTLS, stderr); err != nil {
			return errOut(stderr, "http gateway error: %v", err)
		}
		return 0
	}

	svc := doc.FindMCPService(*serverName)
	if svc == nil {
		return errOut(stderr, "service %q not found in signed AgBOM", *serverName)
	}

	if httpMode {
		cfg := baseHTTPCfg
		cfg.EndpointURL = *upstreamURL
		hp, err := proxy.NewHTTPQuarantineProxy(svc, logger, cfg)
		if err != nil {
			return errOut(stderr, "init http proxy: %v", err)
		}
		hp.SetNHIPrincipal(nhiPrincipal)
		if approvalHook != nil {
			hp.SetApprovalHook(approvalHook)
		}
		if len(originList) > 0 {
			hp.SetAllowedOrigins(originList)
		}
		srv, useTLS, err := buildHardenedHTTPServer(*listenAddr, hp.Handler(), *serverTLSCert, *serverTLSKey, *serverTLSClientCA)
		if err != nil {
			return errOut(stderr, "configure http proxy tls: %v", err)
		}
		scheme := "http"
		if useTLS {
			scheme = "https"
		}
		_, _ = fmt.Fprintf(stderr, "agbom-gate HTTP quarantine proxy listening on %s://%s -> %s (server=%s)\n", scheme, *listenAddr, *upstreamURL, *serverName)
		if err := serveHTTPGracefully(srv, useTLS, stderr); err != nil {
			return errOut(stderr, "http proxy server error: %v", err)
		}
		return 0
	}

	qp, err := proxy.NewQuarantineProxy(svc, logger)
	if err != nil {
		return errOut(stderr, "init proxy: %v", err)
	}
	qp.SetNHIPrincipal(nhiPrincipal)
	if approvalHook != nil {
		qp.SetApprovalHook(approvalHook)
	}

	splitArgs, err := mcpclient.SplitCommandArgs(*cmdArgs)
	if err != nil {
		return errOut(stderr, "parse --args: %v", err)
	}
	cmd := exec.Command(*cmdBin, splitArgs...)
	mcpclient.ConfigureProcessGroup(cmd)
	upIn, err := cmd.StdinPipe()
	if err != nil {
		return errOut(stderr, "upstream stdin pipe: %v", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return errOut(stderr, "upstream stdout pipe: %v", err)
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return errOut(stderr, "start upstream mcp server: %v", err)
	}
	defer func() {
		_ = upIn.Close()
		mcpclient.KillProcessGroup(cmd)
		_ = cmd.Wait()
	}()

	sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()
	doneServe := make(chan struct{})
	defer close(doneServe)
	go func() {
		select {
		case <-sigCtx.Done():
			_ = upIn.Close()
			mcpclient.KillProcessGroup(cmd)
		case <-doneServe:
		}
	}()

	if err := qp.Serve(os.Stdin, os.Stdout, upIn, upOut); err != nil {
		return errOut(stderr, "proxy loop error: %v", err)
	}
	return 0
}

func signPayloadToFile(docBytes []byte, signKeyPath, signCmd, signKeyID, sigOutPath string, stdout io.Writer) error {
	var env *bom.DSSEEnvelope
	var err error
	if signKeyPath != "" {
		rawKey, readErr := os.ReadFile(signKeyPath)
		if readErr != nil {
			return fmt.Errorf("read sign key: %w", readErr)
		}
		signer, parseErr := bom.LoadSignPrivateKey(rawKey)
		if parseErr != nil {
			return fmt.Errorf("decode sign key: %w", parseErr)
		}
		env, err = bom.SignPayloadAnyKey(bom.PayloadTypeCycloneDX, docBytes, signer, signKeyID)
		if err != nil {
			return fmt.Errorf("sign agbom: %w", err)
		}
	} else {
		env, err = signWithExternalCommand(context.Background(), signCmd, signKeyID, bom.PayloadTypeCycloneDX, docBytes)
		if err != nil {
			return fmt.Errorf("external sign-cmd failed: %w", err)
		}
	}
	envBytes, err := bom.MarshalEnvelope(env)
	if err != nil {
		return fmt.Errorf("marshal dsse sig: %w", err)
	}
	if err := os.WriteFile(sigOutPath, envBytes, 0644); err != nil {
		return fmt.Errorf("write dsse sig: %w", err)
	}
	keyID := ""
	if len(env.Signatures) > 0 {
		keyID = env.Signatures[0].KeyID
	}
	_, _ = fmt.Fprintf(stdout, "Signed DSSE envelope (keyid=%s) -> %s\n", keyID, sigOutPath)
	return nil
}

func newHardenedHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1 MiB
	}
}

func buildHardenedHTTPServer(addr string, handler http.Handler, certPath, keyPath, clientCAPath string) (*http.Server, bool, error) {
	srv := newHardenedHTTPServer(addr, handler)
	if certPath == "" && keyPath == "" && clientCAPath == "" {
		return srv, false, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, false, errors.New("both --server-tls-cert and --server-tls-key are required for inbound HTTPS")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, false, fmt.Errorf("load inbound server TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAPath != "" {
		caPEM, err := os.ReadFile(clientCAPath)
		if err != nil {
			return nil, false, fmt.Errorf("read inbound client CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, false, fmt.Errorf("parse inbound client CA bundle %q: no valid PEM certificates found", clientCAPath)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	srv.TLSConfig = tlsCfg
	return srv, true, nil
}

func serveHTTPGracefully(srv *http.Server, useTLS bool, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		var err error
		if useTLS {
			// Certificates are already loaded in srv.TLSConfig.
			err = srv.ListenAndServeTLS("", "")
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		_, _ = fmt.Fprintln(stderr, "agbom-gate received shutdown signal, draining connections...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return <-errCh
	}
}

// signWithExternalCommand pipes DSSEv1 PAE bytes to an external KMS/Vault/Cosign signing command
// and reads the raw or base64-encoded signature from stdout.
func signWithExternalCommand(ctx context.Context, cmdLine, keyID, payloadType string, payload []byte) (*bom.DSSEEnvelope, error) {
	parts, err := mcpclient.SplitCommandArgs(cmdLine)
	if err != nil {
		return nil, fmt.Errorf("parse --sign-cmd: %w", err)
	}
	if len(parts) == 0 {
		return nil, errors.New("empty --sign-cmd")
	}
	return bom.SignPayloadWithFunc(payloadType, payload, keyID, func(paeBytes []byte) ([]byte, error) {
		cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cmdCtx, parts[0], parts[1:]...)
		cmd.Stdin = bytes.NewReader(paeBytes)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("sign-cmd %q exited with error: %v (%s)", parts[0], err, strings.TrimSpace(stderr.String()))
		}
		out := bytes.TrimSpace(stdout.Bytes())
		if len(out) == 0 {
			return nil, errors.New("sign-cmd produced empty stdout")
		}
		// Accept standard base64 output (e.g. AWS KMS / GCP KMS / Vault / Cosign) or raw signature bytes.
		if decoded, err := base64.StdEncoding.DecodeString(string(out)); err == nil && len(decoded) >= 32 {
			return decoded, nil
		}
		return out, nil
	})
}

func verifySignedBytesErr(agbomBytes []byte, sigPath, pubKeyPath string) (*bom.DSSEEnvelope, error) {
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		return nil, fmt.Errorf("read dsse sig: %w", err)
	}
	pubRaw, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read pub key: %w", err)
	}
	pubKey, err := bom.LoadVerifyPublicKey(pubRaw)
	if err != nil {
		return nil, fmt.Errorf("decode pub key: %w", err)
	}
	var env bom.DSSEEnvelope
	if err := json.Unmarshal(sigBytes, &env); err != nil {
		return nil, fmt.Errorf("parse dsse envelope: %w", err)
	}
	if env.PayloadType != bom.PayloadTypeCycloneDX {
		return nil, fmt.Errorf("unexpected dsse payloadType %q (expected %q)", env.PayloadType, bom.PayloadTypeCycloneDX)
	}
	if err := bom.VerifyEnvelopeAnyKey(&env, agbomBytes, pubKey); err != nil {
		return nil, err
	}
	return &env, nil
}

func resolveEnvToken(envName string) string {
	envName = strings.TrimSpace(envName)
	if envName == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(envName))
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type routeFileEntry struct {
	EndpointURL            string `json:"endpoint_url"`
	TLSCert                string `json:"tls_cert,omitempty"`
	TLSKey                 string `json:"tls_key,omitempty"`
	TLSCA                  string `json:"tls_ca,omitempty"`
	OBOTokenEnv            string `json:"obo_token_env,omitempty"`
	OBOTokenCmd            string `json:"obo_token_cmd,omitempty"`
	OBOTokenTTL            string `json:"obo_token_ttl,omitempty"`
	AllowInsecureLocalhost *bool  `json:"allow_insecure_localhost,omitempty"`
}

type routesFileDoc struct {
	Routes map[string]routeFileEntry `json:"routes"`
}

func loadGatewayRoutes(routesSpec, routesFile string, baseHTTPCfg mcpclient.HTTPConfig) (map[string]mcpclient.HTTPConfig, error) {
	routes := make(map[string]mcpclient.HTTPConfig)

	if strings.TrimSpace(routesFile) != "" {
		raw, err := os.ReadFile(routesFile)
		if err != nil {
			return nil, fmt.Errorf("read --routes-file: %w", err)
		}
		if _, err := canon.DecodeStrictJSON(raw); err != nil {
			return nil, fmt.Errorf("parse --routes-file: %w", err)
		}
		var doc routesFileDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse --routes-file: %w", err)
		}
		if len(doc.Routes) == 0 {
			return nil, fmt.Errorf("--routes-file %q contains no routes", routesFile)
		}
		for name, entry := range doc.Routes {
			name = strings.TrimSpace(name)
			url := strings.TrimSpace(entry.EndpointURL)
			if name == "" || url == "" {
				return nil, fmt.Errorf("invalid route entry %q in --routes-file: endpoint_url is required", name)
			}
			cfg := baseHTTPCfg
			cfg.EndpointURL = url
			if strings.TrimSpace(entry.TLSCert) != "" {
				cfg.TLSCertPath = strings.TrimSpace(entry.TLSCert)
			}
			if strings.TrimSpace(entry.TLSKey) != "" {
				cfg.TLSKeyPath = strings.TrimSpace(entry.TLSKey)
			}
			if strings.TrimSpace(entry.TLSCA) != "" {
				cfg.TLSCAPath = strings.TrimSpace(entry.TLSCA)
			}
			if strings.TrimSpace(entry.OBOTokenEnv) != "" {
				cfg.OBOToken = resolveEnvToken(entry.OBOTokenEnv)
			}
			if strings.TrimSpace(entry.OBOTokenCmd) != "" {
				cfg.OBOTokenCmd = strings.TrimSpace(entry.OBOTokenCmd)
			}
			if strings.TrimSpace(entry.OBOTokenTTL) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(entry.OBOTokenTTL))
				if err != nil {
					return nil, fmt.Errorf("invalid obo_token_ttl %q for route %q: %w", entry.OBOTokenTTL, name, err)
				}
				cfg.OBOTokenTTL = d
			}
			if entry.AllowInsecureLocalhost != nil {
				cfg.AllowInsecureLocalhost = *entry.AllowInsecureLocalhost
			}
			routes[name] = cfg
		}
	}

	for _, item := range strings.Split(routesSpec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("invalid --routes entry %q (expected name=url)", item)
		}
		cfg := baseHTTPCfg
		cfg.EndpointURL = strings.TrimSpace(parts[1])
		routes[strings.TrimSpace(parts[0])] = cfg
	}

	if len(routes) == 0 {
		return nil, fmt.Errorf("no gateway routes configured")
	}
	return routes, nil
}

func loadBOMErr(path string) (*bom.BOM, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var doc bom.BOM
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &doc, nil
}

func errOut(stderr io.Writer, format string, args ...any) int {
	_, _ = fmt.Fprintf(stderr, "error: "+format+"\n", args...)
	return 1
}
