# agbom-gate — Agent Bill of Materials (AgBOM) & MCP Quarantine Proxy

`agbom-gate` is a zero-dependency Go 1.27+ CLI and fail-closed MCP security proxy implementing signed **CycloneDX 1.6 Agent Bills of Materials (AgBOM)** aligned with the **OWASP Agent Observability Standard (AOS)** and **Agent Control Standard (ACS)**.

## Architecture Overview

- **Control Plane (Build / CI):**
  - `agbom-gate keygen` — generates Ed25519 (raw/PEM) or ECDSA P-256/P-384 (PEM) keypairs (`agbom.key`, `agbom.pub`) for DSSE signing.
  - `agbom-gate scan` — queries stdio or Streamable HTTP MCP servers (`initialize` + `notifications/initialized` + paginated `tools/list`, `prompts/list`, `resources/list`), discovers local repo configs (`.cursor/mcp.json`, `.vscode/mcp.json`, `.mcp.json`, `mcp.json`, `.windsurf/mcp.json`, `.gemini/settings.json`, `claude_desktop_config.json`), lockfiles (`go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`, `uv.lock`, `poetry.lock`, `Cargo.lock`), RAG/memory data stores (`agbom-stores.json`, `.agents/stores.json`), verifies A2A Agent Card JWS signatures (`EdDSA` / `ES256` / `ES384`), hashes and Unicode-lints raw system prompts (`agbom:system_prompt_sha256`), flags hardcoded MCP `env` secrets, optionally probes discovered MCP servers (`--probe-discovered`), runs static injection/Unicode/header/cross-tool-shadowing linting, computes two-level RFC 8785 JCS SHA-256 digests, emits CycloneDX 1.6 `agbom.json` (with `serialNumber`, `metadata.tools`, `bom-ref`, and `dependencies`), and signs an Ed25519/ECDSA DSSE envelope (`agbom.dsse.sig`).
  - `agbom-gate sign` — validates and signs an existing `agbom.json` into `agbom.dsse.sig` using Ed25519/ECDSA `--sign-key` or external KMS/Vault/Cosign `--sign-cmd`.
  - `agbom-gate verify` — verifies signed CycloneDX 1.6 `agbom.json` + `agbom.dsse.sig` (Ed25519/ECDSA PEM/JWK/raw) and structural invariants, or standalone A2A Agent Cards (`--a2a-card`).
  - `agbom-gate diff` — compares base vs. PR head AgBOMs (`--format markdown|json|sarif`), and exits `2` on security-relevant drift (`TOOLS_HASH_DRIFT`, `PROMPTS_HASH_DRIFT`, `RESOURCES_HASH_DRIFT`, `WRITE_CAPABILITY_ESCALATION`, `AUTHORITY_EXPANSION`, `WILDCARD_AUTHORITY_GRANTED`, `HITL_GATE_REMOVED`, `NEW_MCP_SERVER`, `NEW_A2A_AGENT`, `TOKEN_PASSTHROUGH_ENABLED`, `ENDPOINT_CHANGED`, `TRANSPORT_SECURITY_DOWNGRADE`, `SYSTEM_PROMPT_DRIFT`, `SYSTEM_PROMPT_REMOVED`, `A2A_CARD_DRIFT`, `A2A_SIGNATURE_DOWNGRADE`, `DATA_ACCESS_ESCALATION`, `NEW_DATA_STORE`).
  - `agbom-gate reconcile` — reconciles a signed AgBOM against live ACS NDJSON or OTLP/HTTP JSON traces (surface-aware across tools, prompts, resources; `--format markdown|json|sarif`) to detect `SHADOW_MCP_SERVER`, `SHADOW_DATA_STORE`, `UNDECLARED_TOOL_CALL`, `RUNTIME_HASH_DRIFT`, and `QUARANTINE_EVENT_OBSERVED` (exits `2`).
  - `agbom-gate version` — reports build version, commit, build date, Go runtime, and platform (`--json`).
- **Data Plane (Runtime):**
  - `agbom-gate proxy` — verifies the signed AgBOM Ed25519/ECDSA DSSE envelope before boot (fail-closed), runs in stdio, single-server Streamable HTTP + SSE, or multi-server `--routes` / `--routes-file` `HTTPGateway` mode (`/mcp/{server-name}` with mTLS, brokered OBO + optional `--obo-token-ttl` caching, per-client `Mcp-Session-Id` isolation, `--allowed-origins` DNS-rebinding defense, and raw client `Authorization` stripping), intercepts `tools/list`, `prompts/list` (gating `prompts/get`), `resources/list` (gating `resources/read`/`resources/subscribe`), and `notifications/*/list_changed`, enforces `agbom:allowed_tools`, `agbom:step_up_approval_tools` (`-32097`, with optional HMAC/Bearer-authenticated `--approval-webhook`), and pinned `inputSchema` JSON Schema Draft 2020-12 argument validation including `$defs`/`$ref` (`-32096`), quarantines drifted servers with JSON-RPC `-32099`, and emits dual-sink OWASP ACS NDJSON (with redacted drift snippets) + OTLP/HTTP traces (`OTEL_EXPORTER_OTLP_HEADERS`) alongside `/healthz`, `/readyz`, and Prometheus `/metrics`.

## Repository Layout

- `cmd/agbom-gate/main.go` — CLI entrypoint (`keygen`, `scan`, `sign`, `verify`, `diff`, `reconcile`, `proxy`, `version`)
- `internal/canon/` — Pure Go RFC 8785 JCS canonicalizer, two-level SHA-256 hasher (with annotation pin metadata), and static injection/Unicode/cross-tool-shadowing linter
- `internal/bom/` — CycloneDX 1.6 `agbom:*` schema, Ed25519 DSSE signer/verifier, repo/lockfile/data-store/prompt discovery (`generator.go`), and A2A Agent Card JWS verifier (`jws.go`)
- `internal/diff/` — PR authority-diff engine and Markdown renderer
- `internal/reconcile/` — Runtime-to-declared reconciliation engine for ACS NDJSON & OTLP JSON telemetry
- `internal/mcpclient/` — Stdio & Streamable HTTP/SSE JSON-RPC 2.0 MCP clients with mTLS, brokered OBO, and pagination DoS guard
- `internal/proxy/` — Fail-closed stdio, Streamable HTTP/SSE, and multi-server `HTTPGateway` quarantine proxies, external HITL approval webhook & payload redactor (`approval.go`), and pinned JSON Schema argument validator (`validator.go`)
- `internal/telemetry/` — Structured OWASP ACS NDJSON DFIR logger + zero-dependency OTLP/HTTP JSON span exporter (`otel.go`)
- `testdata/mock-rugpull-mcp/` — Deterministic adversarial stdio + Streamable HTTP MCP server for tests and demos
- `testdata/vectors/` — Standalone golden canonicalization & attack payload fixtures
- `.github/workflows/agbom-diff.yml` — CI PR authority-diff workflow with sticky PR comment posting

## Common Commands

```bash
# Run all unit + adversarial E2E tests with the race detector
go test -race -v ./...

# Build binaries
go build -o bin/agbom-gate ./cmd/agbom-gate
go build -o bin/mock-rugpull-mcp ./testdata/mock-rugpull-mcp
```
