# Enterprise Deployment & Integration Guide

This guide explains how to connect `agbom-gate` into an organization's developer workstations, CI/CD pipelines, Kubernetes clusters, identity infrastructure, and SOC/SIEM monitoring stack.

---

## 1. Where `agbom-gate` Fits in Your Company

`agbom-gate` is not a standalone SaaS dashboard—it is a lightweight, zero-dependency Go binary that plugs into **three existing planes** of your engineering and security infrastructure:

```mermaid
flowchart TB
    subgraph DevCI["1. Build & CI Control Plane"]
        Repo["Git Repo (Prompts, MCP Configs,<br/>Lockfiles, RAG Stores, A2A Cards)"]
        CI["GitHub Actions / GitLab CI<br/>agbom-gate scan + diff"]
        KMS["CI Secret / Vault / KMS<br/>(Ed25519 Signing Key)"]
        Policy["Signed Policy Bundle<br/>agbom.json + agbom.dsse.sig + agbom.pub"]

        Repo --> CI
        KMS --> CI
        CI --> Policy
    end

    subgraph Runtime["2. Runtime Enforcement (Data Plane)"]
        IDE["Developer IDEs<br/>(Cursor, VS Code, Claude Desktop)"]
        ProdAgent["Production AI Agents<br/>(Kubernetes / Microservices)"]
        StdioProxy["agbom-gate proxy (stdio)"]
        HTTPGateway["agbom-gate proxy (HTTP Gateway / Sidecar)<br/>/mcp/{server-name}"]
        MCP["Upstream MCP Servers<br/>(Jira, GitHub, Billing, DBs)"]
        HITL["HITL Approval Webhook<br/>(Slack / Teams / PagerDuty)"]

        IDE --> StdioProxy --> MCP
        ProdAgent --> HTTPGateway -->|"mTLS + Brokered OBO"| MCP
        HTTPGateway -. "step_up_approval_tools" .-> HITL
        Policy -. "Fail-closed Ed25519 verify on boot" .-> StdioProxy
        Policy -. "Fail-closed Ed25519 verify on boot" .-> HTTPGateway
    end

    subgraph SOC["3. SOC & Continuous Governance"]
        OTel["OpenTelemetry Collector / SIEM<br/>(Splunk, Datadog, Elastic)"]
        Reconcile["Scheduled agbom-gate reconcile<br/>(Hourly / Nightly CronJob)"]

        StdioProxy -->|"ACS NDJSON"| OTel
        HTTPGateway -->|"ACS NDJSON + OTLP/HTTP"| OTel
        OTel --> Reconcile
        Policy --> Reconcile
    end
```

---

## 2. Four Ways to Connect `agbom-gate`

### Pattern A: Developer Workstations (Cursor, VS Code, Claude Desktop)

**Use case:** Protect engineers from compromised third-party or local MCP servers that silently mutate tool descriptions ("rug pulls") or smuggle prompt injections.

1. Commit `agbom.json`, `agbom.dsse.sig`, and `agbom.pub` to the repository (or distribute via MDM/internal artifact registry).
2. Wrap each MCP server in `.cursor/mcp.json`, `.vscode/mcp.json`, or `claude_desktop_config.json` using `agbom-gate proxy` in **stdio mode**:

```json
{
  "mcpServers": {
    "jira-mcp": {
      "command": "agbom-gate",
      "args": [
        "proxy",
        "--agbom", "./agbom.json",
        "--sig", "./agbom.dsse.sig",
        "--pub-key", "./agbom.pub",
        "--server-name", "jira-mcp",
        "--cmd", "npx",
        "--args", "-y @company/jira-mcp-server",
        "--telemetry-log", "/var/log/agbom/ide-dfir.ndjson"
      ]
    }
  }
}
```

**What happens at runtime:**
- Before spawning the upstream MCP server, `agbom-gate` verifies the Ed25519 DSSE signature over `agbom.json`.
- Tools outside `agbom:allowed_tools` are stripped from `tools/list` and rejected (`-32098`) if called.
- If the upstream server changes any tool description, schema, or metadata—at startup or mid-session via `notifications/tools/list_changed`—the proxy permanently quarantines it (`-32099`) before the poisoned payload reaches the LLM.

---

### Pattern B: Production Agent Sidecar (Kubernetes Pod)

**Use case:** Isolate each production AI agent pod so its outbound MCP calls are pinned to that specific agent's least-privilege AgBOM over localhost (`127.0.0.1:8080`).

See the full manifest in [`examples/k8s-sidecar-and-gateway.yaml`](../examples/k8s-sidecar-and-gateway.yaml) (Pattern 1) and the minimal non-root container build in [`examples/Dockerfile`](../examples/Dockerfile).

1. Build and push the distroless image:
   ```bash
   docker build -f examples/Dockerfile -t registry.corp.internal/security/agbom-gate:latest .
   ```
2. Mount the signed AgBOM ConfigMap, [`examples/routes.json`](../examples/routes.json), and mTLS Secret read-only into the `agbom-gate-sidecar` container.
3. Configure the AI agent container to call `http://127.0.0.1:8080/mcp/jira-mcp` and `http://127.0.0.1:8080/mcp/weather-mcp` instead of calling upstream MCP servers directly.
4. Enforce a Kubernetes `NetworkPolicy` so only the sidecar (or central gateway) can egress to upstream MCP servers.

---

### Pattern C: Central Multi-Server MCP Gateway

**Use case:** Operate a shared internal gateway (`https://agbom-mcp-gateway.ai-platform.svc:8080/mcp/{server-name}`) for multiple agents, managed by the Platform Security team.

Configure routes using [`examples/routes.json`](../examples/routes.json) via `--routes-file` (or inline `--routes name1=url1,name2=url2`):

```bash
agbom-gate proxy \
  --agbom /etc/agbom/policy/agbom.json \
  --sig /etc/agbom/policy/agbom.dsse.sig \
  --pub-key /etc/agbom/policy/agbom.pub \
  --listen :8080 \
  --routes-file /etc/agbom/routes/routes.json \
  --approval-webhook https://approvals.corp.internal/api/v1/step-up \
  --otlp-endpoint http://otel-collector.observability.svc.cluster.local:4318
```

**Why teams choose the Gateway pattern:**
- **Blast-radius isolation:** Each `/mcp/{server-name}` route maintains an independent quarantine state machine. If `weather-mcp` drifts and enters `QUARANTINED`, `jira-mcp` continues operating normally.
- **No token passthrough:** The gateway strips inbound client `Authorization` headers and authenticates upstream using per-route mTLS (`tls_cert`, `tls_key`, `tls_ca`) and externally brokered On-Behalf-Of tokens (`obo_token_env` or `obo_token_cmd`).
- **Undeclared server blocking:** Requests to `/mcp/unknown-server` fail closed with HTTP `404` and JSON-RPC `-32098`.

---

### Pattern D: CI/CD Pull Request Gate & Signing Pipeline

**Use case:** Require Security/CODEOWNERS review whenever a PR changes an agent's capabilities, tools, system prompts, RAG data stores, or A2A peers.

1. **On every Pull Request:** Run [`.github/workflows/agbom-diff.yml`](../.github/workflows/agbom-diff.yml). It executes `agbom-gate diff --base base-agbom.json --head agbom.json`, posts a sticky Markdown Authority Diff comment on the PR, and fails the check with **exit code `2`** on any security-relevant drift:
   - `TOOLS_HASH_DRIFT` (tool description/schema/metadata changed)
   - `WRITE_CAPABILITY_ESCALATION` (`readOnlyHint` flipped from `true` to `false`)
   - `AUTHORITY_EXPANSION` or `WILDCARD_AUTHORITY_GRANTED` (`allowed_tools` expanded or set to `*`)
   - `HITL_GATE_REMOVED` (tool removed from `step_up_approval_tools`)
   - `NEW_MCP_SERVER`, `NEW_A2A_AGENT`, `NEW_DATA_STORE`, `DATA_ACCESS_ESCALATION`
   - `SYSTEM_PROMPT_DRIFT`, `A2A_CARD_DRIFT`, `A2A_SIGNATURE_DOWNGRADE`, `TOKEN_PASSTHROUGH_ENABLED`
2. **On merge to `main`:** Sign the approved `agbom.json` using the Ed25519 private key stored in CI Secrets / HashiCorp Vault / KMS:
   ```bash
   agbom-gate scan \
     --repo . \
     --probe-discovered \
     --a2a-pub-key ./keys/a2a-issuer.pub \
     --require-signed-a2a=true \
     --nhi-principal "spiffe://corp/agent/secops-triage" \
     --sign-key /run/secrets/agbom.key \
     --out ./dist/agbom.json \
     --sig-out ./dist/agbom.dsse.sig
   ```
3. Publish `dist/agbom.json` and `dist/agbom.dsse.sig` to your deployment ConfigMap/artifact store. Never commit `agbom.key` to Git.

---

## 3. Integrating External Systems

### Human-in-the-Loop (HITL) Step-Up Approval Webhook

When an agent calls a tool listed in `agbom:step_up_approval_tools`, `agbom-gate proxy` pauses the call and sends an HTTP `POST` (10-second timeout, fail-closed) to `--approval-webhook`:

**Request sent by `agbom-gate`:**
```json
{
  "server_name": "jira-mcp",
  "tool_name": "close_ticket",
  "arguments": { "ticket_id": "SEC-4821", "resolution": "Done" },
  "nhi_principal": "spiffe://corp/agent/secops-triage",
  "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
}
```

**Expected JSON response (`2xx`):**
```json
{
  "approved": true,
  "approver": "oncall-secops@corp.internal",
  "reason": "Verified change ticket CHG-1029"
}
```
- Any non-`2xx` status, network timeout, invalid JSON, or `"approved": false` denies the tool call with JSON-RPC `-32097` (`STEP_UP_APPROVAL_REQUIRED`).
- Approved calls emit an `agbom/step_up_approved` audit event containing the approver identity.

---

### SOC / SIEM Telemetry & Shadow Agent Reconciliation

`agbom-gate proxy` supports **dual-sink telemetry**:
1. **OWASP ACS NDJSON** (`--telemetry-log /path/to/acs.ndjson`, or `stderr` by default for Kubernetes container log shippers like Fluent Bit / Vector / Datadog Agent).
2. **OpenTelemetry OTLP/HTTP JSON Spans** (`--otlp-endpoint` or `OTEL_EXPORTER_OTLP_ENDPOINT`), sending traces to `/v1/traces` with `agbom.*` attributes.

All quarantine DFIR snippets (`redacted_diff`) automatically redact `Bearer` tokens, API keys (`sk-`, `ghp_`, `gho_`, `xoxb-`, `AKIA`), and email addresses before emission.

**Scheduled Shadow AI Audit:**
Run `agbom-gate reconcile` hourly or nightly (see Pattern 3 in [`examples/k8s-sidecar-and-gateway.yaml`](../examples/k8s-sidecar-and-gateway.yaml)):
```bash
agbom-gate reconcile \
  --agbom /etc/agbom/policy/agbom.json \
  --sig /etc/agbom/policy/agbom.dsse.sig \
  --pub-key /etc/agbom/policy/agbom.pub \
  --telemetry /var/log/agbom/acs-events.ndjson
```
Exits `2` and prints a Markdown incident report if telemetry contains:
- `SHADOW_MCP_SERVER` — Agent talked to an MCP server missing from the signed AgBOM
- `SHADOW_DATA_STORE` — Agent queried an undeclared RAG/vector/database store
- `UNDECLARED_TOOL_CALL` — Tool called outside `agbom:allowed_tools`
- `RUNTIME_HASH_DRIFT` — Observed `tools/list` hash differed from the signed pin
- `QUARANTINE_EVENT_OBSERVED` — An `agbom/quarantined` event occurred in the window

---

## 4. Recommended 30-60-90 Day Rollout

| Phase | Scope | Goal |
| :--- | :--- | :--- |
| **Days 1–30: Visibility** | CI/CD (`scan` + `diff`) | Inventory every repo's MCP servers, lockfiles, prompts, RAG stores, and A2A cards. Enable PR Authority Diff comments in warn-only mode first, then enforce exit code `2`. |
| **Days 31–60: Enforcement** | Staging & Workstation Proxy | Roll out `agbom-gate proxy` in staging Kubernetes sidecars and team `.cursor/mcp.json` templates. Pin `agbom:allowed_tools` (least privilege) and enable schema validation. |
| **Days 61–90: Governance** | Production Gateway + SOC | Deploy the multi-server HTTP Gateway with mTLS + brokered OBO, connect `--approval-webhook` for destructive tools, stream OTLP traces to SIEM, and schedule `agbom-gate reconcile`. |

---

## 5. Signing Key Lifecycle & Operational Troubleshooting

### Key Management Best Practices
- Generate signing keys offline or in KMS/Vault (`agbom-gate keygen`), store `agbom.key` strictly in CI release secrets, and pin `agbom.pub` in production deployments.
- To rotate keys: generate a new keypair, re-sign `agbom.json` in CI, roll out the updated `agbom.pub` + `agbom.dsse.sig` atomically via your ConfigMap/release bundle, and revoke the old private key.

### Proxy JSON-RPC Error Reference

| JSON-RPC Code | Meaning | Operator Action |
| :--- | :--- | :--- |
| `-32099` | `MCP_SERVER_QUARANTINED_HASH_MISMATCH` | Inspect `agbom/quarantined` DFIR log (`drifted_tools`, `redacted_diff`). If legitimate upstream release, re-scan, review `agbom-gate diff`, and re-sign `agbom.json`. |
| `-32098` | `TOOL_NOT_ALLOWED_BY_AGBOM` / `UNDECLARED_MCP_SERVER` | Add the tool to `agbom:allowed_tools` (or add the server to `agbom.json` + `routes.json`) via PR review. Remember: empty `allowed_tools` fails closed (0 tools allowed). |
| `-32097` | `STEP_UP_APPROVAL_REQUIRED` | Check `--approval-webhook` health/logs or human approver decision. |
| `-32096` | `TOOL_ARGS_SCHEMA_VIOLATION` | Agent sent malformed or stuffed arguments violating the pinned `inputSchema`. |
| `-32600` / `-32700` | Invalid Request / Parse Error | Client sent a JSON-RPC batch array (`[...]`), malformed JSON, or duplicate JSON keys (rejected per RFC 8785 §3.1). |
