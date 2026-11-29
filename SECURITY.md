# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch and included in all tagged releases of `agbom-gate`.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report vulnerabilities privately via GitHub Security Advisories:
- https://github.com/dataatsky/Agentic-BOM/security/advisories/new

Include:
- A clear description of the vulnerability and affected component (`internal/canon`, `internal/bom`, `internal/proxy`, `internal/diff`, `internal/reconcile`, or `cmd/agbom-gate`).
- A minimal reproduction payload or unit test (for example, a JSON-RPC frame, canonicalization bypass vector, or DSSE tampering test).
- The expected fail-closed behavior vs. observed behavior.

We aim to acknowledge reports within 48 hours and provide a remediation plan or patch promptly.

## Security Invariants (Scope)

`agbom-gate` treats the following properties as strict security invariants; any bypass is considered a high or critical vulnerability:

1. **Zero-Dependency Core:** Pure Go 1.27+ standard library only (`go.mod` carries no external runtime dependencies).
2. **RFC 8785 JCS & Strict JSON Parsing:** Raw MCP tool, prompt, and resource JSON is canonicalized without struct round-tripping; duplicate object keys and trailing JSON tokens are rejected at every depth.
3. **Fail-Closed Cryptographic Boot:** `agbom-gate proxy` verifies the Ed25519 or ECDSA DSSEv1 PAE signature and exact byte-for-byte equality with `agbom.json` before starting upstream transports.
4. **Mid-Session Rug-Pull Quarantine:** Upstream `notifications/tools/list_changed`, `notifications/prompts/list_changed`, and `notifications/resources/list_changed` are never forwarded before re-verification; any hash drift transitions permanently to `QUARANTINED` (`-32099`) and terminates open SSE streams.
5. **Fail-Closed Least Privilege:** Empty `agbom:allowed_tools` permits zero tools; `inputSchema` argument validation (`-32096`) and `agbom:step_up_approval_tools` (`-32097`) run prior to upstream forwarding.
6. **Zero Token Passthrough:** Inbound client `Authorization` headers are stripped at the HTTP proxy; upstream credentials come exclusively from mTLS or externally brokered OBO tokens.
7. **Repo Symlink Containment:** `agbom-gate scan --repo` rejects discovered files whose resolved symlink paths escape the repository root.
