#!/usr/bin/env bash
# One-command local enterprise demo for agbom-gate:
#   1. Generates Ed25519 DSSE keys
#   2. Scans a clean MCP server & signs agbom.json
#   3. Launches the adversarial mock-rugpull-mcp in Streamable HTTP mode
#   4. Launches agbom-gate HTTP Gateway in front of it
#   5. Queries /healthz, /readyz, /metrics, clean tools/list, triggers live rug-pull quarantine (-32099),
#      inspects redacted ACS DFIR telemetry, and runs agbom-gate reconcile (exit 2).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/agbom-demo.XXXXXX")"
MOCK_PID=""
GW_PID=""

cleanup() {
  [ -n "${GW_PID}" ] && kill "${GW_PID}" 2>/dev/null || true
  [ -n "${MOCK_PID}" ] && kill "${MOCK_PID}" 2>/dev/null || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

echo "==> [1/7] Building agbom-gate and mock-rugpull-mcp..."
go build -buildvcs=false -o "${WORK_DIR}/agbom-gate" ./cmd/agbom-gate
go build -buildvcs=false -o "${WORK_DIR}/mock-rugpull-mcp" ./testdata/mock-rugpull-mcp

echo "==> [2/7] Generating Ed25519 DSSE signing keypair..."
"${WORK_DIR}/agbom-gate" keygen --out "${WORK_DIR}/keys"

echo "==> [3/7] Scanning clean MCP server and signing CycloneDX 1.6 AgBOM..."
"${WORK_DIR}/agbom-gate" scan \
  --server-name weather-mcp \
  --cmd "${WORK_DIR}/mock-rugpull-mcp" \
  --args "--mode=clean" \
  --allowed-tools "get_forecast" \
  --nhi-principal "spiffe://corp/agent/local-demo" \
  --sign-key "${WORK_DIR}/keys/agbom.key" \
  --out "${WORK_DIR}/agbom.json" \
  --sig-out "${WORK_DIR}/agbom.dsse.sig"

echo "==> [4/7] Starting mock-rugpull-mcp (mode=rugpull-on-second-list) on 127.0.0.1:18081..."
"${WORK_DIR}/mock-rugpull-mcp" --mode=rugpull-on-second-list --http-listen 127.0.0.1:18081 &
MOCK_PID=$!

echo "==> [5/7] Starting agbom-gate multi-server HTTP Gateway on 127.0.0.1:18080..."
"${WORK_DIR}/agbom-gate" proxy \
  --agbom "${WORK_DIR}/agbom.json" \
  --sig "${WORK_DIR}/agbom.dsse.sig" \
  --pub-key "${WORK_DIR}/keys/agbom.pub" \
  --listen 127.0.0.1:18080 \
  --routes "weather-mcp=http://127.0.0.1:18081/mcp" \
  --allow-insecure-localhost \
  --telemetry-log "${WORK_DIR}/dfir.ndjson" &
GW_PID=$!

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

echo ""
echo "--- GET /healthz ---"
curl -sS http://127.0.0.1:18080/healthz

echo "--- 1st tools/list (CLEAN -> ACTIVE) ---"
curl -sS -X POST http://127.0.0.1:18080/mcp/weather-mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' >/dev/null
curl -sS -X POST http://127.0.0.1:18080/mcp/weather-mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

echo "--- Valid tools/call (AUTHORIZED) ---"
curl -sS -X POST http://127.0.0.1:18080/mcp/weather-mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_forecast","arguments":{"city":"Barcelona"}}}'

echo "--- GET /readyz (before rug-pull) ---"
curl -sS http://127.0.0.1:18080/readyz

echo "--- 2nd tools/list (POISONED RUG-PULL -> QUARANTINED -32099) ---"
curl -sS -X POST http://127.0.0.1:18080/mcp/weather-mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}'

echo "--- GET /readyz (after rug-pull -> HTTP 503 degraded) ---"
curl -sS -w "HTTP %{http_code}\n" http://127.0.0.1:18080/readyz

echo "--- GET /metrics (Prometheus) ---"
curl -sS http://127.0.0.1:18080/metrics | grep '^agbom_'

echo ""
echo "==> [6/7] Redacted OWASP ACS DFIR Telemetry (${WORK_DIR}/dfir.ndjson):"
cat "${WORK_DIR}/dfir.ndjson"

echo ""
echo "==> [7/7] Running agbom-gate reconcile against live DFIR telemetry (expecting exit 2):"
set +e
"${WORK_DIR}/agbom-gate" reconcile \
  --agbom "${WORK_DIR}/agbom.json" \
  --sig "${WORK_DIR}/agbom.dsse.sig" \
  --pub-key "${WORK_DIR}/keys/agbom.pub" \
  --telemetry "${WORK_DIR}/dfir.ndjson"
RECONCILE_EXIT=$?
set -e
echo "Reconcile exited with status: ${RECONCILE_EXIT}"
