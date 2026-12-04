#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Automated Verification Suite for Apigee User-Agent OBO Gateway
# ==============================================================================
# Usage:
#   export OBO_BASE_URL="https://<YOUR_APIGEE_HOSTNAME>/obo"
#   export OBO_PRIVATE_KEY_FILE="./.keys/sandbox-private.pem" # Optional
#   ./test-obo.sh
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OBO_BASE_URL="${OBO_BASE_URL:-https://<YOUR_APIGEE_HOSTNAME>/obo}"
OBO_PRIVATE_KEY_FILE="${OBO_PRIVATE_KEY_FILE:-${SCRIPT_DIR}/.keys/sandbox-private.pem}"
OPENSSL_BIN="${OPENSSL_BIN:-$([ -x /usr/bin/openssl ] && echo /usr/bin/openssl || command -v openssl)}"

if [[ "${OBO_BASE_URL}" == *"<YOUR_APIGEE_HOSTNAME>"* ]]; then
  echo "Error: Please export OBO_BASE_URL=\"https://<YOUR_APIGEE_HOSTNAME>/obo\" before running ./test-obo.sh"
  exit 1
fi

if [ ! -f "${OBO_PRIVATE_KEY_FILE}" ]; then
  echo "Error: Sandbox private key not found at ${OBO_PRIVATE_KEY_FILE}."
  echo "       Run ./deploy.sh first (which generates .keys/sandbox-private.pem) or set OBO_PRIVATE_KEY_FILE."
  exit 1
fi

# Pure stdlib Python + OpenSSL RS256 JWT minting helper (zero pip dependencies)
mint_jwt() {
  local payload_json="$1"
  OPENSSL_BIN="${OPENSSL_BIN}" OBO_PRIVATE_KEY_FILE="${OBO_PRIVATE_KEY_FILE}" PAYLOAD_JSON="${payload_json}" python3 - <<'PY'
import base64
import json
import os
import subprocess
import time

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

header = {"alg": "RS256", "typ": "JWT"}
payload = json.loads(os.environ["PAYLOAD_JSON"])
now = int(time.time())
payload.setdefault("iat", now)
payload.setdefault("exp", now + 3600)

signing_input = f"{b64url(json.dumps(header, separators=(',', ':')).encode())}.{b64url(json.dumps(payload, separators=(',', ':')).encode())}"
sig = subprocess.check_output(
    [os.environ["OPENSSL_BIN"], "dgst", "-sha256", "-sign", os.environ["OBO_PRIVATE_KEY_FILE"]],
    input=signing_input.encode("ascii"),
)
print(f"{signing_input}.{b64url(sig)}")
PY
}

AGENT_ID="spiffe://acme.example.com/ns/ai-agents/sa/crm-copilot-agent"

USER_RW_JWT="$(mint_jwt '{"sub":"alice.smith@acme.example.com","oid":"usr-oid-1001","roles":"read,write"}')"
USER_RO_JWT="$(mint_jwt '{"sub":"bob.viewer@acme.example.com","oid":"usr-oid-2002","roles":"read"}')"
AGENT_RW_JWT="$(mint_jwt "{\"sub\":\"${AGENT_ID}\",\"agent_id\":\"${AGENT_ID}\",\"roles\":\"read,write\"}")"
AGENT_RO_JWT="$(mint_jwt "{\"sub\":\"${AGENT_ID}\",\"agent_id\":\"${AGENT_ID}\",\"roles\":\"read\"}")"

HEADERS_TMP="$(mktemp)"
BODY_TMP="$(mktemp)"
trap 'rm -f "${HEADERS_TMP}" "${BODY_TMP}"' EXIT

echo "=============================================================================="
echo "Testing Apigee User-Agent OBO Gateway: ${OBO_BASE_URL}"
echo "=============================================================================="

# Ensure agent is un-revoked before starting
curl -s -o /dev/null -X POST "${OBO_BASE_URL}/admin/revoke" \
  -H "Content-Type: application/json" \
  -d "{\"agentId\":\"${AGENT_ID}\",\"revoked\":\"false\"}"

echo ""
echo "==> Test 1: Missing Agent Identity Header (Expect HTTP 401)"
CODE_1=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/list"}')
if [ "${CODE_1}" = "401" ] && grep -q "AUTH_DOUBLE_CHAIN_VERIFICATION_FAILED" "${BODY_TMP}"; then
  echo "    [PASS] Single-token request rejected with 401 AUTH_DOUBLE_CHAIN_VERIFICATION_FAILED."
else
  echo "    [FAIL] Expected 401 AUTH_DOUBLE_CHAIN_VERIFICATION_FAILED, got HTTP ${CODE_1}:"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 2: Stateless Dual-Principal Check (POST /obo/authz/check)"
CODE_2=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/authz/check" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RO_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"tenantId":"acme-prod","expectedAudience":"api://enterprise-mcp-crm"}')
if [ "${CODE_2}" = "200" ] && grep -q '"decision": "PERMITTED"' "${BODY_TMP}" && grep -q '"effectivePermissions": "read"' "${BODY_TMP}"; then
  echo "    [PASS] Dual-principal check permitted with effectivePermissions=read (Pu={read,write} ∩ Pa={read})."
else
  echo "    [FAIL] Unexpected /authz/check response (HTTP ${CODE_2}):"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 3: MCP tools/list Filtering & De-Namespacing (Read-Only Intersection)"
CODE_3=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RO_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"3","method":"tools/list"}')
if [ "${CODE_3}" = "200" ] \
  && grep -q '"name": "customer_getDetails"' "${BODY_TMP}" \
  && grep -q '"originalNamespacedName": "corp_acme_crm_customer_getDetails"' "${BODY_TMP}" \
  && grep -q '"filteredOutTools"' "${BODY_TMP}"; then
  echo "    [PASS] tools/list de-namespaced corp_acme_* prefixes and filtered out write tools."
else
  echo "    [FAIL] Unexpected tools/list response (HTTP ${CODE_3}):"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 4: Scenario A - Agent Ceiling Violation (User=RW, Agent=RO, Write Tool -> 403)"
CODE_4=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RO_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"4","method":"tools/call","params":{"name":"customer_updatePlan","arguments":{"customerId":"CUST-10042","targetPlanCode":"ENTERPRISE_PRO"}}}')
if [ "${CODE_4}" = "403" ] && grep -q '"gatingIdentity": "AGENT_CEILING"' "${BODY_TMP}"; then
  echo "    [PASS] Denied with 403 AGENT_CEILING (Agent restricted execution to read)."
else
  echo "    [FAIL] Expected 403 AGENT_CEILING, got HTTP ${CODE_4}:"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 5: Scenario B - User Ceiling Violation (User=RO, Agent=RW, Write Tool -> 403)"
CODE_5=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RO_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"5","method":"tools/call","params":{"name":"customer_updatePlan","arguments":{"customerId":"CUST-10042","targetPlanCode":"ENTERPRISE_PRO"}}}')
if [ "${CODE_5}" = "403" ] && grep -q '"gatingIdentity": "USER_CEILING"' "${BODY_TMP}"; then
  echo "    [PASS] Denied with 403 USER_CEILING (End-User restricted execution to read)."
else
  echo "    [FAIL] Expected 403 USER_CEILING, got HTTP ${CODE_5}:"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 6: Permitted Write Tool + RFC 8693 OBO Token Mediation & Cache Hit"
CODE_6A=$(curl -s -D "${HEADERS_TMP}" -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"6a","method":"tools/call","params":{"name":"customer_updatePlan","arguments":{"customerId":"CUST-10042","targetPlanCode":"ENTERPRISE_PRO"}}}')
OBO_TOKEN="$(awk 'BEGIN{IGNORECASE=1} /^x-obo-token:/ {sub(/^[^:]+:[[:space:]]*/, ""); sub(/\r$/, ""); print}' "${HEADERS_TMP}")"
if [ "${CODE_6A}" = "200" ] && grep -iq "x-authz-decision: PERMITTED" "${HEADERS_TMP}" && [ -n "${OBO_TOKEN}" ]; then
  echo "    [PASS] Permitted write call (HTTP 200) and minted RFC 8693 OBO JWT."
  OBO_TOKEN="${OBO_TOKEN}" python3 - <<'PY'
import base64, json, os
parts = os.environ["OBO_TOKEN"].split(".")
padded = parts[1] + "=" * (-len(parts[1]) % 4)
claims = json.loads(base64.urlsafe_b64decode(padded))
assert claims["sub"] == "alice.smith@acme.example.com", claims
assert claims["oid"] == "usr-oid-1001", claims
assert "write" in claims["scope"] and "read" in claims["scope"], claims
assert claims["act"]["sub"].endswith("/crm-copilot-agent"), claims
print("    Decoded OBO JWT claims:", json.dumps({
    "sub": claims["sub"],
    "oid": claims["oid"],
    "scope": claims["scope"],
    "client_id": claims["client_id"],
    "act": claims["act"],
    "aud": claims["aud"],
}))
PY
else
  echo "    [FAIL] Expected HTTP 200 with X-OBO-Token, got HTTP ${CODE_6A}:"
  cat "${HEADERS_TMP}"
  cat "${BODY_TMP}"
  exit 1
fi

CODE_6B=$(curl -s -D "${HEADERS_TMP}" -o /dev/null -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"6b","method":"tools/call","params":{"name":"customer_updatePlan","arguments":{"customerId":"CUST-10042","targetPlanCode":"ENTERPRISE_PRO"}}}')
if [ "${CODE_6B}" = "200" ] && grep -iq "x-obo-cache-hit: true" "${HEADERS_TMP}"; then
  echo "    [PASS] Repeat call served OBO JWT from Apigee Exclusive cache (X-OBO-Cache-Hit: true)."
else
  echo "    [FAIL] Expected X-OBO-Cache-Hit: true on repeat call, got HTTP ${CODE_6B}:"
  cat "${HEADERS_TMP}"
  exit 1
fi

echo ""
echo "==> Test 7: Real-Time Agent Kill-Switch (POST /obo/admin/revoke -> HTTP 403)"
curl -s -o /dev/null -X POST "${OBO_BASE_URL}/admin/revoke" \
  -H "Content-Type: application/json" \
  -d "{\"agentId\":\"${AGENT_ID}\",\"revoked\":\"true\"}"

CODE_7=$(curl -s -o "${BODY_TMP}" -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"7","method":"tools/call","params":{"name":"customer_getDetails","arguments":{"customerId":"CUST-10042"}}}')
if [ "${CODE_7}" = "403" ] && grep -q '"errorCode": "AGENT_ACCESS_REVOKED"' "${BODY_TMP}"; then
  echo "    [PASS] Revoked agent immediately blocked with 403 AGENT_ACCESS_REVOKED."
else
  echo "    [FAIL] Expected 403 AGENT_ACCESS_REVOKED, got HTTP ${CODE_7}:"
  cat "${BODY_TMP}"
  exit 1
fi

echo ""
echo "==> Test 8: Restore Revoked Agent Access (Un-Revoke -> HTTP 200)"
curl -s -o /dev/null -X POST "${OBO_BASE_URL}/admin/revoke" \
  -H "Content-Type: application/json" \
  -d "{\"agentId\":\"${AGENT_ID}\",\"revoked\":\"false\"}"

CODE_8=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${OBO_BASE_URL}/mcp" \
  -H "Authorization: Bearer ${USER_RW_JWT}" \
  -H "X-Agent-Identity: ${AGENT_RW_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"8","method":"tools/call","params":{"name":"customer_getDetails","arguments":{"customerId":"CUST-10042"}}}')
if [ "${CODE_8}" = "200" ]; then
  echo "    [PASS] Un-revoked agent access restored (HTTP 200)."
else
  echo "    [FAIL] Expected HTTP 200 after un-revoke, got HTTP ${CODE_8}."
  exit 1
fi

echo ""
echo "=============================================================================="
echo "ALL 8 USER-AGENT OBO GATEWAY TESTS PASSED!"
echo "=============================================================================="
