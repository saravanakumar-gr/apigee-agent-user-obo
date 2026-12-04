#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Deploy Apigee User-Agent OBO Gateway (user-agent-obo) to Apigee X
# ==============================================================================
# Usage:
#   export PROJECT_ID="<YOUR_GCP_PROJECT_ID>"
#   export APIGEE_ENV="<YOUR_APIGEE_ENV>"
#   export APIGEE_HOST="<YOUR_APIGEE_HOSTNAME>"
#   export MCP_BACKEND_URL="https://mocktarget.apigee.net/echo"   # Optional
#   export DOWNSTREAM_MCP_APIKEY="demo-downstream-apikey"         # Optional
#   ./deploy.sh
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

PROJECT_ID="${PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || echo "<YOUR_GCP_PROJECT_ID>")}"
APIGEE_ENV="${APIGEE_ENV:-<YOUR_APIGEE_ENV>}"
APIGEE_HOST="${APIGEE_HOST:-<YOUR_APIGEE_HOSTNAME>}"
PROXY_NAME="${PROXY_NAME:-user-agent-obo}"
MCP_BACKEND_URL="${MCP_BACKEND_URL:-https://mocktarget.apigee.net/echo}"
DOWNSTREAM_MCP_APIKEY="${DOWNSTREAM_MCP_APIKEY:-demo-downstream-apikey}"
OBO_ISSUER="${OBO_ISSUER:-https://${APIGEE_HOST}/obo}"
SA_NAME="${SA_NAME:-obo-gateway-sa}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
KVM_SEED_FILE="${KVM_SEED_FILE:-${SCRIPT_DIR}/kvm-seed.json}"
KEY_DIR="${KEY_DIR:-${SCRIPT_DIR}/.keys}"
OBO_PRIVATE_KEY_FILE="${OBO_PRIVATE_KEY_FILE:-${KEY_DIR}/sandbox-private.pem}"
OBO_PUBLIC_KEY_FILE="${OBO_PUBLIC_KEY_FILE:-${KEY_DIR}/sandbox-public.pem}"
OPENSSL_BIN="${OPENSSL_BIN:-$([ -x /usr/bin/openssl ] && echo /usr/bin/openssl || command -v openssl)}"

if [[ "${PROJECT_ID}" == "<YOUR_GCP_PROJECT_ID>" || "${APIGEE_ENV}" == "<YOUR_APIGEE_ENV>" ]]; then
  echo "Error: Please export PROJECT_ID, APIGEE_ENV, and APIGEE_HOST before running ./deploy.sh"
  exit 1
fi

echo "==> 1. Obtaining Google Cloud Access Token..."
if [ -f "${HOME}/.config/gcloud/application_default_credentials.json" ]; then
  TOKEN="$(python3 -c '
import json, os, urllib.request, urllib.parse
adc_path = os.path.expanduser("~/.config/gcloud/application_default_credentials.json")
with open(adc_path) as f:
    creds = json.load(f)
data = urllib.parse.urlencode({
    "client_id": creds["client_id"],
    "client_secret": creds["client_secret"],
    "refresh_token": creds["refresh_token"],
    "grant_type": "refresh_token"
}).encode()
req = urllib.request.Request("https://oauth2.googleapis.com/token", data=data)
with urllib.request.urlopen(req) as resp:
    print(json.loads(resp.read())["access_token"])
')"
else
  TOKEN="$(gcloud auth application-default print-access-token)"
fi

echo "==> 2. Preparing Sandbox RS256 Keypair (${KEY_DIR})..."
if [[ ! -f "${OBO_PRIVATE_KEY_FILE}" || ! -f "${OBO_PUBLIC_KEY_FILE}" ]]; then
  mkdir -p "${KEY_DIR}"
  "${OPENSSL_BIN}" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${OBO_PRIVATE_KEY_FILE}" 2>/dev/null
  "${OPENSSL_BIN}" pkey -in "${OBO_PRIVATE_KEY_FILE}" -pubout -out "${OBO_PUBLIC_KEY_FILE}" 2>/dev/null
  chmod 600 "${OBO_PRIVATE_KEY_FILE}"
  echo "    Generated new local sandbox RS256 keypair in ${KEY_DIR} (gitignored)."
else
  echo "    Reusing existing RS256 keypair in ${KEY_DIR}."
fi

echo "==> 3. Ensuring Cloud Logging Service Account (${SA_EMAIL}) exists..."
SA_CODE=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer ${TOKEN}" \
  "https://iam.googleapis.com/v1/projects/${PROJECT_ID}/serviceAccounts/${SA_EMAIL}")
if [ "${SA_CODE}" != "200" ]; then
  echo "    Creating Service Account ${SA_EMAIL} with roles/logging.logWriter..."
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="Apigee User-Agent OBO Gateway SA" \
    --project="${PROJECT_ID}"
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/logging.logWriter" \
    --condition=None >/dev/null
else
  echo "    Service Account ${SA_EMAIL} already exists."
fi

echo "==> 4. Seeding Environment KVMs (user-roles & agent-roles) from ${KVM_SEED_FILE}..."
APIGEE_TOKEN="${TOKEN}" \
PROJECT_ID="${PROJECT_ID}" \
APIGEE_ENV="${APIGEE_ENV}" \
KVM_SEED_FILE="${KVM_SEED_FILE}" \
python3 - <<'PY'
import json
import os
import urllib.error
import urllib.parse
import urllib.request

token = os.environ["APIGEE_TOKEN"]
org = os.environ["PROJECT_ID"]
env = os.environ["APIGEE_ENV"]
seed_file = os.environ["KVM_SEED_FILE"]
base = f"https://apigee.googleapis.com/v1/organizations/{org}/environments/{env}"


def api_call(method, path, payload=None):
    url = f"{base}/{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


with open(seed_file, "r", encoding="utf-8") as f:
    kvms = json.load(f)

for kvm_name, entries in kvms.items():
    st, body = api_call("POST", "keyvaluemaps", {"name": kvm_name, "encrypted": False})
    if st in (200, 201):
        print(f"    Created KVM '{kvm_name}'.")
    elif st == 409:
        print(f"    KVM '{kvm_name}' already exists.")
    else:
        raise RuntimeError(f"Failed to create KVM '{kvm_name}': HTTP {st} {body}")

    for k, v in entries.items():
        enc_k = urllib.parse.quote(k, safe="")
        st_e, body_e = api_call("POST", f"keyvaluemaps/{kvm_name}/entries", {"name": k, "value": v})
        if st_e == 409:
            st_u, body_u = api_call("PUT", f"keyvaluemaps/{kvm_name}/entries/{enc_k}", {"name": k, "value": v})
            if st_u not in (200, 201):
                raise RuntimeError(f"Failed to update KVM entry {kvm_name}/{k}: HTTP {st_u} {body_u}")
        elif st_e not in (200, 201):
            raise RuntimeError(f"Failed to create KVM entry {kvm_name}/{k}: HTTP {st_e} {body_e}")
    print(f"    Synced {len(entries)} entries into KVM '{kvm_name}'.")
PY

echo "==> 5. Packaging ${PROXY_NAME} bundle into temporary build directory..."
BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "${BUILD_DIR}"' EXIT
cp -R apiproxy "${BUILD_DIR}/apiproxy"

BUILD_DIR="${BUILD_DIR}" \
PROJECT_ID="${PROJECT_ID}" \
MCP_BACKEND_URL="${MCP_BACKEND_URL}" \
DOWNSTREAM_MCP_APIKEY="${DOWNSTREAM_MCP_APIKEY}" \
OBO_ISSUER="${OBO_ISSUER}" \
OBO_PRIVATE_KEY_FILE="${OBO_PRIVATE_KEY_FILE}" \
OBO_PUBLIC_KEY_FILE="${OBO_PUBLIC_KEY_FILE}" \
python3 - <<'PY'
import glob
import os

build_dir = os.environ["BUILD_DIR"]
with open(os.environ["OBO_PRIVATE_KEY_FILE"], "r", encoding="utf-8") as f:
    priv_key = f.read().strip()
with open(os.environ["OBO_PUBLIC_KEY_FILE"], "r", encoding="utf-8") as f:
    pub_key = f.read().strip()

replacements = {
    "YOUR_GCP_PROJECT_ID": os.environ["PROJECT_ID"],
    "__MCP_BACKEND_URL__": os.environ["MCP_BACKEND_URL"],
    "__DOWNSTREAM_MCP_APIKEY__": os.environ["DOWNSTREAM_MCP_APIKEY"],
    "__OBO_ISSUER__": os.environ["OBO_ISSUER"],
    "__OBO_SIGNING_PRIVATE_KEY__": priv_key,
    "__OBO_VERIFICATION_PUBLIC_KEY__": pub_key,
}

for path in glob.glob(os.path.join(build_dir, "apiproxy", "**", "*.xml"), recursive=True):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    for placeholder, val in replacements.items():
        content = content.replace(placeholder, val)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
PY

(cd "${BUILD_DIR}" && zip -r -q apiproxy.zip apiproxy -x "*.DS_Store")

echo "==> 6. Importing ${PROXY_NAME} to Apigee Organization ${PROJECT_ID}..."
IMPORT_JSON="$(curl -s -X POST -H "Authorization: Bearer ${TOKEN}" \
  -F "file=@${BUILD_DIR}/apiproxy.zip" \
  "https://apigee.googleapis.com/v1/organizations/${PROJECT_ID}/apis?name=${PROXY_NAME}&action=import&validate=true")"
REV="$(echo "${IMPORT_JSON}" | python3 -c 'import sys,json; data=json.load(sys.stdin); print(data["revision"])')"
echo "    Imported Revision: ${REV}"

echo "==> 7. Deploying Revision ${REV} to environment ${APIGEE_ENV} with Service Account ${SA_EMAIL}..."
curl -s -X POST -H "Authorization: Bearer ${TOKEN}" \
  "https://apigee.googleapis.com/v1/organizations/${PROJECT_ID}/environments/${APIGEE_ENV}/apis/${PROXY_NAME}/revisions/${REV}/deployments?override=true&serviceAccount=${SA_EMAIL}" >/dev/null

echo "==> Deployment Complete!"
echo "    MCP Gateway Endpoint : https://${APIGEE_HOST}/obo/mcp"
echo "    Authz Check Endpoint : https://${APIGEE_HOST}/obo/authz/check"
echo "    Admin Revoke Endpoint: https://${APIGEE_HOST}/obo/admin/revoke"
echo "    Downstream Target    : ${MCP_BACKEND_URL}"
echo "    Sandbox Private Key  : ${OBO_PRIVATE_KEY_FILE}"
echo ""
echo "Next step: Run the automated verification suite:"
echo "    export OBO_BASE_URL=\"https://${APIGEE_HOST}/obo\""
echo "    ./test-obo.sh"
