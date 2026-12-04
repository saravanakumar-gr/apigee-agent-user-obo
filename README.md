# On-Behalf-Of (OBO) for Agent and User Identity using Apigee X

This repository demonstrates a **Zero-Trust On-Behalf-Of (OBO) Gateway** built on **Apigee X** (`user-agent-obo`) for **Model Context Protocol (MCP)** tool servers and enterprise APIs where an autonomous AI agent acts on behalf of an end-user.

Instead of letting an AI agent inherit overly broad service-account privileges or blindly forward a user's token, Apigee validates **both identities** on every request, checks a **real-time agent revocation kill-switch**, computes the **Effective Permission Intersection (`Pu ∩ Pa`)** against Apigee KVM tool policies, and mints a short-lived, down-scoped **RFC 8693 OBO JWT** containing the nested `act` (Actor) claim for downstream services.

---

## Key Capabilities

* **Double-Chain Identity Validation**: Cryptographically verifies both the **End-User JWT** (`Authorization: Bearer <user_jwt>`) and the **Autonomous Agent Identity JWT** (`X-Agent-Identity: <agent_jwt>`) in `PreFlow` before any business logic executes.
* **Real-Time Agent Revocation Kill-Switch**: Exposes `POST /obo/admin/revoke` backed by an Apigee Global Cache (`Lookup-RevocationCache` / `Populate-RevocationCache`) to block or un-block a compromised `agent_id` in milliseconds across the gateway.
* **Effective Permission Intersection (`Pu ∩ Pa`) & Ceiling Gating**: Computes the exact intersection between the End-User's roles (`Pu`) and the Agent's roles (`Pa`), validates both against environment KVM whitelists (`user-roles` and `agent-roles`), and clearly identifies whether a denial was enforced by the **`AGENT_CEILING`**, **`USER_CEILING`**, or **`KVM_GATING_CEILING`**.
* **RFC 8693 OBO Token Mediation & Caching**: Mints a short-lived (`300s`) RS256 OBO JWT containing the user's `sub`/`oid`, the down-scoped `scope` (`Pu ∩ Pa`), `client_id`, and a nested **`act` (Actor)** claim identifying the delegated AI agent (`{ "sub": "<agent_id>", "iss": "https://accounts.google.com" }`). Issued tokens are cached per `(user_oid, agent_id, effective_permissions, audience)` in an Exclusive Apigee Cache to eliminate unnecessary re-signing overhead.
* **MCP Tool Catalog Filtering & De-Namespacing**: On `tools/list`, automatically filters out tools requiring privileges outside `Pu ∩ Pa` and strips verbose internal enterprise prefixes (e.g., `corp_acme_crm_customer_getDetails` → `customer_getDetails`).
* **Stateless Dual-Principal Helper (`/obo/authz/check`)**: Allows upstream orchestrators or MCP clients to pre-validate double-chain trust and inspect the computed `Pu ∩ Pa` intersection without invoking a downstream target.
* **Structured Cloud Logging Audit Trail**: Logs every decision asynchronously in `PostClientFlow` via `ML-AuditLogEntry` with `userIdentity`, `agentIdentity`, `effectivePermissions`, `decision`, `gatingIdentity`, and `oboCacheHit`.

---

## Architecture & Request Flow

```mermaid
sequenceDiagram
    autonumber
    participant Client as "AI Agent / MCP Client"
    participant Apigee as "Apigee X (user-agent-obo)"
    participant Cache as "Apigee Cache & KVM"
    participant Backend as "Downstream MCP Server"
    participant Logging as "Cloud Logging"

    Client->>Apigee: POST /obo/mcp (Authorization: Bearer UserJWT, X-Agent-Identity: AgentJWT)
    Apigee->>Apigee: VerifyJWT-User & VerifyJWT-Agent (Double-Chain Trust)
    Apigee->>Cache: Lookup-RevocationCache (agent_id)
    alt Agent Revoked
        Apigee-->>Client: 403 AGENT_ACCESS_REVOKED (REVOCATION_BLOCKLIST)
    else Agent Active
        Apigee->>Cache: KVM-GetUserPermission & KVM-GetAgentPermission (tool_name)
        Apigee->>Apigee: JS-ReconcileEffectivePermissions (Compute Pu ∩ Pa)
        alt Insufficient Effective Permissions
            Apigee-->>Client: 403 INSUFFICIENT_EFFECTIVE_PERMISSIONS (AGENT_CEILING / USER_CEILING)
        else Permitted
            Apigee->>Cache: Lookup-OBOCredentialCache (oid + agent_id + scope + aud)
            opt Cache Miss
                Apigee->>Apigee: JS-PrepareActorClaim (RFC 8693 act claim)
                Apigee->>Apigee: GenerateJWT-OBO (RS256, 300s TTL)
                Apigee->>Cache: Populate-OBOCredentialCache
            end
            Apigee->>Backend: Forward request (Authorization: Bearer OBO_JWT, X-Effective-Permission)
            Backend-->>Apigee: MCP Tool Response
            opt tools/list
                Apigee->>Apigee: JS-DeNamespaceTools (Filter by Pu ∩ Pa & strip corp_acme_* prefix)
            end
            Apigee-->>Client: 200 OK + Diagnostics Headers
        end
    end
    Apigee-->>Logging: PostClientFlow ML-AuditLogEntry (Async Structured Audit JSON)
```

---

## Effective Permission Intersection (`Pu ∩ Pa`) Matrix

| Scenario | End-User Roles (`Pu`) | Agent Roles (`Pa`) | Effective Scope (`Pu ∩ Pa`) | Requested Tool (`write`) | Decision & `gatingIdentity` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Permitted Read** | `read, write` | `read` | `read` | `customer_getDetails` (`read`) | `200 PERMITTED` (`EFFECTIVE_INTERSECTION`) |
| **Scenario A (Agent Ceiling)** | `read, write` | `read` | `read` | `customer_updatePlan` (`write`) | `403 DENIED` (`AGENT_CEILING`) |
| **Scenario B (User Ceiling)** | `read` | `read, write` | `read` | `customer_updatePlan` (`write`) | `403 DENIED` (`USER_CEILING`) |
| **Permitted Write** | `read, write` | `read, write` | `read write` | `customer_updatePlan` (`write`) | `200 PERMITTED` (`EFFECTIVE_INTERSECTION`) |
| **Revoked Agent** | `read, write` | `read, write` (revoked) | — | Any | `403 DENIED` (`REVOCATION_BLOCKLIST`) |

---

## Issued RFC 8693 OBO JWT Structure

When both chains are verified and `Pu ∩ Pa` permits execution, `GenerateJWT-OBO` mints a short-lived RS256 token forwarded to the downstream target in `Authorization: Bearer <obo_jwt>` (stripping the inbound `X-Agent-Identity` header):

```json
{
  "sub": "alice.smith@acme.example.com",
  "oid": "usr-oid-1001",
  "scope": "read write",
  "client_id": "spiffe://acme.example.com/ns/ai-agents/sa/crm-copilot-agent",
  "act": {
    "sub": "spiffe://acme.example.com/ns/ai-agents/sa/crm-copilot-agent",
    "iss": "https://accounts.google.com"
  },
  "iss": "https://<YOUR_APIGEE_HOSTNAME>/obo",
  "aud": "api://enterprise-mcp-crm",
  "iat": 1764830000,
  "exp": 1764830300
}
```

---

## Endpoints

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/obo/mcp` (also `/obo/tools/list`, `/obo/tools/call`) | `POST` | MCP JSON-RPC 2.0 gateway enforcing double-chain auth, revocation, `Pu ∩ Pa` gating, OBO JWT minting/caching, and `tools/list` filtering & de-namespacing. |
| `/obo/authz/check` | `POST` | Stateless dual-principal security check (`NoRoute` — does not call downstream target). Returns reconciled `effectivePermissions`, `decision`, `gatingIdentity`, and `principal.act`. |
| `/obo/admin/revoke` | `POST` | Real-time agent kill-switch (`NoRoute`). Accepts `{"agentId": "...", "revoked": "true" \| "false"}` and updates the Global revocation cache (`86400s` TTL). |

---

## Repository Layout

```text
apigee-agent-user-obo/
├── apiproxy/
│   ├── user-agent-obo.xml                         # Proxy manifest (/obo)
│   ├── proxies/default.xml                        # PreFlow, AdminRevokeAgent, AuthzCheck, InvokeTool, PostClientFlow
│   ├── targets/default.xml                        # Downstream MCP target (__MCP_BACKEND_URL__)
│   ├── policies/                                  # VerifyJWT, KVM, Cache, GenerateJWT, AssignMessage, RaiseFault, MessageLogging
│   └── resources/jsc/
│       ├── JS-ReconcileEffectivePermissions.js    # Pu ∩ Pa computation, KVM alignment, ceiling identification
│       ├── JS-PrepareActorClaim.js                # Builds RFC 8693 nested "act" claim JSON
│       └── JS-DeNamespaceTools.js                 # Filters tools/list by Pu ∩ Pa & strips corp_acme_<domain>_ prefixes
├── kvm-seed.json                                  # Environment KVM seed entries for user-roles and agent-roles
├── deploy.sh                                      # Generates ephemeral sandbox keys, seeds KVMs, imports & deploys proxy
└── test-obo.sh                                    # End-to-end 8-scenario automated test suite (zero pip dependencies)
```

---

## Quickstart

### Prerequisites

* An Apigee X organization and environment (`PROJECT_ID`, `APIGEE_ENV`, `APIGEE_HOST`).
* Application Default Credentials configured (`gcloud auth application-default login`).
* `curl`, `openssl`, `zip`, and `python3` (stdlib only — no third-party packages required).

### 1. Deploy to Apigee X

```bash
export PROJECT_ID="<YOUR_GCP_PROJECT_ID>"
export APIGEE_ENV="<YOUR_APIGEE_ENV>"
export APIGEE_HOST="<YOUR_APIGEE_HOSTNAME>"

# Optional: point to your own MCP server (defaults to https://mocktarget.apigee.net/echo for out-of-the-box sandbox testing)
# export MCP_BACKEND_URL="https://your-mcp-server.example.com/mcp"
# export DOWNSTREAM_MCP_APIKEY="<YOUR_BACKEND_API_KEY>"

./deploy.sh
```

`./deploy.sh` automatically:
1. Generates an ephemeral RS256 2048-bit keypair in `.keys/` (gitignored) for sandbox signing & verification.
2. Ensures a Cloud Logging Service Account (`obo-gateway-sa@${PROJECT_ID}.iam.gserviceaccount.com`) exists with `roles/logging.logWriter`.
3. Creates and seeds the `user-roles` and `agent-roles` environment KVMs from [`kvm-seed.json`](./kvm-seed.json).
4. Substitutes placeholders into a temporary build copy (keeping your git tree clean), packages, imports, and deploys `user-agent-obo`.

### 2. Run the Automated Verification Suite

```bash
export OBO_BASE_URL="https://${APIGEE_HOST}/obo"
./test-obo.sh
```

`./test-obo.sh` mints fresh RS256 User and Agent JWTs locally using `.keys/sandbox-private.pem` and verifies all 8 scenarios:
1. Single-token / missing Agent JWT rejection (`401 AUTH_DOUBLE_CHAIN_VERIFICATION_FAILED`)
2. Stateless dual-principal validation (`POST /obo/authz/check`)
3. `tools/list` capability filtering & `corp_acme_*` de-namespacing
4. **Scenario A**: `AGENT_CEILING` violation (`403`)
5. **Scenario B**: `USER_CEILING` violation (`403`)
6. Permitted write call + RFC 8693 OBO JWT claim verification & cache miss → cache hit
7. Real-time agent revocation (`POST /obo/admin/revoke` → `403 AGENT_ACCESS_REVOKED`)
8. Agent restoration (`revoked: "false"` → `200 OK`)

---

## Example Requests

### Stateless Authorization Check (`POST /obo/authz/check`)

```bash
curl -s -X POST "https://<YOUR_APIGEE_HOSTNAME>/obo/authz/check" \
  -H "Authorization: Bearer <USER_JWT>" \
  -H "X-Agent-Identity: <AGENT_JWT>" \
  -H "Content-Type: application/json" \
  -d '{
    "tenantId": "acme-prod",
    "expectedAudience": "api://enterprise-mcp-crm"
  }' | jq .
```

### Invoke an MCP Tool (`POST /obo/mcp`)

```bash
curl -i -X POST "https://<YOUR_APIGEE_HOSTNAME>/obo/mcp" \
  -H "Authorization: Bearer <USER_JWT>" \
  -H "X-Agent-Identity: <AGENT_JWT>" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": "101",
    "method": "tools/call",
    "params": {
      "name": "customer_updatePlan",
      "arguments": {
        "customerId": "CUST-10042",
        "targetPlanCode": "ENTERPRISE_PRO"
      }
    }
  }'
```

### Revoke an Agent in Real Time (`POST /obo/admin/revoke`)

```bash
curl -s -X POST "https://<YOUR_APIGEE_HOSTNAME>/obo/admin/revoke" \
  -H "Content-Type: application/json" \
  -d '{
    "agentId": "spiffe://acme.example.com/ns/ai-agents/sa/crm-copilot-agent",
    "revoked": "true"
  }' | jq .
```

---

## Production Hardening Checklist

This proxy uses a self-contained sandbox signing/verification setup so you can deploy and test immediately without external IdP dependencies. Before promoting to production:

1. **Externalize Token Verification to IdP JWKS**: Replace `<PublicKey><Value ref="public.verification_key"/></PublicKey>` in `VerifyJWT-User.xml` and `VerifyJWT-Agent.xml` with `<PublicKey><JWKS uri="..."/></PublicKey>` pointing to your Enterprise IdP (e.g., Entra ID / Okta / Google Identity) and Agent Workload Identity / SPIFFE JWKS endpoints, and enforce strict `<Issuer>`, `<Audience>`, and tight `<TimeAllowance>`.
2. **Store the OBO Signing Key in Encrypted KVM or Cloud KMS**: Remove `AM-SetSandboxPrivateKey.xml` and load `private.obo_signing_key` from an **Encrypted Apigee KVM** (or delegate signing to Cloud KMS / IAM Credentials API).
3. **Protect `/obo/admin/revoke`**: Attach SOC/admin authentication (e.g., `VerifyAPIKey`, mTLS, or an admin-scoped JWT check) on the `AdminRevokeAgent` flow so only authorized security automation can revoke or reinstate agents.
4. **Remove `X-OBO-Token` Response Header**: Remove `<Header name="X-OBO-Token">{flow.downstream_obo_token}</Header>` from `Assign-ResponseDiagnostics.xml` before production use (it is included only for demo inspection and automated testing).
5. **Externalize Downstream Secrets**: Load `x-mcp-apikey` (or mTLS / Google OIDC credentials) from an Encrypted Apigee KVM rather than injecting it via policy substitution.
