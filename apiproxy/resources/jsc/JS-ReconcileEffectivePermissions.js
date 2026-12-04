/**
 * JS-ReconcileEffectivePermissions.js
 *
 * Computes the Effective Permission Intersection (Pu ∩ Pa) and Ceiling Gating
 * Identification, augmented with strict, bi-directional validation against
 * expected roles retrieved from Key Value Map (KVM) configurations.
 */

(function () {
    "use strict";

    // --- Helper 1: Normalize and Parse Roles ---
    function parseRoles(rawRoles) {
        if (!rawRoles) {
            return [];
        }
        var str = String(rawRoles).trim();
        if (!str) {
            return [];
        }

        // Handle JSON array format if present, e.g. '["read", "write"]'
        if (str.charAt(0) === "[" && str.charAt(str.length - 1) === "]") {
            try {
                var parsed = JSON.parse(str);
                if (Array.isArray(parsed)) {
                    var normalizedArr = [];
                    for (var i = 0; i < parsed.length; i++) {
                        var item = String(parsed[i]).trim().toLowerCase();
                        if (item && normalizedArr.indexOf(item) === -1) {
                            normalizedArr.push(item);
                        }
                    }
                    return normalizedArr;
                }
            } catch (e) {
                // Fall back to delimiter splitting
            }
        }

        // Split on commas, whitespace, or semicolons
        var parts = str.split(/[\s,;]+/);
        var result = [];
        for (var j = 0; j < parts.length; j++) {
            var token = parts[j].replace(/^["'\[\]]+|["'\[\]]+$/g, "").trim().toLowerCase();
            if (token && result.indexOf(token) === -1) {
                result.push(token);
            }
        }
        return result;
    }

    // --- Helper 2: Check Scope Capability ---
    function hasScopeCapability(roleList, targetScope) {
        var scope = targetScope.toLowerCase();
        for (var i = 0; i < roleList.length; i++) {
            var r = roleList[i];
            if (
                r === scope ||
                r === "*" ||
                r === "admin" ||
                r.indexOf(":" + scope) !== -1 ||
                r.indexOf("." + scope) !== -1 ||
                r.indexOf("_" + scope) !== -1 ||
                r.indexOf(scope + ":") !== -1
            ) {
                return true;
            }
        }
        return false;
    }

    // --- Helper 3: Validate Token Roles against KVM Whitelist ---
    function validateAgainstKvmWhitelist(tokenRoles, kvmRoles) {
        if (kvmRoles.length === 0) {
            return false; // Strict Requirement: Empty KVM configuration means validation fails
        }
        for (var i = 0; i < tokenRoles.length; i++) {
            var role = tokenRoles[i];
            if (role === "*" || role === "admin") {
                return true;
            }
            if (kvmRoles.indexOf(role) !== -1) {
                return true;
            }
        }
        return false;
    }

    // --- Helper 4: Parse Tool Permissions Requirement ---
    function determineRequiredScope(mcpMethod, toolName, kvmUserRoles, kvmAgentRoles) {
        if (mcpMethod === "tools/list" || mcpMethod === "server/discover" || mcpMethod === "initialize" || mcpMethod === "notifications/initialized") {
            return "read";
        }
        if ((kvmUserRoles && hasScopeCapability(kvmUserRoles, "write")) ||
            (kvmAgentRoles && hasScopeCapability(kvmAgentRoles, "write"))) {
            return "write";
        }
        if ((kvmUserRoles && hasScopeCapability(kvmUserRoles, "read")) ||
            (kvmAgentRoles && hasScopeCapability(kvmAgentRoles, "read"))) {
            return "read";
        }

        var name = String(toolName || "").toLowerCase();
        var stripped = name.replace(/^corp_acme_[a-z0-9]+_/, "");

        var writePatterns = [
            "write", "create", "update", "delete", "remove", "modify", "issue",
            "provision", "cancel", "terminate", "activate", "deactivate", "suspend",
            "resume", "set", "reset", "change", "assign", "revoke", "post", "put",
            "patch", "transfer", "refund", "adjust", "add", "insert", "upsert"
        ];

        for (var i = 0; i < writePatterns.length; i++) {
            var kw = writePatterns[i];
            var regex = new RegExp("(^|[_\\-\\.])" + kw + "([_\\-\\.]|[a-z0-9]*|$)", "i");
            if (stripped.indexOf("_" + kw) !== -1 || stripped.indexOf(kw + "_") !== -1 || stripped.indexOf(kw) === 0 || regex.test(stripped)) {
                return "write";
            }
        }
        return "read";
    }

    // --- Step 1: Extract Context Variables ---
    var rawUserJwtRoles = context.getVariable("jwt.VerifyJWT-User.decoded.claim.roles") || "";
    var rawAgentJwtRoles = context.getVariable("jwt.VerifyJWT-Agent.decoded.claim.roles") || "";

    // Config whitelists retrieved from KVM
    var rawKvmUserRoles = context.getVariable("flow.user_roles") || "";
    var rawKvmAgentRoles = context.getVariable("flow.agent_roles") || "";

    var mcpMethod = context.getVariable("flow.mcp_method") || "tools/call";
    var toolName = context.getVariable("flow.mcp_tool_name") || "";
    var pathSuffix = context.getVariable("proxy.pathsuffix") || "";
    var isAuthzCheckEndpoint = (pathSuffix.indexOf("/authz/check") === 0);

    // --- Step 2: Parse and Normalize ---
    var userJwtRoles = parseRoles(rawUserJwtRoles);
    var agentJwtRoles = parseRoles(rawAgentJwtRoles);
    var kvmUserRoles = parseRoles(rawKvmUserRoles);
    var kvmAgentRoles = parseRoles(rawKvmAgentRoles);

    // --- Step 3: Always Compute Bi-Directional Intersection (Pu ∩ Pa) First ---
    var intersectedRoles = [];
    for (var i = 0; i < userJwtRoles.length; i++) {
        var uRole = userJwtRoles[i];
        if (agentJwtRoles.indexOf(uRole) !== -1 && intersectedRoles.indexOf(uRole) === -1) {
            intersectedRoles.push(uRole);
        }
    }

    var canonicalScopes = ["read", "write"];
    for (var k = 0; k < canonicalScopes.length; k++) {
        var s = canonicalScopes[k];
        if (hasScopeCapability(userJwtRoles, s) && hasScopeCapability(agentJwtRoles, s)) {
            if (intersectedRoles.indexOf(s) === -1) {
                intersectedRoles.push(s);
            }
        }
    }

    // Ensure non-empty string for GenerateJWT-OBO even if intersection is empty ("none")
    var effectivePermissionsStr = intersectedRoles.length > 0 ? intersectedRoles.join(" ") : "none";
    var requiredScope = determineRequiredScope(mcpMethod, toolName, kvmUserRoles, kvmAgentRoles);

    var isDiscoveryOrInit = (
        mcpMethod === "tools/list" ||
        mcpMethod === "server/discover" ||
        mcpMethod === "initialize" ||
        mcpMethod === "notifications/initialized"
    );

    var decision = "DENIED";
    var gatingIdentity = "NONE";
    var reason = "";

    if (isAuthzCheckEndpoint && !toolName) {
        // Stateless Security Helper (/obo/authz/check) without a specific MCP tool name:
        // Verify that the User and Agent share a non-empty permission intersection (Pu ∩ Pa != ∅).
        if (intersectedRoles.length > 0) {
            decision = "PERMITTED";
            gatingIdentity = "EFFECTIVE_INTERSECTION";
            reason = "Permitted: Stateless Double-Chain Trust validation succeeded with effective permissions [" + effectivePermissionsStr + "].";
        } else {
            decision = "DENIED";
            if (hasScopeCapability(userJwtRoles, "write") && !hasScopeCapability(agentJwtRoles, "write")) {
                gatingIdentity = "AGENT_CEILING";
            } else if (!hasScopeCapability(userJwtRoles, "write") && hasScopeCapability(agentJwtRoles, "write")) {
                gatingIdentity = "USER_CEILING";
            } else {
                gatingIdentity = "EMPTY_ROLE_INTERSECTION";
            }
            reason = "Denied: Disjoint permissions between End-User [" + userJwtRoles.join(", ") + "] and Agent [" + agentJwtRoles.join(", ") + "] resulted in an empty intersection (Pu ∩ Pa = none).";
        }
    } else if (isDiscoveryOrInit) {
        decision = "PERMITTED";
        gatingIdentity = "EFFECTIVE_INTERSECTION";
        reason = "Permitted: MCP session/discovery method '" + mcpMethod + "' authorized with effective permissions [" + effectivePermissionsStr + "].";
    } else {
        // --- Step 4: KVM Alignment & Tool Scope Gating ---
        var isUserKvmValid = validateAgainstKvmWhitelist(userJwtRoles, kvmUserRoles);
        var isAgentKvmValid = validateAgainstKvmWhitelist(agentJwtRoles, kvmAgentRoles);

        var userHasRequired = hasScopeCapability(userJwtRoles, requiredScope);
        var agentHasRequired = hasScopeCapability(agentJwtRoles, requiredScope);
        var effectiveHasRequired = userHasRequired && agentHasRequired;

        if (kvmUserRoles.length === 0 || kvmAgentRoles.length === 0) {
            decision = "DENIED";
            gatingIdentity = "KVM_GATING_CEILING";
            reason = "Configuration Error: Allowed roles from KVM are empty.";
        } else if (isUserKvmValid && isAgentKvmValid && effectiveHasRequired) {
            decision = "PERMITTED";
            gatingIdentity = "EFFECTIVE_INTERSECTION";
            reason = "Permitted: Both End-User and Agent possess required '" + requiredScope + "' capability in intersection (Pu ∩ Pa).";
        } else if ((userHasRequired || isUserKvmValid) && (!agentHasRequired || !isAgentKvmValid)) {
            decision = "DENIED";
            gatingIdentity = "AGENT_CEILING";
            reason = "Scenario A Violation: End-User possesses '" + requiredScope + "', but the Agent ceiling restricts execution to [" + agentJwtRoles.join(", ") + "].";
        } else if ((!userHasRequired || !isUserKvmValid) && (agentHasRequired || isAgentKvmValid)) {
            decision = "DENIED";
            gatingIdentity = "USER_CEILING";
            reason = "Scenario B Violation: Agent possesses '" + requiredScope + "', but the End-User ceiling restricts execution to [" + userJwtRoles.join(", ") + "].";
        } else {
            decision = "DENIED";
            gatingIdentity = "KVM_GATING_CEILING";
            reason = "KVM Validation Failure: Neither End-User [" + userJwtRoles.join(", ") + "] nor Agent [" + agentJwtRoles.join(", ") + "] aligned with required '" + requiredScope + "' scope in KVM.";
        }
    }

    // --- Step 5: Export Flow Variables ---
    context.setVariable("flow.effective_permissions", effectivePermissionsStr);
    context.setVariable("flow.required_scope", requiredScope);
    context.setVariable("flow.authz.decision", decision);
    context.setVariable("flow.authz.gating_identity", gatingIdentity);
    context.setVariable("flow.authz.reason", reason);
    context.setVariable("flow.decision", decision);
    context.setVariable("flow.gating_identity", gatingIdentity);
})();