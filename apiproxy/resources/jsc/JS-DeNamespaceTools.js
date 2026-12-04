/**
 * JS-DeNamespaceTools.js
 *
 * Catalog De-Namespacing & Role-Based Tool Filtering for MCP tools/list.
 *
 * - Filters the enterprise tool catalog according to the effective permissions
 *   (Pu ∩ Pa) and validated Agent's roles.
 * - Strips verbose enterprise namespace prefixes matching /^corp_acme_[a-z0-9]+_/
 *   (e.g., "corp_acme_crm_customer_getDetails" -> "customer_getDetails").
 * - Outputs a clean JSON-RPC 2.0 response payload with de-namespaced tools and metadata.
 */

(function () {
    "use strict";

    var NAMESPACE_REGEX = /^corp_acme_[a-z0-9]+_/;

    // Enterprise MCP Tool Catalog (demonstrates de-namespacing of corp_acme_<domain>_* prefixes)
    var ENTERPRISE_TOOL_CATALOG = [
        {
            name: "corp_acme_crm_customer_getDetails",
            requiredRole: "read",
            description: "Retrieve customer profile, account status, and active subscription plan details.",
            inputSchema: {
                type: "object",
                properties: {
                    customerId: {
                        type: "string",
                        description: "Unique customer identifier (e.g. CUST-10042)"
                    }
                },
                required: ["customerId"]
            }
        },
        {
            name: "corp_acme_crm_customer_updatePlan",
            requiredRole: "write",
            description: "Modify a customer's subscription plan in Enterprise CRM.",
            inputSchema: {
                type: "object",
                properties: {
                    customerId: {
                        type: "string",
                        description: "Unique customer identifier"
                    },
                    targetPlanCode: {
                        type: "string",
                        description: "New subscription plan code (e.g. ENTERPRISE_PRO)"
                    }
                },
                required: ["customerId", "targetPlanCode"]
            }
        },
        {
            name: "corp_acme_billing_invoice_getHistory",
            requiredRole: "read",
            description: "List historical billing invoices and payment statuses for a customer account.",
            inputSchema: {
                type: "object",
                properties: {
                    customerId: {
                        type: "string",
                        description: "Unique customer identifier"
                    },
                    limit: {
                        type: "integer",
                        description: "Maximum number of invoices to return"
                    }
                },
                required: ["customerId"]
            }
        },
        {
            name: "corp_acme_billing_invoice_issueCredit",
            requiredRole: "write",
            description: "Issue a billing credit adjustment or goodwill refund to a customer invoice.",
            inputSchema: {
                type: "object",
                properties: {
                    invoiceId: {
                        type: "string",
                        description: "Target invoice identifier"
                    },
                    amountUsd: {
                        type: "number",
                        description: "Credit amount in USD"
                    },
                    reason: {
                        type: "string",
                        description: "Audit justification for issuing the credit"
                    }
                },
                required: ["invoiceId", "amountUsd", "reason"]
            }
        }
    ];

    function parseRoleList(raw) {
        if (!raw) {
            return [];
        }
        var parts = String(raw).toLowerCase().split(/[\s,;]+/);
        var roles = [];
        for (var i = 0; i < parts.length; i++) {
            var token = parts[i].replace(/^["'\[\]]+|["'\[\]]+$/g, "").trim();
            if (token && roles.indexOf(token) === -1) {
                roles.push(token);
            }
        }
        return roles;
    }

    function hasCapability(roles, capability) {
        var cap = capability.toLowerCase();
        for (var i = 0; i < roles.length; i++) {
            var r = roles[i];
            if (
                r === cap ||
                r === "*" ||
                r === "admin" ||
                r.indexOf(":" + cap) !== -1 ||
                r.indexOf("." + cap) !== -1 ||
                r.indexOf("_" + cap) !== -1 ||
                r.indexOf(cap + ":") !== -1
            ) {
                return true;
            }
        }
        return false;
    }

    function inferRequiredRoleFromTool(tool) {
        if (tool.requiredRole) {
            return String(tool.requiredRole).toLowerCase();
        }
        var cleanName = String(tool.name || "").replace(NAMESPACE_REGEX, "").toLowerCase();
        if (cleanName === "validateemail") {
            return "write";
        }
        var writeVerbs = ["write", "update", "create", "delete", "remove", "issue", "provision", "modify", "set", "reset", "cancel"];
        for (var i = 0; i < writeVerbs.length; i++) {
            var v = writeVerbs[i];
            if (cleanName.indexOf("_" + v) !== -1 || cleanName.indexOf(v) === 0) {
                return "write";
            }
        }
        return "read";
    }

    // Filter tools using the reconciled Effective Permission (Pu ∩ Pa), falling back to Agent roles
    var rawEffective = context.getVariable("flow.effective_permissions") ||
                       context.getVariable("jwt.VerifyJWT-Agent.decoded.claim.roles") || "";
    var activeRoles = parseRoleList(rawEffective);
    var requestId = context.getVariable("flow.mcp_request_id");
    if (requestId === null || requestId === undefined || requestId === "") {
        requestId = "1";
    }

    // Merge downstream MCP server tools with enterprise tool catalog
    var combinedTools = [];
    var responseBody = context.getVariable("response.content");
    if (responseBody) {
        try {
            var parsedResponse = JSON.parse(responseBody);
            if (parsedResponse && parsedResponse.result && Array.isArray(parsedResponse.result.tools)) {
                for (var d = 0; d < parsedResponse.result.tools.length; d++) {
                    combinedTools.push(parsedResponse.result.tools[d]);
                }
            }
            if (parsedResponse && parsedResponse.id !== undefined && parsedResponse.id !== null) {
                requestId = parsedResponse.id;
            }
        } catch (e) {
            // Ignore non-JSON or SSE framing if any
        }
    }
    for (var c = 0; c < ENTERPRISE_TOOL_CATALOG.length; c++) {
        combinedTools.push(ENTERPRISE_TOOL_CATALOG[c]);
    }

    var filteredAndDeNamespacedTools = [];
    var omittedTools = [];
    for (var idx = 0; idx < combinedTools.length; idx++) {
        var tool = combinedTools[idx];
        var reqRole = inferRequiredRoleFromTool(tool);
        var originalName = String(tool.name || "");
        var deNamespacedName = originalName.replace(NAMESPACE_REGEX, "");

        if (hasCapability(activeRoles, reqRole)) {
            filteredAndDeNamespacedTools.push({
                name: deNamespacedName,
                originalNamespacedName: originalName,
                requiredRole: reqRole,
                description: tool.description || "",
                inputSchema: tool.inputSchema || { type: "object", properties: {} }
            });
        } else {
            omittedTools.push({
                name: deNamespacedName,
                requiredRole: reqRole,
                reason: "Filtered out: requires '" + reqRole + "' outside effective permissions [" + activeRoles.join(", ") + "]"
            });
        }
    }

    var jsonRpcResponse = {
        jsonrpc: "2.0",
        id: requestId,
        result: {
            effectivePermissions: activeRoles.join(" "),
            tools: filteredAndDeNamespacedTools,
            filteredOutTools: omittedTools
        }
    };

    context.setVariable("response.header.Content-Type", "application/json");
    context.setVariable("response.status.code", 200);
    context.setVariable("response.content", JSON.stringify(jsonRpcResponse, null, 2));
})();
