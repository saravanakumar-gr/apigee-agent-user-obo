/**
 * JS-PrepareActorClaim.js
 *
 * RFC 8693 Actor Claim Construction:
 * Constructs the RFC 8693 nested "act" (Actor) claim JSON structure
 * containing the validated Agent ID ("sub") and Google issuer ("iss").
 */

(function () {
    "use strict";

    var agentId = context.getVariable("jwt.VerifyJWT-Agent.decoded.claim.agent_id") ||
                  context.getVariable("jwt.VerifyJWT-Agent.decoded.claim.sub") ||
                  "unknown-agent";

    var actorClaimObject = {
        sub: String(agentId),
        iss: "https://accounts.google.com"
    };

    context.setVariable("flow.jwt.actor_claim", JSON.stringify(actorClaimObject));
})();
