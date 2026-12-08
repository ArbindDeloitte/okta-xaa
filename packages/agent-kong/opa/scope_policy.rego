# Per-tool authorization for the Retail Portal MCP server, decided from the access token's scope claim.
# Kong's `opa` policy sends the request (headers + parsed JSON-RPC body) here AFTER the OIDC auth strategy has
# already verified signature, issuer, audience and expiry, so this policy only decodes the token, it does not verify it.
package retail.mcp

import rego.v1

default decision := {"allow": false, "status": 403, "message": "Refused by policy: no rule allows this request"}

http := input.request.http

bearer := substring(http.headers.authorization, 7, -1) if startswith(lower(http.headers.authorization), "bearer ")

claims := payload if {
  [_, payload, _] := io.jwt.decode(bearer)
}

# retail-auth issues `scope` as one space-separated string; Okta-native tokens use a `scp` array. Accept both.
scopes contains s if {
  some s in split(claims.scope, " ")
  s != ""
}

scopes contains s if some s in claims.scp

# The calling agent: retail-auth puts it in `client_id`; Okta-issued tokens (Okta's own authorization server) use `cid`.
# `client_id` wins when both exist, so tokens that worked before are decided exactly as before.
agent := claims.client_id

agent := claims.cid if not claims.client_id

# Kill switch (like Kong UC4): put an agent client_id (or Okta cid) in data.retail.blocked_agents.
agent_blocked if agent in data.retail.blocked_agents

# Only a single JSON-RPC object is understood; batches (arrays) and non-JSON bodies fall through to the default deny.
rpc := http.parsed_body if is_object(http.parsed_body)

tool := rpc.params.name if rpc.method == "tools/call"

# initialize, tools/list, notifications... carry no tool; let them through for an identified agent.
other_method if {
  rpc.method != "tools/call"
  is_string(agent)
}

# Streamable-HTTP clients also open GET (SSE) and DELETE (end session) with no body.
stream_request if {
  http.method in {"GET", "DELETE"}
  is_string(agent)
}

required := data.retail.tool_scopes[tool]

tool_permitted if required in scopes

decision := {"allow": false, "status": 403, "message": "Refused by policy: the agent is blocked"} if agent_blocked
else := {"allow": true} if other_method
else := {"allow": true} if stream_request
else := {"allow": true} if tool_permitted
else := {"allow": false, "status": 403, "message": sprintf("Refused by policy: tool %s requires scope %s", [tool, required])} if required
else := {"allow": false, "status": 403, "message": sprintf("Refused by policy: tool %s is not known to this policy", [tool])} if tool
