# Kong AI Gateway: what it is and how this project uses it

Kong (Konnect control plane `hpe-gateway`, one Docker data-plane node on EC2 `kong-ai-gateway`, `18.216.235.230`) fronts two
different things for this demo. They are separate Kong entities and fail independently.

| | LLM calls (Models/Providers) | Order Portal MCP (MCP Servers) |
|---|---|---|
| Purpose | Apps call Claude on Bedrock *through* Kong; Kong holds the real Bedrock key | Agent's MCP tool calls go through Kong, which validates the XAA token and enforces per-tool scope ACLs |
| Entity | Model `bedrock-claude` + Provider `bedrock-claude` (Amazon Bedrock, API-key auth) | MCP server `hpe-order-portal-mcp` (Passthrough listener) |
| Route | `http://18.216.235.230:8000/ai` | `http://18.216.235.230:8000/mcp` -> upstream `https://portal.3.17.100.182.sslip.io` |
| Callers | `agent-bridge` (`BRIDGE_LLM_*`), `agent-kong` (`AGENT_KONG_LLM_*`) | `agent-kong` (`KONG_RETAIL_MCP_URL`) |

## The LLM API

Anthropic Messages format. The Anthropic SDK appends `/v1/messages` to the base URL, so the apps only configure `.../ai`.

```bash
curl -X POST "http://18.216.235.230:8000/ai/v1/messages" \
  -H 'Content-Type: application/json' \
  -d '{"model": "claude-haiku", "max_tokens": 50,
       "messages": [{"role": "user", "content": "Say hello in exactly 5 words."}]}'
```

Rules learned the hard way:
- **`model` must be the model's alias (`claude-haiku`)**, not the model record's name (`bedrock-claude`) and not the Bedrock id
  (`anthropic.claude-haiku-4-5`). A non-matching value is not rejected as "unknown model": Kong falls back to an internal placeholder
  host (`ai-gateway.upstream.local`) and returns `503 {"message":"name resolution failed"}`. That looks exactly like a DNS fault and
  is not one. (We spent a long time on DNS/Docker/resolver before Kong support pointed this out.)
- **Only `/v1/messages` works** for this model on the Mantle endpoint. `/v1/chat/completions` and `/v1/responses` return
  `400 ... does not support the '/v1/...' API`.
- **No client credential is needed.** Kong injects the Bedrock key. The apps send a placeholder (`held-by-the-kong-gateway`).
- The Provider's key is an `Authorization: Bearer <Bedrock API key>` header, set in Models > Providers > bedrock-claude (Rotate header value).
  Bedrock keys are short-lived; `401 "The security token included in the request is invalid"` means that stored key expired.
- Model target: Region `us-east-2`, Endpoint type Mantle (`https://bedrock-mantle.us-east-2.api.aws`), model `anthropic.claude-haiku-4-5`.

## Error cheat sheet

| Response | Meaning |
|---|---|
| `503 name resolution failed` | `model` is not the Kong alias (see above). Check the DNS only after this. |
| `401 security token ... invalid` | Bedrock key stored in the Provider is wrong/expired. Rotate it. |
| `400 does not support the '/v1/...' API` | Wrong API format; use `/v1/messages`. |
| timeout on port 8000 | Security group `kong-gateway-sg` blocks the caller. `hpe-xaa-demo-sg` (the app box) is allowed; other sources need a rule. |

## What we did (summary)

1. Restored the lost `.env` (EC2 copy) and re-enabled agent-bridge's LLM-via-Kong (`BRIDGE_LLM_BASE_URL`, `BRIDGE_LLM_MODEL=claude-haiku`).
2. Built `packages/agent-kong`: the Direct-XAA agent from `packages/agent`, but the final MCP call goes through Kong. Kong validates the
   retail-auth token (OIDC auth strategy, Bearer only, no sessions) and enforces per-tool scope ACLs
   (`Evaluate against: OAuth access token`, claim `.scope | split(" ")`, per-tool allow = the scope each tool needs).
   Verified end to end: `list_orders` returned real orders through Kong.
3. Settings that mattered on the MCP server: Upstream URL is the bare host (`https://portal.3.17.100.182.sslip.io`) and Base path is `/mcp`,
   because Kong concatenates upstream path + incoming path; **Preserve host ON** so Caddy sees the right Host and serves its public `/mcp` block.
4. `agent-kong`'s LLM calls now go through Kong too (`AGENT_KONG_LLM_BASE_URL`, `AGENT_KONG_LLM_MODEL`).
5. Debugging note: the "distroless" Kong image has no shell tools. Test from outside with
   `docker run --rm --network container:<kong> busybox nslookup ...`. Env vars can't be changed on a running container; recreate it
   with Konnect's generated `docker run` command (it carries the cluster cert; edit that command in a file, never retype the cert).

## Open items
- The MCP server's auth strategy (`RETAIL_AUTH_ISSUER`) was deleted during testing: the MCP route currently has no auth/ACL until rebuilt.
- Close the temporary `0.0.0.0/0` rule on port 8000 and keep SSH restricted to known IPs.
- The container currently runs with an unnecessary `KONG_DNS_RESOLVER=172.31.0.2`; harmless.

---

# Part 2: tool authorization by token scope (OPA) in front of the Order Portal MCP

Flow (`packages/agent-kong/agent-kong-mcp.png`): the agent does Direct XAA itself (Okta ID-JAG -> retail-auth access token), sends the
tool call with that token to Kong, Kong validates the token and asks OPA whether this tool is allowed for the token's scopes, then forwards
the **same token** to the portal, which re-validates it. Kong never exchanges or re-mints anything (Kong "flavor A", test cases UC1-A + UC3).
Kong's own guides: `https://fc86dcf91332.us.kongportals.com/guides/test-cases` (UC1-A = validate and forward, UC3 = policy decision by OPA).

`agent-kong` needs no code change for this: it already sends the MCP call, with the access token, to `KONG_RETAIL_MCP_URL`. Everything is Kong/OPA side.

## 1. Rebuild the OIDC auth strategy (it was deleted during testing)
Name `RETAIL_AUTH_ISSUER`, type OpenID Connect, **External auth server**:
- Issuer `https://auth.3.17.100.182.sslip.io` (retail-auth), Authentication methods **Bearer access token only**, Session management **Do not use sessions**
- Authorization tab: Audience required `https://portal.3.17.100.182.sslip.io/mcp`
- Kong's UC1-A also sets: credential claim `sub`, consumer/consumer-group optional **on** (we have no Kong consumers), hide credentials **off** (the token must reach the portal), leeway 5 s
- Attach it on the MCP server `hpe-order-portal-mcp` > Authentication > Auth strategy.
Troubleshooting from Kong: `invalid iat claim` = data-plane clock behind; `suitable jwk was not found` = wrong issuer; `required audience are missing` = audience mismatch.

## 2. Run OPA next to the Kong container (on `kong-ai-gateway` EC2)
Files are in `packages/agent-kong/opa/`: `scope_policy.rego` (rules), `data.json` (tool -> required scope, same table as retail-portal's `tools.ts`; plus `blocked_agents`),
`scope_policy_test.rego` (unit tests). Copy the first two to `/opt/opa/` on the box, then:
```bash
sudo docker run -d --name opa --restart unless-stopped \
  -p 172.17.0.1:8181:8181 -v /opt/opa:/policy:ro \
  openpolicyagent/opa:latest run --server --addr :8181 --set decision_logs.console=true \
  /policy/scope_policy.rego /policy/data.json
```
Publishing on `172.17.0.1` (the Docker bridge) keeps OPA unreachable from outside the instance, while the Kong container can reach it at `172.17.0.1:8181`.
Check from Kong's network namespace (the Kong image has no tools): `sudo docker run --rm --network container:<kong> busybox wget -qO- http://172.17.0.1:8181/health`.
Kong's own guide example uses port 18181 in the policy but 8181 for OPA; make both the same (8181 here).
Run the unit tests anywhere OPA is installed: `opa test packages/agent-kong/opa -v`.

## 3. Create the `opa` policy and attach it to the MCP server
Policy (type `opa`, name `retail-opa-scope`), values per Kong's UC3: `opa_protocol http`, `opa_host 172.17.0.1`, `opa_port 8181`,
`opa_path /v1/data/retail/mcp/decision`, `include_parsed_json_body_in_opa_input true`, `include_consumer_in_opa_input true`, all other `include_*` false.
Attach: MCP server `policies: ["retail-opa-scope"]`. If the MCP server page has no Policies field, set it through the Konnect API
(`PUT https://us.api.konghq.com/v1/ai-gateways/<gateway id>/mcp-servers/hpe-order-portal-mcp` with the existing body plus `policies`).
Order: auth strategy first (no token = 401, OPA never asked), then OPA. If OPA is unreachable Kong returns 500 and does not forward.
Then **remove the native per-tool ACLs** on the MCP server (Tools section / Default tool ACLs) so OPA is the single decision point; OPA's refusals start with "Refused by policy".

## 4. How the policy decides
- Kong gives OPA the request, including `input.request.http.headers.authorization` and the parsed JSON-RPC body (`parsed_body.method`, `parsed_body.params.name`).
- OPA does not get validated claims from Kong: the Rego decodes the bearer token (`io.jwt.decode`, no signature check, Kong already did it) and reads `scope` (space-separated string; an Okta-style `scp` array also works) and `client_id`.
- `tools/call`: allowed only if `data.retail.tool_scopes[<tool>]` is in the token's scopes. Unknown tool = deny. `initialize`, `tools/list`, other methods and GET/DELETE stream requests pass for an identified agent. Batches/non-JSON bodies = default deny.
- Kill switch: add an agent `client_id` to `blocked_agents` in `data.json` (restart OPA, or push data through its data API).
- `tools/list` is not filtered, so the app's "tools Kong exposes" panel still lists every tool; a denied one fails at call time with the 403 message.

## 5. Test
Set `AGENT_KONG_SCOPES=products:read inventory:read orders:read customers:read returns:read` (read-only), restart agent-kong, **Run Direct XAA**:
- "Which orders are still processing?" -> allowed (`list_orders` needs `orders:read`)
- "Cancel order SO-10005" -> 403 `Refused by policy: tool cancel_order requires scope orders:write` (shown in the tool-call accordion)
Remove the override (full scopes) and the same cancel request goes through. Kong's expected results: no token 401, tampered token 401, wrong audience 403, OPA unreachable 500.
