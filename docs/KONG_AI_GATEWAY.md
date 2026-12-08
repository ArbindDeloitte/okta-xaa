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
In the agent-kong UI pick **Read-only** (`orders:read products:read`) under "Access for this session", then **Run Direct XAA**:
- "Which orders are still processing?" -> allowed (`list_orders` needs `orders:read`)
- "Cancel order SO-10005" -> the tool call shows a red "BLOCKED BY KONG POLICY · 403" chip with `Refused by policy: tool cancel_order requires scope orders:write`
Pick **Full access** and **Reconnect**: the same cancel request goes through. Kong's expected results: no token 401, tampered token 401, wrong audience 403, OPA unreachable 500.

The portal hides write tools from a read-only token, so the model would never attempt `cancel_order` by itself. agent-kong keeps the portal's full tool list in `packages/agent-kong/src/catalog.ts` and offers it to the model (`AGENT_KONG_ADVERTISE_ALL_TOOLS=false` turns this off), which is what lets the call reach Kong. Profiles are configurable with `AGENT_KONG_FULL_SCOPES` / `AGENT_KONG_READONLY_SCOPES`.

### Pre-flight check (run it before the client arrives)
The **Pre-flight check** button in the agent-kong sidebar opens a checklist that fills in live. Run it a few minutes before a demo: it finds a dead component while you can still fix it. It is "Connect, plus verify": it runs a fresh token exchange for the selected access profile, so afterwards the session is connected. Nothing is changed, and none of its calls appear in the history or the tally.

| Check | What it proves | Typical fix when it fails |
|---|---|---|
| Okta is reachable | Okta's discovery document answers | `OKTA_ISSUER` |
| Your sign-in can be exchanged | the session has a refresh token | sign out and in again |
| Cross App Access exchange | a fresh Okta -> ID-JAG -> Retail token works (warns if fewer scopes were granted than asked) | XAA connection in Okta, user assignment |
| Authorization server and keys | retail-auth metadata and JWKS answer | retail-auth service, `RETAIL_AUTH_ISSUER` |
| Retail Portal is up | its public resource metadata answers (warns if the resource differs from the token audience) | portal service, Caddy |
| MCP route is up and demands a token | Kong answers 401 without a token (warns if it answers 200: auth not enforced) | Konnect MCP server base path `/mcp`, Strip path OFF |
| Kong accepts the access token | a token just issued by retail-auth is not rejected (401) | auth strategy issuer, audience, JWKS |
| OPA policy is deciding | a `tools/call` for a tool that does not exist is refused with "not known to this policy". Only OPA can say that, and the call never reaches the portal | `sudo docker ps` for `opa` on the Kong box; policy host `172.17.0.1`, port `8181`; policy attached to the MCP server |
| Kong forwards allowed calls | `initialize` is forwarded to the portal and answered (catches Strip path / Preserve host mistakes) | upstream URL bare host, Strip path OFF, Preserve host OFF |
| Model answers through the gateway | a real one-token request to the LLM route succeeds | Bedrock key in Konnect, model alias `claude-haiku`, base URL ends `/ai` |

OPA listens only on the Kong box's Docker bridge, so the app cannot reach it directly; the unknown-tool probe through Kong is how it is tested. The only tool call the check ever sends is that probe. Code: `src/preflight.ts` (the checks) and `POST /api/preflight` in `src/index.ts` (streams progress as events).

### Choosing the authorization server (custom or Okta's own)
Above **Reconnect**, **Authorization server (step 3)** picks who turns the ID-JAG into the access token:
- **Custom authorization server** (default, unchanged): Retail Auth. Step 2 asks Okta for an ID-JAG for the Retail Auth issuer; step 3 is a `jwt-bearer` call to Retail Auth with the client id and secret. Tokens carry `scope` (a string) and `role`.
- **Okta authorization server**: Okta's own custom authorization server, the one `packages/xaa-probe` tests. Step 2 asks Okta for an ID-JAG for *that* server's issuer; step 3 is a `jwt-bearer` call to its token endpoint, authenticated with the agent's private key (`private_key_jwt`, no client secret). Tokens come from Okta and carry `scp` (an array) and `cid`, with no `role`. The diagram's third lane then reads "Okta AS", Step 3 is titled "Okta authorization server", and the status line says "via Okta AS".

It uses the probe's settings (`XAA_PROBE_TARGET_ISSUER`, `XAA_PROBE_AUDIENCE`), or `AGENT_KONG_OKTA_AS_ISSUER` / `AGENT_KONG_OKTA_AS_AUDIENCE`. If no issuer is set the option is shown disabled. The access profile still decides the scopes asked for. Switching server (or profile) starts a new conversation.

What has to be true for the Okta option to work end to end, none of which the app can do for you:
- **In Okta:** the agent app needs an enabled XAA connection (Authorization server type) to that server, and the server must define the scopes (it does for the seven retail scopes). If Okta refuses, Step 3 shows the exact error and says so.
- **At Kong:** the default MCP route's auth strategy trusts only the Retail Auth issuer, so it refuses an Okta-issued token with 401. Kong's guides never show two issuers on one MCP server nor say how several strategies combine, so do not stack a second strategy onto the working route. Instead build a **replica MCP server** with its own auth strategy, and point Okta mode at it:
  1. Auth strategy `OKTA_AS_ISSUER`: copy of `RETAIL_AUTH_ISSUER` (External auth server, same additional settings) with **Issuer** = the Okta authorization server's issuer and **Audience required** = the `aud` of the Okta access token (decode it in the Tokens panel).
  2. MCP server: a copy of `hpe-order-portal-mcp` with **exactly the same settings as the original except its path and strategy**: Upstream URL the bare host (`https://portal.3.17.100.182.sslip.io`), passthrough listener, forward client headers on, **Strip path OFF**, Preserve host OFF, Base path `/okta-mcp`, the `OKTA_AS_ISSUER` strategy, and the same `retail-opa-scope` OPA policy. This works because **the portal also serves its MCP endpoint at `/okta-mcp`** (an alias of `/mcp` with identical token validation: `PORTAL_EXTRA_MCP_PATHS`, default `/okta-mcp`, `none` to turn it off), so Kong never has to rewrite the path. On the EC2 box this needs two things besides deploying the portal change: add `/okta-mcp*` to the paths Caddy leaves public (next to `/mcp*`) and reload Caddy, then restart the portal. Check with `curl -i -X POST https://portal.3.17.100.182.sslip.io/okta-mcp`: it must answer `401 {"error":"invalid_request","error_description":"Missing bearer token"}` (a Basic-auth challenge means Caddy still protects the path).
  3. `.env`: `AGENT_KONG_OKTA_MCP_URL=http://<kong-host>:8000/okta-mcp`. Okta mode then sends its MCP calls to that route; the default route and the custom server are untouched. The "MCP call routed via" panel follows the radio buttons.
  Until the replica exists, the app reports that the exchange worked but Kong refused the token (the tokens stay copyable), and the pre-flight check says the same ("Kong accepts the access token" fails, with this advice, which changes once `AGENT_KONG_OKTA_MCP_URL` is set).
  **Reading Kong's answer on the Okta route** (the live panel shows each call's status and Kong's reply):
  - **401 `{"message":"Unauthorized"}`**: Kong does not accept the token at all. Check the strategy's **Issuer** (and that Kong can reach Okta's discovery document).
  - **403 `{"message":"Forbidden"}`**: the signature and issuer were accepted, but the strategy refused the token. The usual cause is **Audience required** not equal to the token's `aud`; the app prints the token's real `aud` in the error and in the pre-flight advice. This is not OPA, whose refusals read `Refused by policy: ...`. Other causes: a required scope or group on the strategy, or an ACL on the route. Every Kong reply carries `x-kong-request-id`, which can be looked up in Konnect's analytics/audit logs for the exact reason.
  - **403 `Refused by policy: ...`**: OPA is deciding. For `initialize` or `tools/list` that means the policy is not the updated one (it must read `cid` for Okta tokens).
  - **404 / 502**: the route's path or strip-path / upstream settings (the pre-flight row "Kong forwards allowed calls").
- **In the OPA policy** (when Kong accepts Okta tokens): the policy used to read the agent only from `client_id`, but Okta tokens carry `cid`, so `initialize`/`tools/list` would be refused for an unidentified agent. `scope_policy.rego` now falls back to `cid` when there is no `client_id` (`client_id` still wins, so every token that worked before is decided exactly as before; the block list works for either), and it already understood `scp` arrays. Five new tests cover it (17 in total). **It only takes effect once copied to the Kong box and OPA is restarted**: follow the "already running OPA" note in `docs/OPA_SETUP.html` (re-run steps 2b and 2d, then the tests, then `sudo docker restart opa`). The new Rego tests were written but could not be run where it was written, so the tests on the Kong box are the first real run: do not restart OPA if any fail.

### Tokens panel (show a client exactly what is exchanged)
The last panel in the agent-kong sidebar shows the signed-in user's own tokens, each with **Copy** and **Decode** (header and claims) and a live expiry countdown:
- **ID token**: the user's Okta sign-in token (available right after sign-in).
- **XAA token (ID-JAG)**: the identity assertion Okta issues in the token exchange (available after Run Direct XAA).
- **Access token**: the Retail Portal token that Kong and the portal check (available after Run Direct XAA).

The full token text stays hidden on screen until **Reveal** is pressed (Copy works either way), so a shared screen does not leak one by accident. The **refresh token is deliberately not offered**: it is long-lived and much more powerful than these. The tokens come from `GET /api/tokens`, which returns only the calling session's own tokens, signed-in users only, never cached. They are never written to the call history (that masks them, see below). Paste a copied token into jwt.io, or use it as `$TOKEN` in a cURL copied from the request viewer, to replay a call. They are real credentials that expire (ID-JAG 5 min, access token 10 min, ID token about an hour), but treat what is on screen as sensitive.

### Live call flow and call history
The agent app records every call it makes and draws how each request flowed:
- **Live panel** (right side of the main page, "Flow" button toggles it): updates as the calls happen. A sequence diagram of Agent, Okta, Retail Auth, Kong, OPA, Portal and Claude, with numbered arrows and the values of each step (scopes, tool and arguments, HTTP status, Kong headers, token counts, timings).
- **`/view`** (for example `https://agentkong.<host>/view`): every stored call, newest first, with filters (type, outcome), live updates, and the same diagram per call. Blocked calls are flagged. Signed-in users only.
- **Behind a proxy that holds the live stream back** (some corporate networks buffer Server-Sent Events, so nothing arrives until the connection closes): the pages notice that the stream's first `hello` event has not arrived within 4 s, drop it and poll every 1.5 s instead. The status then reads "Live (polling)" (main page) or "live · polling" (`/view`). Nothing to configure. On Caddy, `flush_interval -1` on the `reverse_proxy` and no `encode` for that site also helps.
- **What is real and what is inferred:** the token exchanges, LLM requests and MCP requests are observed (status, timings, Kong's `x-kong-*` headers). What happens inside Kong is inferred from the response and drawn dashed: a 401 means the auth strategy rejected the token (OPA not asked); a 403 `Refused by policy...` means OPA denied; a 2xx with `x-kong-upstream-latency` means OPA allowed and Kong forwarded it.
- **View the exact request and response:** every step that made an HTTP call (token exchanges, LLM requests, MCP requests to Kong, the demo reset) has a **⇄** button, and the stepper's caption has the same one. It opens the exact request that was sent and the exact response that came back: start line, every header, body (JSON pretty-printed, form fields one per line), with **Copy** and **Copy as cURL** (a masked token becomes `$TOKEN`). Kong's own headers (`x-kong-request-id`, `x-kong-upstream-latency`, ...) are in the response. Grey header lines are added by the HTTP client when it sends (Host, Content-Length).
- **Secrets are masked when the call is recorded**, not just when it is shown, so a token is never kept in the history. Masked: the `Authorization`, `X-Api-Key`, `Cookie` and `Set-Cookie` headers; the fields `access_token`, `refresh_token`, `id_token`, `client_secret`, `client_assertion`, `assertion`, `subject_token`, `actor_token`, `api_key`, `password`, `secret` in JSON and form bodies at any depth; and anything shaped like a JWT, wherever it appears. A masked value reads `<redacted JWT, 903 chars>`, and the viewer lists which values were masked. Everything else is exactly as sent/received. To make the real tokens readable (a demo where you want to show them), start the server with `AGENT_KONG_SHOW_SECRETS=true`; it is off by default and must not be left on, because the history is shared with every signed-in user.
- **Storage:** in memory only, newest 200 runs (`AGENT_KONG_MAX_RUNS`), lost on restart, "Clear history" on `/view`. Each body is cut at 20,000 characters. Token claims (scope, audience, role) are kept, because they are the point of the demo.
- Code: `src/trace.ts` (store + live stream), `src/instrument.ts` and `src/xaa.ts` (record the calls), `src/capture.ts` (the exact exchange and the masking), `public/flow.js` (diagram and viewer), `public/view.html`.

To test OPA without the UI (token read from OPA's decision log, run on the Kong box):
```bash
TOKEN=$(sudo docker logs opa --tail 50 2>&1 | grep -o 'Bearer [A-Za-z0-9._-]*' | tail -n1 | cut -d' ' -f2)
curl -i -X POST http://localhost:8000/mcp -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cancel_order","arguments":{}}}'
```
