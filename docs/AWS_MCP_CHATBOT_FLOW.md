# AWS MCP chatbot: request flow

`packages/aws-chatbot` signs a user in with Okta, trades that session for an ID-JAG (Cross App Access), trades the ID-JAG for an AWS MCP access token, then runs chat tool calls against the AWS MCP Server as one IAM role.

```mermaid
sequenceDiagram
  autonumber
  actor U as User (browser)
  participant C as Chatbot<br/>Express :3600
  participant O as Okta org<br/>demo-hpe-agent-control.oktapreview.com
  participant A as AWS Sign-In OAuth<br/>us-west-2.oauth.signin.aws
  participant M as AWS MCP Server<br/>aws-mcp.us-west-2.api.aws/mcp
  participant L as Claude on Bedrock

  Note over U,L: 1. Sign in (OIDC authorization code with PKCE)
  U->>C: GET /login
  C-->>U: 302 to Okta /oauth2/v1/authorize<br/>scope: openid profile email offline_access
  U->>O: authenticate
  O-->>U: 302 to /callback with code
  U->>C: GET /callback?code=...
  C->>O: POST /oauth2/v1/token<br/>code + PKCE verifier + client secret
  O-->>C: id_token + refresh_token<br/>kept in the server-side session only

  Note over U,L: 2. Connect: cross-app access, no consent screen
  U->>C: POST /api/xaa/connect
  C->>A: GET /.well-known/oauth-authorization-server (cached)
  A-->>C: token_endpoint = /v1/token
  C->>O: POST /oauth2/v1/token<br/>grant_type=token-exchange, requested_token_type=id-jag<br/>subject_token = refresh_token<br/>audience = https://us-west-2.oauth.signin.aws<br/>resource = https://aws-mcp.us-west-2.api.aws/mcp<br/>client auth = client secret
  Note over O: Okta XAA policy: AWSAgent has a connection to the<br/>AWS MCP app, resource identifier and client ID match,<br/>user is assigned. Signs the ID-JAG.
  O-->>C: ID-JAG, valid 5 min<br/>iss = Okta org, aud = AWS Sign-In, sub = user<br/>aud_tenant = role ARN, client_id, resource, act
  C->>A: POST /v1/token (no client auth)<br/>grant_type=jwt-bearer, assertion = ID-JAG<br/>client_id = arn:aws:signin:::external-client/jwt-bearer/...
  Note over A: Per AWS docs: checks signature, issuer and audience against<br/>the IAM OIDC provider, applies the role trust policy,<br/>assumes the role named in aud_tenant.
  A-->>C: access_token, about 1 hour, no refresh token
  C->>M: MCP initialize + tools/list<br/>Authorization: Bearer access_token
  M-->>C: tool list
  C-->>U: trace + tools (shown in the sidebar)

  Note over U,L: 3. Chat
  U->>C: POST /api/chat
  opt no token or under 60 s left, or MCP returns 401
    C->>O: repeat step 2 (new ID-JAG each time, single use)
    C->>A: exchange the new ID-JAG
  end
  C->>M: connect + tools/list
  C->>L: user message, history, tool schemas
  loop up to 8 rounds while the model requests tools
    L-->>C: tool_use
    C->>M: tools/call with Bearer access_token
    M-->>C: result, run with the role's permissions
    C->>L: tool_result
  end
  L-->>C: final text
  C-->>U: reply + tool-call log
```

## Values that must be identical

| Value | Where it is set |
|---|---|
| `https://us-west-2.oauth.signin.aws` | IAM OIDC provider Audience; role trust policy `aud` condition; Okta AWS MCP app, Cross App Access, Issuer URL; `.env` `AWS_MCP_AUTH_ISSUER` |
| `arn:aws:iam::<account>:role/OktaAWSMCPAgentRole` | Okta AWS MCP app, Cross App Access, Audience/tenant ID (arrives as `aud_tenant`) |
| `https://aws-mcp.us-west-2.api.aws/mcp` | Okta AWSAgent connection, Resource identifier; `.env` `AWS_MCP_URL` |
| `arn:aws:signin:::external-client/jwt-bearer/<agent id>` | Okta AWSAgent connection, client ID registered in AWS MCP; `.env` `AWS_MCP_AGENT_CLIENT_ID` |
| `https://<org>.oktapreview.com` | IAM OIDC provider URL; `.env` `OKTA_ISSUER` |

`AWS_AGENT_CLIENT_ID` is separate: it is Okta's own client ID for the AWSAgent app.
