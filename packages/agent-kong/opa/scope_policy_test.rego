package retail.mcp_test

import rego.v1

import data.retail.mcp

all_scopes := "products:read inventory:read orders:read customers:read orders:write returns:read returns:write"

# HS256 signing is only for building test tokens; the policy never verifies signatures (Kong did that already).
jwt(claims) := io.jwt.encode_sign({"alg": "HS256", "typ": "JWT"}, claims, {"kty": "oct", "k": "dGVzdA"})

call(scope, tool) := {"request": {"http": {
  "method": "POST",
  "headers": {"authorization": concat(" ", ["Bearer", jwt({"scope": scope, "client_id": "0oa15vur0mzBtAu3j1d8", "sub": "00u1"})])},
  "parsed_body": {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}},
}}}

test_read_tool_allowed_with_scope if {
  mcp.decision == {"allow": true} with input as call(all_scopes, "list_orders")
}

test_two_tools_share_one_scope if {
  mcp.decision == {"allow": true} with input as call("orders:read", "get_order")
}

test_write_tool_denied_without_scope if {
  d := mcp.decision with input as call("orders:read products:read", "cancel_order")
  d.allow == false
  d.status == 403
  d.message == "Refused by policy: tool cancel_order requires scope orders:write"
}

test_write_tool_allowed_with_scope if {
  mcp.decision == {"allow": true} with input as call("orders:read orders:write", "cancel_order")
}

test_scope_is_whole_word_not_substring if {
  d := mcp.decision with input as call("orders:readonly", "list_orders")
  d.allow == false
}

test_unknown_tool_denied if {
  d := mcp.decision with input as call(all_scopes, "drop_tables")
  d.allow == false
  d.message == "Refused by policy: tool drop_tables is not known to this policy"
}

test_okta_style_scp_array_accepted if {
  inp := {"request": {"http": {
    "method": "POST",
    "headers": {"authorization": concat(" ", ["Bearer", jwt({"scp": ["orders:read"], "client_id": "x"})])},
    "parsed_body": {"method": "tools/call", "params": {"name": "list_orders"}},
  }}}
  mcp.decision == {"allow": true} with input as inp
}

test_initialize_and_tools_list_pass if {
  every m in ["initialize", "tools/list", "notifications/initialized"] {
    inp := {"request": {"http": {
      "method": "POST",
      "headers": {"authorization": concat(" ", ["Bearer", jwt({"scope": "x", "client_id": "a"})])},
      "parsed_body": {"method": m},
    }}}
    mcp.decision == {"allow": true} with input as inp
  }
}

test_batch_body_denied if {
  inp := {"request": {"http": {
    "method": "POST",
    "headers": {"authorization": concat(" ", ["Bearer", jwt({"scope": all_scopes, "client_id": "a"})])},
    "parsed_body": [{"method": "tools/call", "params": {"name": "list_orders"}}],
  }}}
  mcp.decision.allow == false with input as inp
}

test_blocked_agent_refused_even_with_scope if {
  d := mcp.decision with input as call(all_scopes, "list_orders") with data.retail.blocked_agents as ["0oa15vur0mzBtAu3j1d8"]
  d.allow == false
  d.message == "Refused by policy: the agent is blocked"
}

test_get_stream_allowed_for_identified_agent if {
  inp := {"request": {"http": {
    "method": "GET",
    "headers": {"authorization": concat(" ", ["Bearer", jwt({"scope": "x", "client_id": "a"})])},
  }}}
  mcp.decision == {"allow": true} with input as inp
}

test_no_token_denied if {
  inp := {"request": {"http": {"method": "POST", "headers": {}, "parsed_body": {"method": "tools/call", "params": {"name": "list_orders"}}}}}
  mcp.decision.allow == false with input as inp
}
