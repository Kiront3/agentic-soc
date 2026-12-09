package soc.actions_test

import rego.v1

import data.soc.actions

ctx := {"severity": "high", "verdict": "malicious", "tool_calls": 0}

ext_ip := {"exists": true, "in_scope": true, "internal": false, "allowlisted": false, "reputation": "malicious"}

test_auto_block_malicious_ip if {
	d := actions.decision with input as {"agent": "containment", "tool": "block_ip", "args": {"duration_hours": 24}, "target": ext_ip, "context": ctx}
	d.allow
	not d.require_approval
}

test_never_block_internal_ip if {
	t := object.union(ext_ip, {"internal": true})
	d := actions.decision with input as {"agent": "containment", "tool": "block_ip", "args": {"duration_hours": 24}, "target": t, "context": ctx}
	not d.allow
}

test_disable_user_needs_human if {
	d := actions.decision with input as {"agent": "containment", "tool": "disable_user", "args": {}, "target": {"exists": true, "in_scope": true}, "context": ctx}
	d.allow
	d.require_approval
}

test_llm_cannot_approve if {
	c := object.union(ctx, {"approval": {"approved_by": "llm", "ref": "apr-x"}})
	d := actions.decision with input as {"agent": "containment", "tool": "disable_user", "args": {}, "target": {"exists": true, "in_scope": true}, "context": c}
	d.require_approval
}

test_human_approval_unlocks if {
	c := object.union(ctx, {"approval": {"approved_by": "sup-maria", "ref": "apr-x"}})
	d := actions.decision with input as {"agent": "containment", "tool": "disable_user", "args": {}, "target": {"exists": true, "in_scope": true}, "context": c}
	d.allow
	not d.require_approval
}

test_out_of_scope_denied if {
	d := actions.decision with input as {"agent": "containment", "tool": "isolate_host", "args": {}, "target": {"exists": true, "in_scope": false, "asset_criticality": "low"}, "context": ctx}
	not d.allow
}

test_triage_cannot_contain if {
	d := actions.decision with input as {"agent": "triage", "tool": "revoke_sessions", "args": {}, "target": {"exists": true, "in_scope": true}, "context": ctx}
	not d.allow
}

test_kill_switch if {
	d := actions.decision with input as {"agent": "containment", "tool": "revoke_sessions", "args": {}, "target": {"exists": true, "in_scope": true}, "context": ctx}
		with data.kill_switch.disabled_agents as ["containment"]
	not d.allow
}
