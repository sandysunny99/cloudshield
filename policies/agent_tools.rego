# Tool policy for CloudShield investigation agents (deny by default).
# Mirrors backend/vulnpipe/policy.py `_builtin`; the Python copy is used when
# OPA_URL is not set. Query: POST /v1/data/cloudshield/agent_tools/decision
package cloudshield.agent_tools

import rego.v1

agent_tools := {
	"researcher": {"osv_lookup"},
	"container_analyzer": {"sbom_lookup"},
	"threat_intel": {"kev_lookup", "epss_lookup"},
}

public_id(id) if regex.match(`^(?i)(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`, id)

in_scope(id) if upper(id) in {upper(v) | some v in input.scope.vuln_ids}

default decision := {"allow": false, "reason": "tool_not_allowed_for_agent"}

decision := {"allow": false, "reason": "budget_exhausted"} if {
	tool_allowed
	input.scope.calls >= input.scope.max_calls
}

decision := {"allow": true, "reason": "allowed"} if {
	tool_allowed
	input.scope.calls < input.scope.max_calls
	args_ok
}

decision := {"allow": false, "reason": "argument_outside_case_scope"} if {
	tool_allowed
	input.scope.calls < input.scope.max_calls
	not args_ok
}

tool_allowed if input.tool in agent_tools[input.agent]

args_ok if {
	input.tool == "osv_lookup"
	public_id(input.args.vuln_id)
	in_scope(input.args.vuln_id)
}

args_ok if {
	input.tool == "epss_lookup"
	public_id(input.args.cve_id)
	in_scope(input.args.cve_id)
}

args_ok if {
	input.tool == "kev_lookup"
	count(input.args.cve_ids) > 0
	every id in input.args.cve_ids {
		public_id(id)
		in_scope(id)
	}
}

args_ok if {
	input.tool == "sbom_lookup"
	input.args.image_id == input.scope.image_id
}
