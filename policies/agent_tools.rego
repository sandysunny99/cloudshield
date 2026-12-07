# Tool policy for CloudShield investigation agents (deny by default).
#
# Mirrors backend/vulnpipe/policy.py `_builtin` rule for rule, including the
# order of checks and the reason strings. backend/tests/test_policy_parity.py
# runs both on the same cases and fails on any difference.
#
# Query: POST /v1/data/cloudshield/agent_tools/decision
package cloudshield.agent_tools

import rego.v1

agent_tools := {
	"researcher": {"osv_lookup"},
	"container_analyzer": {"sbom_lookup"},
	"threat_intel": {"kev_lookup", "epss_lookup"},
}

args := object.get(input, "args", {}) if {
	is_object(object.get(input, "args", {}))
} else := {}

scope := object.get(input, "scope", {}) if {
	is_object(object.get(input, "scope", {}))
} else := {}

# Python truthiness, so `args.get("vuln_id") or args.get("cve_id") or ""` maps over exactly.
falsy(x) if x == null

falsy(x) if x == false

falsy(x) if x == ""

falsy(x) if x == 0

falsy(x) if {
	not is_string(x)
	not is_number(x)
	not is_boolean(x)
	not is_null(x)
	count(x) == 0
}

truthy(x) if not falsy(x)

public_id(id) if {
	is_string(id)
	regex.match(`^(?i)(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`, id)
}

scope_ids contains upper(v) if {
	some v in object.get(scope, "vuln_ids", [])
	is_string(v)
}

in_scope(id) if upper(id) in scope_ids

single_id := args.vuln_id if {
	truthy(object.get(args, "vuln_id", null))
} else := args.cve_id if {
	truthy(object.get(args, "cve_id", null))
} else := ""

tool_allowed if input.tool in agent_tools[input.agent]

budget_left if object.get(scope, "calls", 0) < object.get(scope, "max_calls", 0)

# First failing argument check, in the same order as the Python code.
arg_problem := "only_public_identifiers_leave_the_server" if {
	input.tool in {"osv_lookup", "epss_lookup"}
	not public_id(single_id)
} else := "identifier_outside_case_scope" if {
	input.tool in {"osv_lookup", "epss_lookup"}
	not in_scope(single_id)
} else := "identifier_outside_case_scope" if {
	input.tool == "kev_lookup"
	not kev_ids_ok
} else := "image_outside_case_scope" if {
	input.tool == "sbom_lookup"
	object.get(args, "image_id", null) != object.get(scope, "image_id", null)
}

kev_ids_ok if {
	ids := object.get(args, "cve_ids", [])
	truthy(ids)
	is_array(ids)
	every id in ids {
		public_id(id)
		in_scope(id)
	}
}

decision := {"allow": false, "reason": "tool_not_allowed_for_agent"} if {
	not tool_allowed
} else := {"allow": false, "reason": "budget_exhausted"} if {
	not budget_left
} else := {"allow": false, "reason": arg_problem} if {
	arg_problem
} else := {"allow": true, "reason": "allowed"}
