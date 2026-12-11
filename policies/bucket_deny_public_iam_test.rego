package compliance_framework.bucket_deny_public_iam_test

import data.compliance_framework.bucket_deny_public_iam
import rego.v1

# A bucket with allUsers or allAuthenticatedUsers bound is reported.
test_violation_when_bucket_is_public if {
	violations := bucket_deny_public_iam.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_public": true}}}
		with data.require_non_public_bucket_iam as true
	count(violations) == 1
	violations[{"id": "bucket_iam_public_access"}]
}

# A bucket with only named principals passes.
test_no_violation_when_bucket_is_not_public if {
	violations := bucket_deny_public_iam.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_public": false}}}
		with data.require_non_public_bucket_iam as true
	count(violations) == 0
}

# The check can be switched off through policy data.
test_no_violation_when_check_disabled if {
	violations := bucket_deny_public_iam.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_public": true}}}
		with data.require_non_public_bucket_iam as false
	count(violations) == 0
}

test_policy_result_metadata_present if {
	bucket_deny_public_iam.title != ""
	bucket_deny_public_iam.description != ""
}

test_risk_template_maps_to_violation if {
	template := bucket_deny_public_iam.risk_templates[0]
	template.violation_ids == ["bucket_iam_public_access"]
	template.threat_refs[0].external_id == "CWE-732"
}
