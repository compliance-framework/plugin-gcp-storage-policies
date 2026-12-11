package compliance_framework.bucket_require_public_access_prevention_test

import data.compliance_framework.bucket_require_public_access_prevention
import rego.v1

# "inherited" (or unspecified) is not enough: the bucket must enforce it itself.
test_violation_when_not_enforced if {
	violations := bucket_require_public_access_prevention.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"public_access_prevention_enforced": false}}}
		with data.require_public_access_prevention as true
	count(violations) == 1
	violations[{"id": "bucket_public_access_prevention_not_enforced"}]
}

# A missing flag is treated as not enforced rather than passing silently.
test_violation_when_flag_missing if {
	violations := bucket_require_public_access_prevention.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {}}}
		with data.require_public_access_prevention as true
	count(violations) == 1
}

test_no_violation_when_enforced if {
	violations := bucket_require_public_access_prevention.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"public_access_prevention_enforced": true}}}
		with data.require_public_access_prevention as true
	count(violations) == 0
}

test_no_violation_when_check_disabled if {
	violations := bucket_require_public_access_prevention.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"public_access_prevention_enforced": false}}}
		with data.require_public_access_prevention as false
	count(violations) == 0
}

test_policy_result_metadata_present if {
	bucket_require_public_access_prevention.title != ""
	bucket_require_public_access_prevention.description != ""
}
