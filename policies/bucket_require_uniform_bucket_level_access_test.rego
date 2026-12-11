package compliance_framework.bucket_require_uniform_bucket_level_access_test

import data.compliance_framework.bucket_require_uniform_bucket_level_access
import rego.v1

test_violation_when_disabled if {
	violations := bucket_require_uniform_bucket_level_access.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uniform_bucket_level_access_enabled": false}}}
		with data.require_uniform_bucket_level_access as true
	count(violations) == 1
	violations[{"id": "bucket_uniform_bucket_level_access_disabled"}]
}

test_no_violation_when_enabled if {
	violations := bucket_require_uniform_bucket_level_access.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uniform_bucket_level_access_enabled": true}}}
		with data.require_uniform_bucket_level_access as true
	count(violations) == 0
}

test_no_violation_when_check_disabled if {
	violations := bucket_require_uniform_bucket_level_access.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uniform_bucket_level_access_enabled": false}}}
		with data.require_uniform_bucket_level_access as false
	count(violations) == 0
}

test_policy_result_metadata_present if {
	bucket_require_uniform_bucket_level_access.title != ""
	bucket_require_uniform_bucket_level_access.description != ""
}
