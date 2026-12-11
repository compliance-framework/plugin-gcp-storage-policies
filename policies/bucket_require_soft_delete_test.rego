package compliance_framework.bucket_require_soft_delete_test

import data.compliance_framework.bucket_require_soft_delete
import rego.v1

test_violation_when_soft_delete_disabled if {
	violations := bucket_require_soft_delete.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"soft_delete_enabled": false, "soft_delete_retention_days": 0}}}
		with data.require_soft_delete as true
		with data.minimum_soft_delete_retention_days as 7
	count(violations) == 1
	violations[{"id": "bucket_soft_delete_disabled"}]
}

# Enabled, but keeps deleted objects for fewer days than required.
test_violation_when_retention_too_short if {
	violations := bucket_require_soft_delete.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"soft_delete_enabled": true, "soft_delete_retention_days": 3}}}
		with data.require_soft_delete as true
		with data.minimum_soft_delete_retention_days as 7
	count(violations) == 1
	violations[{"id": "bucket_soft_delete_retention_too_short"}]
}

# Exactly the minimum passes.
test_no_violation_when_retention_meets_minimum if {
	violations := bucket_require_soft_delete.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"soft_delete_enabled": true, "soft_delete_retention_days": 7}}}
		with data.require_soft_delete as true
		with data.minimum_soft_delete_retention_days as 7
	count(violations) == 0
}

test_no_violation_when_check_disabled if {
	violations := bucket_require_soft_delete.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"soft_delete_enabled": false}}}
		with data.require_soft_delete as false
		with data.minimum_soft_delete_retention_days as 7
	count(violations) == 0
}

test_policy_result_metadata_present if {
	bucket_require_soft_delete.title != ""
	bucket_require_soft_delete.description != ""
}
