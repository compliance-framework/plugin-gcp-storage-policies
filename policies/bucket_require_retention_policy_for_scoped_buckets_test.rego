package compliance_framework.bucket_require_retention_policy_for_scoped_buckets_test

import data.compliance_framework.bucket_require_retention_policy_for_scoped_buckets
import rego.v1

# In scope through the "evidence" label with no retention policy at all.
test_violation_when_scoped_bucket_has_no_retention_policy if {
	violations := bucket_require_retention_policy_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": false}, "labels": {"evidence": "true"}}}
		with data.require_retention_policy_for_all as false
		with data.retention_policy_required_bucket_label_keys as ["evidence"]
		with data.minimum_retention_period_days as 30
	count(violations) == 1
	violations[{"id": "bucket_retention_policy_required"}]
}

# A retention policy exists but is shorter than the minimum.
test_violation_when_retention_period_too_short if {
	violations := bucket_require_retention_policy_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_period_days": 7}, "labels": {"evidence": "true"}}}
		with data.require_retention_policy_for_all as false
		with data.retention_policy_required_bucket_label_keys as ["evidence"]
		with data.minimum_retention_period_days as 30
	count(violations) == 1
	violations[{"id": "bucket_retention_period_too_short"}]
}

test_no_violation_when_retention_period_meets_minimum if {
	violations := bucket_require_retention_policy_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_period_days": 90}, "labels": {"evidence": "true"}}}
		with data.require_retention_policy_for_all as false
		with data.retention_policy_required_bucket_label_keys as ["evidence"]
		with data.minimum_retention_period_days as 30
	violations == {}
}

test_skipped_when_bucket_is_out_of_scope if {
	bucket_require_retention_policy_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": false}, "labels": {}}}
		with data.require_retention_policy_for_all as false
		with data.retention_policy_required_bucket_label_keys as ["evidence"]
		with data.minimum_retention_period_days as 30
}

test_not_skipped_when_bucket_is_in_scope if {
	not bucket_require_retention_policy_for_scoped_buckets.skip_reason with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": false}, "labels": {"evidence": "true"}}}
		with data.require_retention_policy_for_all as false
		with data.retention_policy_required_bucket_label_keys as ["evidence"]
		with data.minimum_retention_period_days as 30
}

test_policy_result_metadata_present if {
	bucket_require_retention_policy_for_scoped_buckets.title != ""
	bucket_require_retention_policy_for_scoped_buckets.description != ""
}
