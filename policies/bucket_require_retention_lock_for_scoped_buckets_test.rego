package compliance_framework.bucket_require_retention_lock_for_scoped_buckets_test

import data.compliance_framework.bucket_require_retention_lock_for_scoped_buckets
import rego.v1

# In scope through the "log_archive" label, with a policy that isn't locked.
test_violation_when_retention_policy_is_not_locked if {
	violations := bucket_require_retention_lock_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_policy_locked": false}, "labels": {"log_archive": "true"}}}
		with data.require_retention_lock_for_all as false
		with data.retention_lock_required_bucket_label_keys as ["log_archive"]
	count(violations) == 1
	violations[{"id": "bucket_retention_policy_not_locked"}]
}

test_violation_when_there_is_no_retention_policy if {
	violations := bucket_require_retention_lock_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": false, "retention_policy_locked": false}, "labels": {"log_archive": "true"}}}
		with data.require_retention_lock_for_all as false
		with data.retention_lock_required_bucket_label_keys as ["log_archive"]
	count(violations) == 1
	violations[{"id": "bucket_retention_policy_not_locked"}]
}

test_no_violation_when_retention_policy_is_locked if {
	violations := bucket_require_retention_lock_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_policy_locked": true}, "labels": {"log_archive": "true"}}}
		with data.require_retention_lock_for_all as false
		with data.retention_lock_required_bucket_label_keys as ["log_archive"]
	violations == {}
}

test_skipped_when_bucket_is_out_of_scope if {
	bucket_require_retention_lock_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_policy_locked": false}, "labels": {}}}
		with data.require_retention_lock_for_all as false
		with data.retention_lock_required_bucket_label_keys as ["log_archive"]
}

test_not_skipped_when_bucket_is_in_scope if {
	not bucket_require_retention_lock_for_scoped_buckets.skip_reason with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_policy_locked": false}, "labels": {"log_archive": "true"}}}
		with data.require_retention_lock_for_all as false
		with data.retention_lock_required_bucket_label_keys as ["log_archive"]
}

test_violation_for_unlabelled_bucket_when_required_for_all if {
	violations := bucket_require_retention_lock_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"retention_policy_enabled": true, "retention_policy_locked": false}, "labels": {}}}
		with data.require_retention_lock_for_all as true
		with data.retention_lock_required_bucket_label_keys as []
	count(violations) == 1
	violations[{"id": "bucket_retention_policy_not_locked"}]
}

test_risk_template_maps_to_violation if {
	template := bucket_require_retention_lock_for_scoped_buckets.risk_templates[0]
	template.violation_ids == ["bucket_retention_policy_not_locked"]
}

test_policy_result_metadata_present if {
	bucket_require_retention_lock_for_scoped_buckets.title != ""
	bucket_require_retention_lock_for_scoped_buckets.description != ""
}
