package compliance_framework.bucket_require_cmek_for_scoped_buckets_test

import data.compliance_framework.bucket_require_cmek_for_scoped_buckets
import rego.v1

# In scope through the "confidential" label and using Google-managed keys.
test_violation_when_scoped_bucket_does_not_use_cmek if {
	violations := bucket_require_cmek_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uses_cmek": false}, "labels": {"confidential": "true"}}}
		with data.require_cmek_for_all as false
		with data.cmek_required_bucket_label_keys as ["confidential"]
	count(violations) == 1
	violations[{"id": "bucket_cmek_required"}]
}

test_no_violation_when_scoped_bucket_uses_cmek if {
	violations := bucket_require_cmek_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uses_cmek": true}, "labels": {"confidential": "true"}}}
		with data.require_cmek_for_all as false
		with data.cmek_required_bucket_label_keys as ["confidential"]
	violations == {}
}

test_skipped_when_bucket_is_out_of_scope if {
	bucket_require_cmek_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uses_cmek": false}, "labels": {}}}
		with data.require_cmek_for_all as false
		with data.cmek_required_bucket_label_keys as ["confidential"]
}

test_not_skipped_when_bucket_is_in_scope if {
	not bucket_require_cmek_for_scoped_buckets.skip_reason with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uses_cmek": false}, "labels": {"confidential": "true"}}}
		with data.require_cmek_for_all as false
		with data.cmek_required_bucket_label_keys as ["confidential"]
}

test_violation_for_unlabelled_bucket_when_required_for_all if {
	violations := bucket_require_cmek_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"uses_cmek": false}}}
		with data.require_cmek_for_all as true
		with data.cmek_required_bucket_label_keys as []
	count(violations) == 1
}

test_policy_result_metadata_present if {
	bucket_require_cmek_for_scoped_buckets.title != ""
	bucket_require_cmek_for_scoped_buckets.description != ""
}
