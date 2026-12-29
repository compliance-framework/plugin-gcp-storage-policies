package compliance_framework.bucket_require_versioning_for_scoped_buckets_test

import data.compliance_framework.bucket_require_versioning_for_scoped_buckets
import rego.v1

# In scope through the "evidence" label and not versioned.
test_violation_when_scoped_bucket_is_not_versioned if {
	violations := bucket_require_versioning_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": false}, "labels": {"evidence": "true"}}}
		with data.require_bucket_versioning_for_all as false
		with data.versioning_required_bucket_label_keys as ["evidence"]
	count(violations) == 1
	violations[{"id": "bucket_versioning_required"}]
}

test_no_violation_when_scoped_bucket_is_versioned if {
	violations := bucket_require_versioning_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": true}, "labels": {"evidence": "true"}}}
		with data.require_bucket_versioning_for_all as false
		with data.versioning_required_bucket_label_keys as ["evidence"]
	violations == {}
}

# No scoping label, and the "for all" switch is off: not checked.
test_skipped_when_bucket_is_out_of_scope if {
	bucket_require_versioning_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": false}, "labels": {"team": "web"}}}
		with data.require_bucket_versioning_for_all as false
		with data.versioning_required_bucket_label_keys as ["evidence"]
}

test_not_skipped_when_bucket_is_in_scope if {
	not bucket_require_versioning_for_scoped_buckets.skip_reason with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": false}, "labels": {"evidence": "true"}}}
		with data.require_bucket_versioning_for_all as false
		with data.versioning_required_bucket_label_keys as ["evidence"]
}

# An empty label value doesn't put the bucket in scope.
test_skipped_when_scoping_label_is_empty if {
	bucket_require_versioning_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": false}, "labels": {"evidence": ""}}}
		with data.require_bucket_versioning_for_all as false
		with data.versioning_required_bucket_label_keys as ["evidence"]
}

# The "for all" switch puts every bucket in scope, labelled or not.
test_violation_for_unlabelled_bucket_when_required_for_all if {
	violations := bucket_require_versioning_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"is_versioned": false}}}
		with data.require_bucket_versioning_for_all as true
		with data.versioning_required_bucket_label_keys as []
	count(violations) == 1
}

test_policy_result_metadata_present if {
	bucket_require_versioning_for_scoped_buckets.title != ""
	bucket_require_versioning_for_scoped_buckets.description != ""
}
