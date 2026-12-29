package compliance_framework.bucket_require_access_logging_for_scoped_buckets_test

import data.compliance_framework.bucket_require_access_logging_for_scoped_buckets
import rego.v1

# In scope through the "log_archive" label with logging off.
test_violation_when_scoped_bucket_has_no_logging if {
	violations := bucket_require_access_logging_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"logging_enabled": false}, "labels": {"log_archive": "true"}}}
		with data.require_access_logging_for_all as false
		with data.access_logging_required_bucket_label_keys as ["log_archive"]
	count(violations) == 1
	violations[{"id": "bucket_access_logging_required"}]
}

test_no_violation_when_scoped_bucket_has_logging if {
	violations := bucket_require_access_logging_for_scoped_buckets.violation with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"logging_enabled": true}, "labels": {"log_archive": "true"}}}
		with data.require_access_logging_for_all as false
		with data.access_logging_required_bucket_label_keys as ["log_archive"]
	violations == {}
}

test_skipped_when_bucket_is_out_of_scope if {
	bucket_require_access_logging_for_scoped_buckets.skip_reason != "" with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"logging_enabled": false}, "labels": {}}}
		with data.require_access_logging_for_all as false
		with data.access_logging_required_bucket_label_keys as ["log_archive"]
}

test_not_skipped_when_bucket_is_in_scope if {
	not bucket_require_access_logging_for_scoped_buckets.skip_reason with input as {"bucket": {"name": "example"}, "bucket_context": {"current": {"logging_enabled": false}, "labels": {"log_archive": "true"}}}
		with data.require_access_logging_for_all as false
		with data.access_logging_required_bucket_label_keys as ["log_archive"]
}

test_risk_template_maps_to_violation if {
	template := bucket_require_access_logging_for_scoped_buckets.risk_templates[0]
	template.violation_ids == ["bucket_access_logging_required"]
	template.threat_refs[0].external_id == "CWE-778"
}

test_policy_result_metadata_present if {
	bucket_require_access_logging_for_scoped_buckets.title != ""
	bucket_require_access_logging_for_scoped_buckets.description != ""
}
