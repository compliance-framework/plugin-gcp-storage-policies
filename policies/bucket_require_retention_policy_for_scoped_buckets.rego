package compliance_framework.bucket_require_retention_policy_for_scoped_buckets

import rego.v1

title := "GCS bucket retention policy should be set for scoped buckets"

description := "Scoped Google Cloud Storage buckets should have a retention policy of at least minimum_retention_period_days, so objects cannot be deleted or replaced before then. A bucket is in scope when require_retention_policy_for_all is set or it carries one of the retention_policy_required_bucket_label_keys labels."

risk_templates := [{
	"name": "GCS bucket retention policy missing or too short",
	"title": "GCS bucket record retention risk",
	"statement": "A bucket holding records that must be kept has no retention policy, or one shorter than required, so objects can be deleted before their retention period ends.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["bucket_retention_policy_required", "bucket_retention_period_too_short"],
	"remediation": {
		"title": "Set a bucket retention policy",
		"description": "Set a retention policy of at least the required period. Lock it once confirmed if the records must be immutable; a locked policy cannot be shortened or removed.",
		"tasks": [
			{"title": "Agree the retention period for the bucket's records"},
			{"title": "Set the bucket retention policy"},
			{"title": "Lock the retention policy if immutability is required"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(input.bucket_context, "current", {})

retention_required if {
	data.require_retention_policy_for_all # regal ignore:unresolved-reference
}

retention_required if {
	labels := object.get(input.bucket_context, "labels", {})
	some key in data.retention_policy_required_bucket_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, "") != ""
}

# The agent sends no evidence for skipped buckets, so an out-of-scope bucket
# isn't reported as passing.
skip_reason := "Bucket is not in scope for a retention policy" if not retention_required

violation[{"id": "bucket_retention_policy_required"}] if {
	retention_required
	not object.get(current, "retention_policy_enabled", false)
}

violation[{"id": "bucket_retention_period_too_short"}] if {
	retention_required
	object.get(current, "retention_policy_enabled", false) == true
	object.get(current, "retention_period_days", 0) < data.minimum_retention_period_days # regal ignore:unresolved-reference
}
