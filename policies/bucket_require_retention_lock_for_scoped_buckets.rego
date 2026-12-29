package compliance_framework.bucket_require_retention_lock_for_scoped_buckets

import rego.v1

title := "GCS bucket retention policy should be locked for scoped buckets"

description := "Scoped Google Cloud Storage buckets, such as those that receive exported logs, should have a retention policy locked with Bucket Lock, so nobody can shorten or remove it. A bucket is in scope when require_retention_lock_for_all is set or it carries one of the retention_lock_required_bucket_label_keys labels."

risk_templates := [{
	"name": "GCS bucket retention policy not locked",
	"title": "GCS bucket record tampering risk",
	"statement": "The retention policy on a bucket holding logs or other immutable records is missing or not locked, so anyone who can edit the bucket could remove it and delete the records.",
	"likelihood_hint": "low",
	"impact_hint": "high",
	"violation_ids": ["bucket_retention_policy_not_locked"],
	"remediation": {
		"title": "Lock the bucket's retention policy",
		"description": "Set a retention policy, confirm the period is right, then lock it. Locking cannot be undone: the period can then only be increased, and the bucket cannot be deleted until every object in it has met the period.",
		"tasks": [
			{"title": "Agree the retention period for the bucket's records"},
			{"title": "Set the bucket retention policy if there isn't one"},
			{"title": "Confirm the period and storage cost, since locking is permanent"},
			{"title": "Lock the retention policy"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

lock_required if {
	data.require_retention_lock_for_all # regal ignore:unresolved-reference
}

lock_required if {
	labels := object.get(input.bucket_context, "labels", {})
	some key in data.retention_lock_required_bucket_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, "") != ""
}

# The agent sends no evidence for skipped buckets, so an out-of-scope bucket
# isn't reported as passing.
skip_reason := "Bucket is not in scope for a retention policy lock" if not lock_required

# A bucket with no retention policy has nothing to lock, so it fails too.
violation[{"id": "bucket_retention_policy_not_locked"}] if {
	lock_required
	not object.get(object.get(input.bucket_context, "current", {}), "retention_policy_locked", false)
}
