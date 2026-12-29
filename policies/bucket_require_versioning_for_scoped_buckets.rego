package compliance_framework.bucket_require_versioning_for_scoped_buckets

import rego.v1

title := "GCS bucket object versioning should be enabled for scoped buckets"

description := "Scoped Google Cloud Storage buckets should keep object versioning enabled so overwritten or deleted objects can be recovered. A bucket is in scope when require_bucket_versioning_for_all is set or it carries one of the versioning_required_bucket_label_keys labels."

risk_templates := [{
	"name": "GCS bucket versioning disabled",
	"title": "GCS bucket data loss risk",
	"statement": "Object versioning is disabled on a bucket that holds important data, so overwritten or deleted objects cannot be recovered beyond the soft delete window.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["bucket_versioning_required"],
	"remediation": {
		"title": "Enable object versioning on the bucket",
		"description": "Enable object versioning, and add a lifecycle rule to expire old noncurrent versions if storage cost is a concern.",
		"tasks": [
			{"title": "Enable object versioning on the bucket"},
			{"title": "Add a lifecycle rule for noncurrent versions if needed"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

versioning_required if {
	data.require_bucket_versioning_for_all # regal ignore:unresolved-reference
}

versioning_required if {
	labels := object.get(input.bucket_context, "labels", {})
	some key in data.versioning_required_bucket_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, "") != ""
}

# The agent sends no evidence for skipped buckets, so an out-of-scope bucket
# isn't reported as passing.
skip_reason := "Bucket is not in scope for versioning" if not versioning_required

violation[{"id": "bucket_versioning_required"}] if {
	versioning_required
	not object.get(object.get(input.bucket_context, "current", {}), "is_versioned", false)
}
