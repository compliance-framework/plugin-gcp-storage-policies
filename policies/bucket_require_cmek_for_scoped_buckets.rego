package compliance_framework.bucket_require_cmek_for_scoped_buckets

import rego.v1

title := "GCS bucket should use a customer-managed encryption key for scoped buckets"

description := "Scoped Google Cloud Storage buckets should set a default Cloud KMS key (CMEK) instead of relying on Google-managed encryption, for stronger key control and auditability. A bucket is in scope when require_cmek_for_all is set or it carries one of the cmek_required_bucket_label_keys labels."

risk_templates := [{
	"name": "GCS bucket not using CMEK",
	"title": "GCS bucket key control risk",
	"statement": "A bucket holding sensitive data relies on Google-managed keys, so the organization cannot rotate, disable or audit use of the key that protects it.",
	"likelihood_hint": "low",
	"impact_hint": "medium",
	"violation_ids": ["bucket_cmek_required"],
	"remediation": {
		"title": "Set a default Cloud KMS key on the bucket",
		"description": "Create or choose a Cloud KMS key in the bucket's location, grant the Cloud Storage service agent permission to use it, and set it as the bucket's default key.",
		"tasks": [
			{"title": "Create or select a Cloud KMS key in the bucket's location"},
			{"title": "Grant the Cloud Storage service agent the encrypter/decrypter role on the key"},
			{"title": "Set the key as the bucket's default encryption key"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

cmek_required if {
	data.require_cmek_for_all # regal ignore:unresolved-reference
}

cmek_required if {
	labels := object.get(input.bucket_context, "labels", {})
	some key in data.cmek_required_bucket_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, "") != ""
}

# The agent sends no evidence for skipped buckets, so an out-of-scope bucket
# isn't reported as passing.
skip_reason := "Bucket is not in scope for CMEK" if not cmek_required

violation[{"id": "bucket_cmek_required"}] if {
	cmek_required
	not object.get(object.get(input.bucket_context, "current", {}), "uses_cmek", false)
}
