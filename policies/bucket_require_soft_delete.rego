package compliance_framework.bucket_require_soft_delete

import rego.v1

title := "GCS bucket soft delete should be enabled with a minimum retention"

description := "Google Cloud Storage buckets should keep soft delete enabled so deleted or overwritten objects can be restored for at least the configured number of days."

risk_templates := [{
	"name": "GCS bucket soft delete disabled or too short",
	"title": "GCS bucket accidental deletion risk",
	"statement": "Soft delete is disabled or keeps deleted objects for too short a time, so accidental or malicious deletions may not be recoverable.",
	"likelihood_hint": "medium",
	"impact_hint": "medium",
	"violation_ids": ["bucket_soft_delete_disabled", "bucket_soft_delete_retention_too_short"],
	"remediation": {
		"title": "Enable soft delete with an adequate retention",
		"description": "Set the bucket's soft delete retention duration to at least the minimum required by policy.",
		"tasks": [
			{"title": "Set the soft delete retention duration on the bucket"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

current := object.get(input.bucket_context, "current", {})

violation[{"id": "bucket_soft_delete_disabled"}] if {
	data.require_soft_delete # regal ignore:unresolved-reference
	not object.get(current, "soft_delete_enabled", false)
}

violation[{"id": "bucket_soft_delete_retention_too_short"}] if {
	data.require_soft_delete # regal ignore:unresolved-reference
	object.get(current, "soft_delete_enabled", false) == true
	object.get(current, "soft_delete_retention_days", 0) < data.minimum_soft_delete_retention_days # regal ignore:unresolved-reference
}
