package compliance_framework.bucket_require_access_logging_for_scoped_buckets

import rego.v1

title := "GCS bucket usage logging should be enabled for scoped buckets"

description := "Scoped Google Cloud Storage buckets should write usage logs to a log bucket so access to their objects can be investigated. A bucket is in scope when require_access_logging_for_all is set or it carries one of the access_logging_required_bucket_label_keys labels."

risk_templates := [{
	"name": "GCS bucket usage logging disabled",
	"title": "GCS bucket access audit gap",
	"statement": "A bucket holding sensitive data does not record usage logs, so unauthorized or unexpected access may go unnoticed and cannot be investigated.",
	"likelihood_hint": "medium",
	"impact_hint": "medium",
	"violation_ids": ["bucket_access_logging_required"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-778",
		"title": "Insufficient Logging",
		"url": "https://cwe.mitre.org/data/definitions/778.html",
	}],
	"remediation": {
		"title": "Enable usage logging on the bucket",
		"description": "Configure the bucket to write usage logs to a dedicated log bucket, or rely on Cloud Audit Logs data access logs if those are enabled for Cloud Storage.",
		"tasks": [
			{"title": "Create or choose a dedicated log bucket"},
			{"title": "Enable usage logging on the bucket with that log bucket as the target"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

logging_required if {
	data.require_access_logging_for_all # regal ignore:unresolved-reference
}

logging_required if {
	labels := object.get(input.bucket_context, "labels", {})
	some key in data.access_logging_required_bucket_label_keys # regal ignore:unresolved-reference
	object.get(labels, key, "") != ""
}

# The agent sends no evidence for skipped buckets, so an out-of-scope bucket
# isn't reported as passing.
skip_reason := "Bucket is not in scope for access logging" if not logging_required

violation[{"id": "bucket_access_logging_required"}] if {
	logging_required
	not object.get(object.get(input.bucket_context, "current", {}), "logging_enabled", false)
}
