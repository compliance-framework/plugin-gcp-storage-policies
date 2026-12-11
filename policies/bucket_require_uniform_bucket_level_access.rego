package compliance_framework.bucket_require_uniform_bucket_level_access

import rego.v1

title := "GCS bucket uniform bucket-level access should be enabled"

description := "Google Cloud Storage buckets should enable uniform bucket-level access so that access is controlled only by IAM, not by per-object ACLs."

risk_templates := [{
	"name": "GCS bucket allows object ACLs",
	"title": "GCS bucket fine-grained ACL risk",
	"statement": "Uniform bucket-level access is disabled, so individual objects can carry ACLs that grant access outside the bucket's IAM policy and are hard to audit.",
	"likelihood_hint": "medium",
	"impact_hint": "medium",
	"violation_ids": ["bucket_uniform_bucket_level_access_disabled"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-284",
		"title": "Improper Access Control",
		"url": "https://cwe.mitre.org/data/definitions/284.html",
	}],
	"remediation": {
		"title": "Enable uniform bucket-level access",
		"description": "Move any access granted through object ACLs into bucket IAM, then enable uniform bucket-level access.",
		"tasks": [
			{"title": "Review object ACLs in use on the bucket"},
			{"title": "Grant the equivalent access through bucket IAM"},
			{"title": "Enable uniform bucket-level access"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

violation[{"id": "bucket_uniform_bucket_level_access_disabled"}] if {
	data.require_uniform_bucket_level_access # regal ignore:unresolved-reference
	not object.get(object.get(input.bucket_context, "current", {}), "uniform_bucket_level_access_enabled", false)
}
