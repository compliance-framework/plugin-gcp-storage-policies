package compliance_framework.bucket_deny_public_iam

import rego.v1

title := "GCS bucket IAM should not grant access to allUsers or allAuthenticatedUsers"

description := "Google Cloud Storage buckets should not bind allUsers or allAuthenticatedUsers to any role, which would let anyone on the internet or any Google account access the bucket."

risk_templates := [{
	"name": "GCS bucket IAM grants public access",
	"title": "GCS bucket public exposure risk",
	"statement": "The bucket's IAM policy grants a role to allUsers or allAuthenticatedUsers, so bucket contents can be read or modified by unintended actors.",
	"likelihood_hint": "high",
	"impact_hint": "high",
	"violation_ids": ["bucket_iam_public_access"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-732",
		"title": "Incorrect Permission Assignment for Critical Resource",
		"url": "https://cwe.mitre.org/data/definitions/732.html",
	}],
	"remediation": {
		"title": "Remove public members from the bucket IAM policy",
		"description": "Remove allUsers and allAuthenticatedUsers bindings and grant access only to named principals.",
		"tasks": [
			{"title": "Review bucket IAM bindings that include allUsers or allAuthenticatedUsers"},
			{"title": "Remove the public members, or move public content to a dedicated serving path such as Cloud CDN"},
			{"title": "Confirm required access is still granted to named principals"},
			{"title": "Re-run policy evaluation to confirm the bucket is no longer public"},
		],
	},
}]

violation[{"id": "bucket_iam_public_access"}] if {
	data.require_non_public_bucket_iam # regal ignore:unresolved-reference
	object.get(object.get(input.bucket_context, "current", {}), "is_public", false) != false
}
