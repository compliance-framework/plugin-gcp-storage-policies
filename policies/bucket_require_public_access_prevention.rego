package compliance_framework.bucket_require_public_access_prevention

import rego.v1

title := "GCS bucket public access prevention should be enforced"

description := "Google Cloud Storage buckets should enforce public access prevention so that public IAM grants and ACLs cannot take effect, whatever the organization policy says."

risk_templates := [{
	"name": "GCS bucket public access prevention not enforced",
	"title": "GCS bucket can be made public",
	"statement": "Public access prevention is not enforced on the bucket, so a single IAM or ACL change could expose its contents publicly.",
	"likelihood_hint": "medium",
	"impact_hint": "high",
	"violation_ids": ["bucket_public_access_prevention_not_enforced"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-732",
		"title": "Incorrect Permission Assignment for Critical Resource",
		"url": "https://cwe.mitre.org/data/definitions/732.html",
	}],
	"remediation": {
		"title": "Enforce public access prevention on the bucket",
		"description": "Set public access prevention to enforced on the bucket itself. This check reads the bucket's own setting, so enforcing storage.publicAccessPrevention through organization policy alone does not satisfy it.",
		"tasks": [
			{"title": "Confirm the bucket does not need to serve public content"},
			{"title": "Set public access prevention to enforced on the bucket"},
			{"title": "Re-run policy evaluation to confirm the setting"},
		],
	},
}]

violation[{"id": "bucket_public_access_prevention_not_enforced"}] if {
	data.require_public_access_prevention # regal ignore:unresolved-reference
	not object.get(object.get(input.bucket_context, "current", {}), "public_access_prevention_enforced", false)
}
