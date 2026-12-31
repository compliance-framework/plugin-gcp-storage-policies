# plugin-gcp-storage-policies

Rego policies for Google Cloud Storage buckets, evaluated by the
[plugin-gcp-storage](https://github.com/compliance-framework/plugin-gcp-storage) CCF plugin.
Tracked in BCH-1434.

Each policy reads the per-bucket input the plugin builds (`input.bucket` and
`input.bucket_context`, mostly the flat `input.bucket_context.current` summary) and reports
`violation` entries with an `id`. Every policy also declares a `title`, a `description` and
`risk_templates`.

## Policies

| Policy | Violation ids | Applies to |
| --- | --- | --- |
| `bucket_deny_public_iam` | `bucket_iam_public_access` | All buckets |
| `bucket_require_public_access_prevention` | `bucket_public_access_prevention_not_enforced` | All buckets |
| `bucket_require_uniform_bucket_level_access` | `bucket_uniform_bucket_level_access_disabled` | All buckets |
| `bucket_require_soft_delete` | `bucket_soft_delete_disabled`, `bucket_soft_delete_retention_too_short` | All buckets |
| `bucket_require_versioning_for_scoped_buckets` | `bucket_versioning_required` | Scoped buckets |
| `bucket_require_retention_policy_for_scoped_buckets` | `bucket_retention_policy_required`, `bucket_retention_period_too_short` | Scoped buckets |
| `bucket_require_retention_lock_for_scoped_buckets` | `bucket_retention_policy_not_locked` | Scoped buckets |
| `bucket_require_cmek_for_scoped_buckets` | `bucket_cmek_required` | Scoped buckets |
| `bucket_require_access_logging_for_scoped_buckets` | `bucket_access_logging_required` | Scoped buckets |

## Policy data

Defaults live in [policies/data.json](policies/data.json) and can be overridden with the agent's
`policy_data`.

- `require_non_public_bucket_iam`, `require_public_access_prevention`,
  `require_uniform_bucket_level_access` and `require_soft_delete` switch the all-bucket checks on
  or off.
- `minimum_soft_delete_retention_days` (default 7) and `minimum_retention_period_days`
  (default 30) set the minimum durations.
- A scoped check applies to a bucket when its `require_*_for_all` flag is `true`, or when the
  bucket has a non-empty GCS label whose key is in the matching `*_required_bucket_label_keys`
  list. For example, a bucket labelled `evidence=true` must be versioned, use CMEK, have a
  retention policy and have usage logging.
- The retention lock check covers `log_archive` and `immutable` by default, not `evidence`, because
  locking a retention policy is permanent. The policies can't tell which buckets receive exported
  logs, so label those buckets `log_archive`.
- Scoped checks are skipped for buckets that are out of scope: no evidence is sent for them.

## Add a policy

You need Go, git and [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa). Everything else is fetched for you.

1. Write `policies/my_policy.rego`, and tests for it in `policies/my_policy_test.rego`. `opa test policies` runs them. Give every
   violation an id: `violation[{"id": "bucket_is_public"}] if { ... }`.
2. `make scenarios POLICY=my_policy` writes three files into `scenarios/my_policy/`: `pass.yaml` and `fail.yaml`, on which the
   policy has to pass and to fail, and `unreadable.yaml`, in which the plugin cannot read the data. For a policy with a
   scope, add a `skip.yaml` with a bucket that is out of it.
3. Write what each `FILL_IN` in them asks for. The scenarios of the other policies are good examples.
4. `make check POLICY=my_policy` runs the policy on them, and says what to do when something is not as expected. `make check`
   runs all policies.
5. Open the pull request. CI runs the same check, and fails when a scenario is missing.

`opa test` uses inputs that somebody wrote by hand. `make check` takes them from
[plugin-gcp-storage](https://github.com/compliance-framework/plugin-gcp-storage): it runs the plugin with the real agent
against an emulator of the Cloud Storage API, in the state that the scenario describes. So it finds a field with a wrong name.

You need a change in the plugin's repo only when your policy reads something that the plugin does not collect yet. To try both
together, use `make check PLUGIN=../plugin-gcp-storage`.

[The guide of the harness](https://github.com/compliance-framework/ccf-plugin-harness/blob/main/docs/policy-test.md) has more, such
as what to write when the data cannot be read.

### The version of the plugin

`scenarios/plugin.yaml` names the version of the plugin that the policies are checked with, a release or a full commit. To take a
new one, change it in a pull request of its own. CI then shows what that changes for the policies.

## Development

Requires the [OPA CLI](https://www.openpolicyagent.org/docs/latest/cli/).

```shell
make test      # opa test policies
make validate  # opa check policies
make build     # dist/bundle.tar.gz
make check     # the policies with the plugin and its emulator (needs Go and git)
```

To run the policies with a local agent, point the plugin's `policies` entry at this folder's
`dist/bundle.tar.gz`. The plugin maps any path containing `gcp-storage-policies` to buckets.
