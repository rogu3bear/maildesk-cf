# Cloudflare setup and verification

Maildesk uses the [official Cloudflare CLI](https://developers.cloudflare.com/cf/get-started/)
for account operations. Template checks need neither a profile nor a live
account. Keep Wrangler configuration for local builds, bindings and topology.
The input schema is `ops/cloudflare/maildesk-cf.desired-state.schema.json`.

## Check the installation

Install the CLI using a supported Node.js runtime. Use `CF_BIN` for an explicit
executable path if needed. The example below checks the installed command
schemas without requesting account data.

```bash
npm install --global cf
cf --version
cf schema zones list
bun --no-env-file run check:cf-provisioning -- --installed --installed-access --desired-state config/desired-state.example.json --json
```

Run `cf cli search` with generic resource descriptions only. Inspect
`cf schema` for the selected command and the installed help for its flags.
Maildesk checks methods, paths and required parameters. A matching schema
does not establish permission, ownership or readback.

## Select one authentication method

For an interactive workstation, create a named profile once. Set
`CLOUDFLARE_ACCOUNT_ID` to the intended account's 32-character lowercase hex ID.
Make sure no environment API token is set when using a profile.

```bash
cf auth create maildesk
export MAILDESK_CF_PROFILE=maildesk
export CLOUDFLARE_ACCOUNT_ID='<account-id>'
cf accounts get --profile "$MAILDESK_CF_PROFILE"
```

For unattended use, omit the profile and `--profile`. Set
`MAILDESK_CF_AUTH=token` and have the secret manager inject a scoped
`CLOUDFLARE_API_TOKEN` into the process. The CLI gives an environment token
precedence over a named profile. Maildesk rejects mixed credentials.
Never place a token in argv or a tracked file. Protect local inputs and receipts
with owner-only permissions.

The account in desired state and all supplied account selectors must agree.
The adapters disable ambient zone selection, pin the account for each child
and require the exact ID back from `cf accounts get`. Zone reads require one
active zone with matching name and owner. Inspect account responses privately.

## Preview setup

Prepare private `config/desired-state.local.json` and `config/policy.local.json`
from the examples. Follow [getting started](getting-started.md) for instance
names and [preflight](preflight.md) for the local environment. Keep both relay
switches disabled. Export the selected account and authentication method for
each command. Only commands documenting `--env-file` load that file explicitly.

```bash
bun --no-env-file run check:cf-provisioning -- --installed --installed-access --desired-state config/desired-state.local.json --json
bun --no-env-file run preview:bootstrap -- --desired-state config/desired-state.local.json --installed-access
```

The second command checks the [dry-run requests](https://developers.cloudflare.com/cf/get-started/resources/)
for two D1 databases, two R2 buckets and two Queues. It checks the method,
path and body against the requested target. It does not create resources or
confirm availability. Review the [dark deployment sequence](dark-deployment.md)
before changing anything. Local operation names such as
`maildesk-cf.d1-preview-migrations-apply` identify Maildesk inputs. They are
never CLI commands. Reconcile existing resources and preserve rollback targets.

## Verify the instance

Before an authorized write, require successful production preflight, exact
target ownership, review of the bounded request and a recovery path. After
each effect, read back the exact ID and expected fields before proceeding.
A missing operation, incomplete inventory or ambiguous result blocks the
affected step. Keep the incident record and never retry a write blindly.

```bash
bun --no-env-file run preflight:production -- --env-file .dev.vars
bun --no-env-file run collect:maildesk-evidence -- --desired-state config/desired-state.local.json --policy config/policy.local.json --out var/maildesk-live-evidence.json
bun --no-env-file run receipt:maildesk -- --skip-collect --evidence var/maildesk-live-evidence.json --desired-state config/desired-state.local.json --policy config/policy.local.json --summary var/maildesk-receipt-summary.json
bun --no-env-file run check:maildesk-closeout -- --env-file .dev.vars --summary var/maildesk-receipt-summary.json --json --redact-sensitive
```

For additional checks, pass `--acceptance-profile dark_acceptance_v1` to
collection. Set `MAILDESK_ACCESS_OPERATOR_GROUP_ID` to the approved group if
using the example's selector. The collector compares the exact Access
application, attached reusable policy and spool lifecycle without applying
changes. It cannot establish prior ownership from a newly discovered ID.

The [verifier](horizontal-verifier.md) separates command success, coverage,
deployed bytes, active policy and mail receipts. A full inventory can succeed
while acceptance remains incomplete. R2 list metadata cannot establish the
SHA-256 of the policy bytes. The fixed D1 query returns counts and digests,
without per-message proof or complete migration 0018 parity. Neither the
bootstrap preview nor the collector authorizes activation.

## Sender domains

Use a fresh proof plan generated from this instance. The following commands
read state, prepare a private 15-minute manifest and report its canonical
`manifest_sha256`. Application defaults to a local review.

```bash
bun --no-env-file run refresh:maildesk-acks -- --plan var/maildesk-proof-plan.json --desired-state config/desired-state.local.json
bun --no-env-file run apply:maildesk-acks
```

Inspect the actual manifest and selected domain. Its operation IDs are local
digests. For a separately authorized create, supply `--execute --confirm-plan`
and `--manifest-sha256` with the reviewed digest. Execution selects one by
default. Selecting multiple entries requires `--confirm-bulk-plan`. Export
production inputs for the child preflight. It must pass before the account,
zone, absence of an existing sender and identical preview are checked again.
A skipped production preflight or failed sender preview blocks closeout.
An exclusive attempt marker under `var/proof/sender-attempts/` prevents replay.
On failure, reconcile the exact zone and sender before any recovery. Creation
and verification of a sender are separate. This command sends no mail.
