# Preflight

`maildesk-cf` has two preflight modes.

## Template Mode

Template mode must pass in a fresh public checkout after dependencies install:

```bash
bun install
bun run preflight:template
bash scripts/check-template.sh
```

Together, template preflight and `scripts/check-template.sh` verify:

- Bun, Rust, Cargo, and TypeScript tooling are available;
- required source files exist;
- the public Maildesk desired-state schema and CLI command inventory validate;
- `config/policy.example.json` validates through the Rust router;
- reserved example domains remain present;
- Worker TypeScript compiles.

Template mode must not require real Cloudflare credentials.

## Production Mode

Production mode is for a de-templated private instance:

```bash
bun run preflight:production -- --env-file .dev.vars
```

It verifies the template checks plus production-only requirements. You may also
export the variables directly in the shell and run `bun run preflight:production`.
The explicit env-file path must point inside the repository, fills missing
variables without overriding existing shell values, and does not print secret
values.

| Variable | Required | Purpose |
| --- | --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | production account option | Cloudflare account target for `cf` and Workers |
| `CF_BIN` | optional | override path to `cf`; defaults to `cf` |
| `MAILDESK_CF_PROFILE` | profile mode | named `cf` profile supplied to each read |
| `MAILDESK_CF_AUTH` | token mode | set to `token` with `CLOUDFLARE_API_TOKEN` injected by the secret manager and no profile |
| `MAILDESK_DESIRED_STATE_PATH` | optional | desired-state file to read; defaults to local desired state in production |
| `MAILDESK_OPERATOR_DELIVERY_MODE` | production inbox relay | `inbox_relay` or `web_desk`; must match `operator_delivery.mode` |
| `MAILDESK_INBOUND_RELAY_MODE` | production inbox relay | must match `operator_delivery.inbound_processing_mode`; `disabled` until the reviewed inbound canary |
| `MAILDESK_REPLY_RELAY_MODE` | production inbox relay | must match `operator_delivery.reply_processing_mode`; `disabled` until inbox receipt and a later reviewed reply activation |
| `MAILDESK_RELAY_PROCESSING_MODE` | legacy compatibility only | accepted only when neither split switch is supplied; never combine with split activation |
| `MAILDESK_REPLY_DOMAIN` | production inbox relay | dedicated relay domain; must match `operator_delivery.reply_domain` |
| `MAILDESK_REPLY_TOKEN_TTL_DAYS` | production inbox relay | token lifetime; must match desired state |
| `MAILDESK_SPOOL_RETENTION_DAYS` | production inbox relay | recovery-spool ceiling; must match desired state and the prefix-scoped R2 lifecycle |
| `MAILDESK_MAX_ENCODED_MESSAGE_BYTES` | production inbox relay | encoded MIME ceiling; must match desired state and cannot exceed 5 MiB |
| `MAILDESK_REPLY_API_MODE` | production | `disabled` by default; `token` only for an explicitly service-bound legacy reply integration |
| `MAILDESK_API_TOKEN` or `MAILDESK_PROOF_API_TOKEN` | token reply API only | bearer token required only when `MAILDESK_REPLY_API_MODE=token`; proof-only closeout may use the secondary token without rotating the primary token |
| `MAILDESK_ACCESS_TEAM_DOMAIN` | production | HTTPS Access team origin used to fetch rotating JWKS, such as `https://team-name.cloudflareaccess.com` |
| `MAILDESK_ACCESS_AUD` | production | immutable audience tag for the Access application protecting the selected scope (whole host for inbox relay) |
| `MAILDESK_OUTBOUND_MODE` | optional | `disabled`, `cloudflare_email_service`, or `resend`; defaults to `disabled` and must match selected desired-state `sender.mode` |
| `MAILDESK_VERIFIED_SENDER_DOMAINS` | required for `cloudflare_email_service` or `resend` | comma-separated sender domains approved by the active provider readback |
| `RESEND_API_KEY` or `RESEND` | required for `resend` mode | Resend API key; `RESEND_API_KEY` is the preferred Worker secret name and `RESEND` is accepted as a local compatibility alias |
| `MAILDESK_PROJECT_NAME` | production project option | de-templated project/resource prefix |
| `MAILDESK_POLICY_PATH` | optional | policy file to validate; defaults to local policy in production |

Production requires the official `cf` executable and one authentication mode.
The [setup guide](cf-contract.md) describes named profiles and protected token
injection. Mixed credentials fail. After local checks pass, the CLI must return
the exact selected account from `cf accounts get`. Fix a failed profile with
`cf auth create <name>` and repeat the check with the same intended target.

Production mode also requires a project/resource prefix. Set
`MAILDESK_PROJECT_NAME`, or put `project.name` in the selected desired-state
file. The account target can come from `CLOUDFLARE_ACCOUNT_ID`, a literal
`project.account_id` in ignored desired state, an env name referenced by
`project.account_id_env`. The selected profile must match that explicit target.

Production mode also fails if `wrangler.toml`, `wrangler.mail-router.toml`, or
`deploy/ui/wrangler.toml` still contains placeholder Cloudflare resource IDs. That is
intentional. Placeholder IDs are acceptable in the public template and
unacceptable before real provisioning.

The Access team origin and application audience are mandatory because the UI
Worker verifies the application JWT cryptographically. Supplying only the
Access-injected email header is never sufficient production authentication.

Outbound mode is deliberately explicit. Desired state and runtime use the same
three values: `disabled`, `cloudflare_email_service`, and `resend`.
Production preflight fails if `MAILDESK_OUTBOUND_MODE` disagrees with
`sender.mode` in the selected desired-state file.

`disabled` proves inbound and reply authorization without sending mail and does
not require sender-domain provider readback. `cloudflare_email_service`
requires a Worker `send_email` binding named `EMAIL` in the applicable Worker
configuration and `MAILDESK_VERIFIED_SENDER_DOMAINS` built from Cloudflare
Email Service readback. In `inbox_relay`, production preflight derives the
router, outbound, and routing-health configurations from the selected
desired-state file. Those paths must be repository-relative canonical
`wrangler.<role>*.toml` paths at the repository root; private instances can
therefore select ignored `wrangler.<role>.production.toml` files without putting
live resource IDs in the tracked public-template configs. Governed deploys run
from the selected config's parent, so each `main`, assets directory, and build
command is confined to that same root. Placeholder checks and Email-binding
checks apply to those selected files.
`resend` requires a Resend API key from `RESEND_API_KEY` or the local
compatibility alias `RESEND`, plus `MAILDESK_VERIFIED_SENDER_DOMAINS` built
from Resend provider readback.

## Policy Files

Use `config/policy.example.json` for public documentation and CI. Use
`config/policy.local.json` in private instances for real domains and operators.
Local policy files are ignored by default.

Before any Cloudflare mutation, run:

```bash
cargo run --package maildesk-router --bin maildesk-policy-check -- "${MAILDESK_POLICY_PATH:-config/policy.local.json}"
```

## Installed command compatibility

```bash
bun run check:cf-provisioning -- --installed --installed-access --desired-state config/desired-state.local.json --json
```

Production preflight checks the same `cf schema` contracts. It rejects a
missing command or an incompatible method, target or required selector.
The Access create/update check establishes command availability only.
Account authority, resource ownership, application attachment, live readback
and delivery remain separate. See [Cloudflare setup](cf-contract.md).
