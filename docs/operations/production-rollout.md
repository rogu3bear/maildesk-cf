# Production Rollout

This runbook defines a high-signal path from a fresh template checkout to a
Cloudflare account that can receive, route, and prepare replies.

## Status Words

Use these words exactly:

- `template-ready`: the public checkout builds and passes template hygiene;
- `instance-ready`: local private config validates and production preflight
  passes;
- `edge-ready`: Cloudflare resources exist, bindings are correct, and routing
  readback matches policy;
- `mail-ready`: inbound route, persistence, notification, reply authorization,
  outbound send, and audit evidence are proven.

Do not call a deployment mail-ready just because a Worker deployed.

## 1. Template Proof

```bash
bun install
bun run preflight:template
cargo test
bun run typecheck
bash scripts/check-template.sh
```

This proves the public artifact is clean and buildable. It intentionally avoids
private domains, private operators, and live Cloudflare state.

## 2. Private Policy

Create an ignored policy file:

```bash
cp config/policy.example.json config/policy.local.json
```

Then configure domains, role aliases, personal aliases, operators, and reply
identities. Validate it:

```bash
cargo run --package maildesk-router --bin maildesk-policy-check -- config/policy.local.json
```

The policy should be the source for both Worker runtime config and `cf`
Email Routing desired state.

Compile the policy projection as a D1 import file before the governed apply:

```bash
bun run sync:route-policy -- --policy config/policy.local.json \
  --desired-state config/desired-state.local.json --out var/policy-projection.sql
```

The generated SQL omits explicit transaction statements. Treat atomic
application, a recovery bookmark and exact readback as requirements for any
future `cf` import. The compiler only emits private SQL. An unqualified
import must not activate a policy.

## 3. Cloudflare Provisioning

Use the [Cloudflare CLI procedure](cf-contract.md) to pin the account,
check command schemas and preview D1, R2 and Queue creation. Preserve exact
prior state and review the requests before any change. Follow the
[dark deployment sequence](dark-deployment.md) and require production
preflight before an authorized write. Stop if a required operation or its
targeted readback cannot be qualified.

## 4. Runtime Config

Inbox relay loads the exact active immutable policy from the policy bucket at
`config/policy/<sha256>.json`, with matching D1 revision and projection digest.
Inline policy is a legacy web-desk compatibility mechanism. Follow
[dark deployment](dark-deployment.md). Inspect `cf schema r2 objects put`,
bind the exact account, bucket, key and body digest, then record approval
and readback for that request. No raw Wrangler account mutation is an
alternate path. Keep private policy bytes out of arguments, logs and receipts.

## 5. Production Preflight

Put the required variables in the ignored repo-local env file or export them in
the shell, then run:

```bash
bun run preflight:production -- --env-file .dev.vars
```

Production preflight must fail on placeholder Cloudflare IDs in the Worker
configs selected by desired state, missing auth, missing project name, or
invalid policy. Keep real resource IDs in ignored production configs and point
the ignored desired-state file at those exact configs; do not replace the
tracked template placeholders. Treat a preflight failure as useful. It is the
system refusing to pretend.

## 6. Deploy

Deploy the routing-health, queue-only outbound, and Email Workers only after preflight passes and
resource readback matches desired state. Keep the targets separate so inbound
routing can be rolled forward without changing the operator surface. Keep the
legacy token reply API disabled unless an explicit service boundary and scoped
credential have been reviewed.

After deploy, verify:

- authenticated routing-health readback and governed Worker/binding readback;
- Email Routing rule points at the Email Worker;
- D1 tables exist;
- R2 policy object exists;
- Queue binding exists;
- one targeted inbound probe only when delivery proof is needed.

The relay router is email-only and the outbound Worker is queue-only. Neither
exposes HTTP `/readyz`; that endpoint belongs to the legacy web-desk API.
Use the isolated routing-health Worker and the cf evidence contract for relay
readiness. A successful legacy readiness response does not qualify the relay trio.

## 7. Outbound Reply Readiness

Before enabling replies, verify each sending domain has:

- sender authentication;
- verified reply identities;
- router authorization;
- sender adapter configuration;
- audit logging for send attempts and provider results.

If any item is missing, keep inbound forwarding enabled but do not claim
domain-consistent outbound replies are complete.

The public template defaults to `sender.mode=disabled` and
`MAILDESK_OUTBOUND_MODE=disabled`. In that mode, outbound proof gaps are not
sender-domain repair work because no provider is selected.

To enable Cloudflare sending, set both desired-state `sender.mode` and
`MAILDESK_OUTBOUND_MODE` to `cloudflare_email_service`, add a Wrangler
`send_email` binding named `EMAIL`, and populate
`MAILDESK_VERIFIED_SENDER_DOMAINS` only after Cloudflare Email Service readback
proves the sender domain is available.

To enable Resend, set both desired-state `sender.mode` and
`MAILDESK_OUTBOUND_MODE` to `resend`, store `RESEND_API_KEY` as a Worker secret,
and build `MAILDESK_VERIFIED_SENDER_DOMAINS` from Resend domain readback.
Production preflight also accepts `RESEND` as a local compatibility alias for
existing ignored environment files. Resend sender-domain blockers are repaired
in Resend and refreshed through provider readback; they do not use a Cloudflare
sender operation.

## 8. Recovery and acceptance

Before enabling mail, identify the operator responsible for the
[recovery runbook](recovery.md). The seven-day spool ceiling is not an incident
response target; investigate before it expires. A missing or ambiguous outcome
must remain visible until exact evidence supports resolution. Record the local
[acceptance criteria](../acceptance-criteria.md) separately from target-specific
plan, deployment, provider, inbox and reply receipts.
