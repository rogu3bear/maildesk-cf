# maildesk-cf

`maildesk-cf` is a standalone Cloudflare-edge mail-routing template.

It gives teams a reusable starting point for domain-consistent operator delivery:
mail arrives through Cloudflare Email Routing, routing policy is decided by a
Rust core, state is stored on Cloudflare, and replies are sent from approved
domain identities.

## Positioning

`maildesk-cf` is an optional extension in a Cloudflare-native stack:

- use it alone when you need a mail desk;
- use `cf` to provision and verify Cloudflare account state;
- use `leptos-cf` conventions when building the operator UI;
- keep the router core independent, testable, and reusable.

It supports two explicit operator-delivery modes: `inbox_relay`, which wraps
mail for an existing operator inbox and relays ordinary replies from the public
route identity, and the legacy `web_desk` alternative. It is not a private
mailbox, Gmail add-on, marketing sender, CRM, ticket system, or helpdesk clone.

## Core Loop

1. A message arrives at `role@example.com`.
2. Cloudflare Email Routing invokes the inbound Worker.
3. The Worker converts the event into a Rust router input.
4. The router returns a policy-backed route decision.
5. In `inbox_relay`, Maildesk generates one bannered delivery per authorized
   operator with an opaque reply address; D1 stores only the token hash.
6. The original MIME is parsed ephemerally and is not retained after successful
   processing. R2 is a bounded relay/recovery spool only.
7. The operator replies normally from the existing inbox.
8. Maildesk re-authenticates the operator and asks the Rust router to authorize
   the original public identity.
9. A durable Queue job sends the reply through Cloudflare Email Service.
10. Body-free D1 audit and route-health state record each distinct evidence plane.

## Repository Shape

Bots can use an optional [read-only Maildesk MCP adapter](docs/operations/bot-mcp.md)
for their authorized routes and existing delivery-status evidence. The existing
mailbox connector remains the content path. The MCP example is disabled and provides no send,
message-content, activation or email-trigger capability.

```text
maildesk-cf/
  src/                  # Leptos Router UI and Cloudflare SSR adapter
  style/                # public-site and operator-desk design system
  assets/               # template-safe icons, manifest, and edge headers
  crates/
    maildesk-router/    # Rust routing and identity policy core
  workers/
    mail-router/        # Cloudflare Email Worker adapter
    mail-api/           # HTTP API and outbound adapter placeholder
    shared/router.ts    # TypeScript boundary around the Rust WASM router
  migrations/           # D1 schema
  ops/
    cloudflare/         # desired state, migration inventory and verification
  config/
    policy.example.json # documentation-safe policy fixture
  docs/
    architecture/       # architecture and threat model
    operations/         # setup and verification runbooks
  scripts/
    check-template.sh   # local template hygiene checks
```

## Cloudflare setup

Production setup and verification use the official [Cloudflare CLI](https://developers.cloudflare.com/cf/get-started/).
Template checks work offline without a Cloudflare account. Keep the project’s
Wrangler files for builds and binding declarations.

```bash
npm install --global cf
cf --version
bun run check:cf-provisioning -- --installed --installed-access --desired-state config/desired-state.example.json --json
```

For a real instance, follow [Cloudflare setup and verification](docs/operations/cf-contract.md)
to enroll a named profile or supply a scoped token, bind the account, preview
resources and verify live state. A successful schema check proves local CLI
compatibility only.

## Router Contract

The Rust router is the template's product core. It owns the deployable policy
shape, route decisions, and reply authorization. Workers and UI surfaces should
adapt around that typed contract rather than duplicating routing behavior in
provider glue.

Start with [docs/architecture/rust-router-contract.md](docs/architecture/rust-router-contract.md)
before changing inbound routing, outbound identity, or policy validation.

The full runtime shape is described in
[docs/architecture/runtime-contract.md](docs/architecture/runtime-contract.md).
Domain-consistent replies are covered in
[docs/architecture/outbound-identity.md](docs/architecture/outbound-identity.md).

## Runtime Targets

- Cloudflare Workers
- Cloudflare Email Routing
- Cloudflare Email Service
- D1
- R2
- Queues

The generic legacy web-desk Worker remains available through `wrangler.toml`.
Inbox relay uses three isolated deployment targets: the Email router at
`wrangler.mail-router.toml`, the queue-only outbound consumer at
`wrangler.mail-outbound.toml`, and the D1-plus-assets routing-health UI
at `wrangler.routing-health.toml`. Production resource creation remains
governed by `cf`; these files document and typecheck the app-side binding
boundary. The D1-only `wrangler.d1-preview.toml` is not deployable as a Worker;
it gives preview migration rehearsal a separate governed config and operation
identity without binding preview storage to any production Worker.

The routing-health dashboard exposes declared provider state and proof status,
never subjects, message bodies, attachments, thread history, or a composer.

An optional [route canary](docs/operations/mail-canary.md) reads every active
route's configuration hourly, records the last independent proof per path, and
selects a few rotating inbox and reply probes without sending them. Body-free
email alerts report that coverage. `wrangler.mail-heartbeat.toml` is a separate
Worker with no Email binding; it pings an external monitor when the ledger is
fresh. Both examples stay disabled. Current receipts, live provider
configuration, and new mailbox probe results remain separate evidence.
When `MAILDESK_OPERATOR_DELIVERY_MODE=inbox_relay`, `/desk/thread/:id` and web
reply submission fail closed. The legacy shared-token `POST /api/replies` surface is disabled by default with
`MAILDESK_REPLY_API_MODE=disabled`. The existing Google-hosted operator inbox
is the normal human reading and reply path. Enable `token` mode only for an
explicitly service-bound generic web-desk integration.

For a dark deployment, keep both `MAILDESK_INBOUND_RELAY_MODE=disabled` and
`MAILDESK_REPLY_RELAY_MODE=disabled`. This allows bindings and route-health
state to be proven before the separately reviewed canary first enables inbound
processing and later enables reply processing. The deprecated single switch is
accepted only when neither split switch is supplied.

Optional fallback sender adapters can be added later. The default path should
remain Cloudflare-first.

## Build

The Worker build requires `wasm-pack`, `cargo-leptos`, `worker-build`, the Rust
`wasm32-unknown-unknown` target, Bun, and Cargo. The build wrappers resolve the
locked `wasm-bindgen` ABI and install its matching CLI under ignored local
tooling state so generated JavaScript and WASM stay compatible.

UI builds pin `cargo-leptos` to `0.3.11` and `worker-build` to `0.7.5`.
The UI wrapper validates the selected version and prefers the ignored
`var/cargo-tools/cargo-leptos-0.3.11/bin/cargo-leptos` executable when present.
Cargo-leptos 0.3.5 hardcodes a separate frontend target; 0.3.11 supports the
declared `front-target-dir = "CARGO_TARGET_DIR"`. All compilation uses the
repository's `target/`, including the frontend, SSR Worker and Rust router.
`wasm-pack --out-dir` selects final bindings under `generated/`, not a compiler
cache. Dev/test profiles disable debug information and incremental sessions for
workspace crates as well as dependencies, while retaining host dynamic-library
structure. New custom profiles must inherit these settings unless a specific
diagnostic contract requires otherwise.

Combined CI reuses its completed Worker build only after verifying every
recorded input, the Worker filename inventory, Rust source inventory, tool
versions and final output hashes. Standalone `check:mail-worker-bundles` still
rebuilds the complete closure. A changed or missing input refuses reuse.

Compiler intermediates are disposable after the entire build/test/package
operation settles. Final products under `build/`, `generated/` and `target/site`
are separate from compiler cache. Ordinary `ci`, `build:ui`, `build:router-wasm`,
`build:mail-workers`, `check:mail-worker-bundles`, `check:ui`, `test:workers`,
`test:scripts`, `typecheck`, preflight aliases and `check:template` package commands
enter `scripts/build-workflow.py`.
Build-then-test and build-then-typecheck keep their consumers inside one operation.

On a host with the qualified installed Disk Guard preservation API, enable this
local lifecycle in ignored `var/build-cache-retirement.json`:

```json
{
  "schema": "maildesk-local-cache-lifecycle/v1",
  "authorization_ref": "existing-operator-instruction",
  "resource_request": "var/native-resource-request.json",
  "pin_dispositions": []
}
```

The reference must identify real authorization for the operation; when retirement
is selected, it must authorize retirement of ordinary compiler cache.
Use the existing complete resource request and its unchanged growth estimate.
`pin_dispositions` contains only exact independently authorized dispositions for
this target; an empty list preserves all pins. Never derive permission by copying
the live policy's pins. A new pin or changed pin identity holds cleanup instead
of inheriting an older approval. The actual policy and dispositions are rechecked
inside the held installed exclusion for every fresh transaction.
Configured standalone package commands own admission and automatically qualify
retirement after success; no additional cleanup arguments are needed. A host may
instead set `"ci_completion": "settled-retained"` in that local configuration
to retain compiler cache after ordinary full CI. This mode succeeds only on the
exact clean full-CI command with a complete, genuinely settled lifecycle; it does
not adopt pin dispositions, invoke retirement, or create source-publication
qualification evidence. Other package workflows keep their existing behavior.
Do not use a retained-CI receipt as a source-publication or deployment approval. Each run
keeps a fresh record under `var/proof/build-lifecycle-*`. Without local activation,
template builds retain their original behavior and report that cleanup is not
configured. Direct `bash scripts/ci.sh`, `bash scripts/build-ui-edge.sh` and
`bash scripts/check-template.sh` calls also select this boundary. Their internal
calls remain in the enclosing CI lifetime. TypeScript build functions are components.
Custom encompassing commands can use the explicit outer workflow:

```bash
python3 -B scripts/build-and-retire.py \
  --resource-request var/native-resource-request.json \
  --receipt-dir var/proof/fresh-ci-retirement \
  --authorization-ref existing-operator-instruction \
  --pin-dispositions var/approved-pin-dispositions.json \
  -- bash scripts/ci.sh
```

Use the existing admitted resource request unchanged and a fresh proof directory.
The authorization reference records a real instruction; it creates no permission.
Run this outer workflow outside an inherited reservation. Before any new
classification it records the admitted command's exit, drains both captured
streams to EOF, independently observes all known producer generations using
kernel birth identities, and observes natural unlock of the exact reservation
inode bound before launch. A stream closing does not prove its producer stopped.
Unknown queries, identity drift and settlement deadlines retain cache; the owner
never kills a consumer, scrubs a token or abandons a writer to force completion.
Only the source-bound ordinary producer chains qualify for automatic retirement;
arbitrary commands retain cache even after an observed zero exit. The owner then
checks settled source and qualifies exact Cargo dependency
payloads and associated metadata using fingerprints and available regeneration
inputs. Unhashed workspace libraries and codegen objects additionally require
native Cargo target metadata. Build-script executables require their exact
Cargo fingerprint and dep-info; their generated outputs and diagnostics remain.
Signed binaries and delivered site assets remain
protected. It acquires held provider exclusion and existing Cargo
locks, checks current open consumers and complete hardlink sets, and preserves
locks, products, diagnostics, unknown files and protected evidence. No mutable
provider source, broad target removal or global cleaner is used.

Operation failure retains outputs for diagnosis. A held, partial or interrupted
retirement never replays its journal. Inspect it with
`python3 -B scripts/build_cache_retirement.py reconcile --plan /absolute/plan.json --journal /absolute/journal.jsonl`;
any remaining effect needs a fresh qualified plan. Unsupported provider or
open-file coverage holds retirement. Allocated-byte reduction and filesystem
free-space changes are recorded separately; concurrent activity can affect the
latter. APFS allocated blocks are measurements; preservation compares exact
content, identity, permissions, links and modification time independently.
Standalone build commands leave retirement to their encompassing
operation, never between router generation and bundling.

Nested package commands forward the validated reservation and custody descriptors
and defer cleanup to the real outer lifetime. A command under an external guard
without a matching repository outer operation retains cache and returns status 78
after a successful build. The actual external outer owner must adopt the same
outside-guard lifecycle before launch; an already-active guard cannot be
retrofitted from its nested child. The repository-owned route uses the existing
installed preservation API and needs no provider callback or installation. Never clear
an inherited token or release another operation's lifetime to force cleanup.
Retirement requires a settled committed source candidate; dirty source and failed
operations remain evidence holds.

Current local checks:

```bash
bun install
bun run build:ui
bun run build:mail-workers
bun run check:mail-worker-bundles
cargo test --workspace --all-features
cargo clippy --all-targets -- -D warnings
bun run typecheck
bun run sync:route-policy
CF_BIN=/path/to/cf bun run receipt:maildesk -- --summary var/maildesk-receipt-summary.json
CF_BIN=/path/to/cf bun run collect:maildesk-evidence -- --out var/maildesk-live-evidence.json
bun run verify:maildesk
bun run check:cf-provisioning
bun run plan:dark
bun run plan:maildesk-proofs -- --receipt var/maildesk-receipt.json
bun run check:maildesk-closeout -- --env-file .dev.vars --summary var/maildesk-receipt-summary.json --redact-sensitive --json
bun run apply:maildesk-acks -- --manifest var/proof/maildesk-sender-domain-plan-manifest.local.json --json
bun run send:maildesk-probes -- --from proof@example.com --json
bun run preflight:template
bash scripts/check-template.sh
cargo run --package maildesk-router --bin maildesk-policy-check -- config/policy.example.json
```

These checks verify the Rust router and template hygiene. They do not prove live
Cloudflare account state.

For a local edge-rendered preview of the public site and empty operator state:

```bash
bun --no-env-file scripts/preview-ui.ts
```

The launcher prints the loopback `/desk` URL (default port 57591), checks the
retained UI artifacts, and uses isolated empty D1 state with outbound disabled.
It excludes application/provider environment values and uses no production
config build command. Ctrl+C stops its owned foreground process. A bounded
check is `bun --no-env-file scripts/preview-ui.ts --check --port 0`; it verifies the exact
owned listener and assets, stops, and retains a receipt under `var/proof/`.
This needs Bun, the installed dependencies and `lsof`. On a guarded host, use
the existing normally admitted runtime request unchanged. See
[Getting Started](docs/operations/getting-started.md) for the local/release boundary.

Preview mode is local-only. Production must keep `workers_dev = false`, retain
`MAILDESK_UI_AUTH_MODE = "access"`, and provide
`MAILDESK_ACCESS_TEAM_DOMAIN` plus `MAILDESK_ACCESS_AUD` so the Worker can
validate the Access JWT signature, issuer, audience, and expiry. Generic public
deployments may select `MAILDESK_UI_ACCESS_SCOPE=desk_only`; private routing
instances select `all_routes`, which protects the entire hostname including
static assets in both the edge adapter and Rust server.

The Worker gates build the Rust router and one closed upload artifact per mail
Worker. Generated WASM and role bundles stay ignored under `generated/`; each
Wrangler target verifies the already-built artifact against the complete
source closure without rewriting it after planning. See
[ADR 0001](docs/architecture/adr/0001-rust-router-worker-authority.md) for the
boundary and trade-offs.

`bun run verify:maildesk` emits the horizontal domain matrix for policy,
desired-state, and optional live evidence. See
[docs/operations/horizontal-verifier.md](docs/operations/horizontal-verifier.md).
`bun run check:cf-provisioning` validates the public desired-state fixture
and lists the required `cf schema` checks. `bun run plan:dark` builds the
[source-bound blueprint](docs/operations/dark-deployment.md). With an explicit
account, `bun run preview:bootstrap` also checks six `cf --dry-run` requests
for D1, R2 and Queues. Neither command applies changes.

`bun run collect:maildesk-evidence` reads provider state. Sender evidence
follows the configured provider. `bun run receipt:maildesk` combines collection,
verification and proof planning under `var/`. Pass `--summary <path>` to save
the compact Git HEAD, tree, dirty state and readiness report. Missing proof,
including a missing immutable policy digest or mail receipt, keeps acceptance
open. `bun run plan:maildesk-proofs` lists the remaining gaps.

`bun run check:maildesk-closeout` combines production preflight, receipts and
sender preview status. Use `--env-file .dev.vars` for local configuration and
`--json --redact-sensitive` for a shareable summary. `--refresh-acks` requests
fresh previews. Closeout exits nonzero until instance, edge and mail are proven.

`bun run refresh:maildesk-acks` checks zones and saves expiring local
Cloudflare sender previews. `bun run apply:maildesk-acks` reviews the manifest
locally by default. Execution requires its reviewed `--manifest-sha256`,
`--execute --confirm-plan` and, for multiple operations, `--confirm-bulk-plan`.
See the [sender safeguards](docs/operations/cf-contract.md#sender-domains).

`bun run send:maildesk-probes` dry-runs targeted inbound probes locally by
default and requires `--execute --confirm-live-send --inbound-provider resend`
before it sends mail through Resend. Its reply-API proof mode additionally
requires an explicitly enabled, service-bound legacy API and the reply API
flags before it queues an outbound proof. Sending more than one selected probe also requires
`--confirm-bulk-live-send`.

## De-Templating

After cloning or generating a new project:

```bash
scripts/init.sh acme-maildesk
```

Then review [docs/operations/getting-started.md](docs/operations/getting-started.md).
For production, follow
[docs/operations/production-rollout.md](docs/operations/production-rollout.md)
and [docs/operations/deliverability.md](docs/operations/deliverability.md).

## Preflight

Use template preflight while developing the public template:

```bash
bun run preflight:template
```

Before provisioning a real Cloudflare account, copy `.env.example` to a local
ignored environment file or export equivalent variables, then run:

```bash
bun run preflight:production -- --env-file .dev.vars
```

Production preflight checks the installed read-capability contract, required
Cloudflare account and CLI inputs, policy validity,
and placeholder Cloudflare resource IDs before any account mutation.
The env-file loader accepts only repo-local files, fills missing variables, and
does not print secret values.

See [docs/operations/preflight.md](docs/operations/preflight.md) for the exact
variable contract.

## Roadmap

The template roadmap is tracked in [docs/roadmap.md](docs/roadmap.md). Planned
items there are not complete just because the repository has placeholders.

## Template Hygiene

This repository should not contain personal names, private domains, personal
email addresses, local machine paths, account IDs, tokens, or generated live
receipts. Use reserved documentation examples such as:

- `example.com`
- `example.net`
- `example.org`
- `operator@example.com`

## Current Acceptance

New instances follow the inbox-relay journey. Existing `web_desk` integrations
retain their explicit compatibility mode; they do not define the new-instance
roadmap. The [acceptance criteria](docs/acceptance-criteria.md) bind clean-copy
setup, capability compatibility, identity authorization and recovery to direct
checks. The [recovery runbook](docs/operations/recovery.md) distinguishes safely
unsent work, ambiguous sends and accepted results whose cleanup failed.

Production preflight checks the installed command schemas and authenticated
account. Resource permissions, deployment and mail receipts require separate proof.

## Explicit ordinary reply activation

The current [inbox relay contract](docs/architecture/inbox-reply-relay.md) separates
single-use canary qualification from durable explicit ordinary-route activation.
Mode switches alone grant no authority. Ordinary processing is disabled by
default; activation and claim-ID recovery proposals perform no provider effect.
