# Getting Started

This guide is for a new project created from the `maildesk-cf` template.

## Tool prerequisites

Install Bun, Rust/Cargo with `wasm32-unknown-unknown`, and `wasm-pack` before
running local checks. Full UI/release proof additionally needs cargo-leptos
0.3.11 and worker-build 0.7.5. The UI wrapper resolves the exact wasm-bindgen CLI
version from Cargo.lock and installs it in the ignored repository-local
`var/cargo-tools` directory if absent; this requires network/tool installation
permission on a fresh machine. No sibling checkout or private strategy file is
required. Dependency lockfiles and build manifests bind resolved versions.

For account work install the [official Cloudflare CLI](https://developers.cloudflare.com/cf/get-started/)
with `npm install --global cf`. See [Cloudflare setup](cf-contract.md) for
named profiles, scoped tokens and exact account selection.

## 1. Initialize Names

```bash
scripts/init.sh acme-maildesk
```

Use a 1–48 character lowercase kebab-case project name. Initialization refuses
missing, non-writable or symlinked inputs and provider-bound Wrangler configs
before changing files. The script rewrites template
identifiers in public source files. Stable dotted schema filenames and Maildesk
operation IDs retain their public namespace. It does not provision Cloudflare resources.

## 2. Review Policy

Start with the Rust router policy model in `crates/maildesk-router`.
Copy `config/policy.example.json` to `config/policy.local.json` for local
experiments. Local policy files are ignored so template users do not
accidentally publish private domains or operator addresses.

Define:

- domains;
- role aliases;
- personal aliases;
- operator addresses;
- default reply identities;
- allowed reply identities.

The router should pass tests before edge adapters are connected.

## 3. Check Cloudflare setup

```bash
cf --version
bun run check:cf-provisioning -- --installed --installed-access --desired-state config/desired-state.example.json --json
```

This checks the installed command schemas offline. After selecting an explicit
account and preparing private desired state, follow the
[preview and readback steps](cf-contract.md#preview-setup). Production
preflight and review must precede provider changes.

## 4. Run Local Checks

```bash
bun install
bun run preflight:template
cargo test
bun run typecheck
bash scripts/check-template.sh
```

These checks prove local template hygiene and router behavior. They do not
prove live Cloudflare account state.

Before a real deployment, export production variables or use a local ignored
environment file, then run:

```bash
bun run preflight:production -- --env-file .dev.vars
```

See [preflight.md](preflight.md) for the full variable contract.

## 5. Roll Out Production Carefully

For the already-built operator UI, use the local-only foreground launcher:

```bash
bun --no-env-file scripts/preview-ui.ts
```

Open the printed loopback `/desk` URL, normally `http://127.0.0.1:57591/desk`.
The UI clearly says **Template preview** and shows empty local route state.
This launches the retained Worker and hashed site assets without compilation,
loads no private policy, uses an isolated local D1 and empty env file, excludes
application/provider credentials, and disables outbound. It does not use the
production Wrangler config's build command or mail bindings. Ctrl+C stops the
owned process; its local state and receipt stay under ignored `var/proof/`.

For a bounded startup/assets/stop check, use
`bun --no-env-file scripts/preview-ui.ts --check --port 0`. On a guarded host, admit this runtime
through the existing normal resource request before launch; never lower its
estimate or clear an inherited capability. The launcher forwards the actual
normal reservation descriptor. Build qualification is a separate operation if
the required products are absent or fail verification.

The launcher boundary tests select the exact current file with
`bun --no-env-file test ./tests/scripts/local-ui-preview.test.ts`; keep the `./`
prefix so Bun does not treat the path as a substring selector for other tests.

Use [production-rollout.md](production-rollout.md) as the release runbook.
Use [deliverability.md](deliverability.md) as the mail-authentication and probe
strategy. Use
[../architecture/outbound-identity.md](../architecture/outbound-identity.md)
before enabling replies from domain identities.

## 6. Avoid Broad Email Tests

For deliverability and reputation, do not use broad live-send smoke tests as
normal verification. Prefer provider state reads, DNS reads, binding reads, and
one explicit targeted delivery test only when needed.

## 7. Understand supported recovery

New instances use inbox relay, not a new mailbox/composer. Read
[recovery.md](recovery.md) before enabling either processing switch. Test local
[acceptance criteria](../acceptance-criteria.md) first; any live canary needs an
exact target and separate provider, inbox and reply receipts.
