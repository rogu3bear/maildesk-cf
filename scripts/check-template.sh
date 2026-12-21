#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${MAILDESK_BUILD_COMPONENT:-}" != ci && "${MAILDESK_BUILD_COMPONENT:-}" != template ]]; then
  exec python3 -B "$ROOT_DIR/scripts/build-workflow.py" template "$@"
fi
bun "$ROOT_DIR/scripts/build-root.ts"
export CARGO_TARGET_DIR="$ROOT_DIR/target"
bundle_check=build
if [[ "$#" == 1 && "$1" == --reuse-worker-bundles ]]; then
  bundle_check=verify
elif [[ "$#" != 0 ]]; then
  echo 'usage: check-template.sh [--reuse-worker-bundles]' >&2
  exit 1
fi

echo "== public template files"
for file in AGENTS.md README.md .env.example package.json tsconfig.json wrangler.toml wrangler.mail-router.toml wrangler.mail-outbound.toml wrangler.routing-health.toml wrangler.d1-preview.toml wrangler.mail-canary.toml wrangler.mail-heartbeat.toml workers/mail-heartbeat/src/index.ts migrations/0010_route_proof_ledger.sql migrations/0011_mail_canary_coverage.sql docs/operations/mail-canary.md scripts/build-router-wasm.ts scripts/build-mail-worker-bundles.ts scripts/preflight.ts scripts/cf-command-contract.ts scripts/cf-profile-contract.ts scripts/cf-schema.ts scripts/cf-sender.ts scripts/cf-email-routing.ts scripts/cf-d1-evidence.ts scripts/check-cf-provisioning.ts scripts/check-domain-enrollment.ts scripts/compile-fleet-readiness.ts scripts/check-relay-topology.ts scripts/compile-dark-plan.ts scripts/materialize-d1-preview-config.ts scripts/wrangler-config.ts scripts/worker-runtime-provenance.ts scripts/check-maildesk-closeout.ts scripts/collect-live-evidence.ts scripts/plan-mail-proofs.ts scripts/receipt-maildesk.ts scripts/refresh-sender-domain-ack-manifest.ts scripts/apply-sender-domain-ack-manifest.ts scripts/send-mail-probes.ts scripts/verify-maildesk.ts workers/shared/router.ts docs/ARTIFACTS-POLICY.md docs/SCRIPT-OWNERSHIP.md docs/roadmap.md docs/architecture/adr/0001-rust-router-worker-authority.md docs/architecture/template-standard.md docs/architecture/rust-router-contract.md docs/architecture/runtime-contract.md docs/architecture/outbound-identity.md docs/operations/cf-contract.md docs/operations/dark-deployment.md docs/operations/deliverability.md docs/operations/horizontal-verifier.md docs/operations/production-rollout.md ops/cloudflare/maildesk-cf.surface.md ops/cloudflare/maildesk-cf.desired-state.schema.json ops/cloudflare/relay-spool-lifecycle.example.json config/policy.example.json config/desired-state.example.json config/domain-enrollment.example.json config/domain-enrollment.schema.json config/fleet-readiness.example.json config/fleet-readiness.schema.json ops/cloudflare/d1-migrations.toml ops/cloudflare/d1-policy-projections.toml; do
  test -s "${ROOT_DIR}/${file}"
  echo "ok ${file}"
done

echo "== domain enrollment"
bun run check:domain-enrollment -- --enrollment config/domain-enrollment.example.json --desired-state config/desired-state.example.json --policy config/policy.example.json --json >/dev/null

echo "== fleet readiness compiler"
bun run compile:fleet-readiness -- \
  --input config/fleet-readiness.example.json \
  --expected-policy-projection-sha256 sha256:ccca416b63ed8c497a7d02b5e59861a7e481b45ed81646168c180944e286be13 \
  --json >/dev/null

echo "== local strategy files"
for file in NORTH_STAR.md ANCHOR.md CLAUDE.md; do
  if [[ -e "${ROOT_DIR}/${file}" ]]; then
    echo "local-only ${file}"
  fi
done

echo "== personal data scan"
# Scan tracked files plus new, non-ignored files that could enter the next
# commit. A gitignored `.env` (which legitimately holds local credentials) is
# excluded, while a moved config is covered before it is staged. `--no-messages`
# suppresses only paths deleted by the current diff; matching content still
# fails the gate. Local strategy files are excluded via pathspec; tracked
# AGENTS.md is part of the public scrub boundary.
scan_files="$(mktemp)"
# Resolve inventory separately: a Git/export failure must not be swallowed by
# grep's expected no-match exit. Keep ordinary tracked+untracked scan semantics.
if ! bun "$ROOT_DIR/scripts/source-files.ts" --template-scan > "$scan_files"; then
  rm -f "$scan_files"
  echo 'template source inventory unavailable' >&2
  exit 1
fi
scan_output="$(
  xargs -0 grep --no-messages -InE \
      -e '/Users/' \
      -e 'CLOUDFLARE_ACCOUNT_ID=[A-Za-z0-9]' \
      -e 'CLOUDFLARE_API_TOKEN=[A-Za-z0-9]' \
      -e 'mlnavigator\.com' \
      -e 'windowdrop\.pro' \
    < "$scan_files" || true
)"
rm -f "$scan_files"
if [[ -n "${scan_output}" ]]; then
  echo "${scan_output}"
  echo "personal or production-specific data found" >&2
  exit 1
fi

echo "== reserved examples"
grep -RInE 'example\.com|example\.net|example\.org' \
  --exclude-dir=.git \
  --exclude-dir=.wrangler \
  --exclude-dir=target \
  --exclude-dir=generated \
  --exclude-dir=var \
  --exclude-dir=node_modules \
  "${ROOT_DIR}" >/dev/null

echo "== rust router authority"
if grep -RInE \
  -e 'function routeAddress' \
  -e 'const roleAlias = domainPolicy\.role_aliases' \
  -e 'interface RouterPolicy' \
  "${ROOT_DIR}/workers/mail-api/src" \
  "${ROOT_DIR}/workers/mail-router/src"; then
  echo "Worker-local mail policy logic found; use workers/shared/router.ts" >&2
  exit 1
fi

echo "== rust tests"
cargo test --manifest-path "${ROOT_DIR}/Cargo.toml"

echo "== example policy"
cargo run --manifest-path "${ROOT_DIR}/Cargo.toml" --package maildesk-router --bin maildesk-policy-check -- \
  "${ROOT_DIR}/config/policy.example.json"

echo "== worker typecheck"
if [[ -d "${ROOT_DIR}/node_modules" ]]; then
  if [[ "$bundle_check" == verify ]]; then
    (cd "${ROOT_DIR}" && bun scripts/build-mail-worker-bundles.ts --verify-inputs)
  else
    (cd "${ROOT_DIR}" && bun scripts/build-mail-worker-bundles.ts)
  fi
  (cd "${ROOT_DIR}" && bun node_modules/typescript/bin/tsc --noEmit)
  (cd "${ROOT_DIR}" && bun scripts/preflight.ts --mode template)
  (cd "${ROOT_DIR}" && bun run check:cf-provisioning -- --json >/dev/null)
  (cd "${ROOT_DIR}" && bun run verify:maildesk -- --json >/dev/null)
else
  echo "node_modules missing; run bun install before worker typecheck and preflight"
fi

echo "template check passed"
