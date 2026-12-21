#!/usr/bin/env bash
# Local CI — the full check suite for this repo.
#
# CI for maildesk-cf is LOCAL ONLY (no GitHub Actions). Run before pushing:
#   bun run ci
# The global hook chain delegates publication proof verification to
# .githooks/pre-push. See docs/operations/source-publication.md.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${MAILDESK_BUILD_COMPONENT:-}" != ci ]]; then
  # CI has no command arguments. Git's remote name/URL belong to pre-push,
  # whose delegate may forward them here; they are not workflow options.
  exec python3 -B "$ROOT_DIR/scripts/build-workflow.py" ci
fi
cd "$ROOT_DIR"
bun "$ROOT_DIR/scripts/build-root.ts"
export CARGO_TARGET_DIR="$ROOT_DIR/target"

step() { printf '\n==> %s\n' "$1"; }

step "bun install --frozen-lockfile"
bun install --frozen-lockfile

if [[ "${MAILDESK_SOURCE_QUALIFICATION:-}" == 1 ]]; then
  step "capture qualification inputs before checks"
  python3 -B scripts/source_qualification.py --capture-inputs
fi

step "cargo fmt --check"
cargo fmt --check

step "cargo clippy --all-targets -- -D warnings"
cargo clippy --all-targets -- -D warnings

step "cargo test --workspace --all-features"
cargo test --workspace --all-features

step "build closed mail Worker bundles"
# Direct Bun execution keeps inherited host reservation descriptors intact.
bun scripts/build-mail-worker-bundles.ts

step "strict Worker TypeScript"
bun node_modules/typescript/bin/tsc -p tsconfig.workers.json --noEmit

step "strict operational-script TypeScript"
bun node_modules/typescript/bin/tsc -p tsconfig.scripts.json --noEmit

step "bun run build:ui"
bash scripts/build-ui-edge.sh

step "bun run test:workers"
bun test ./tests/workers

step "bun run test:scripts"
bun test ./tests/scripts

step "selective compiler-retirement preservation fixtures"
if [[ -n "${MAILDESK_BUILD_LIFETIME_PROOF:-}" ]]; then
  # Native fixture compilers must remain inside the outer proof's leased lane.
  fixture_tmp="$MAILDESK_BUILD_LIFETIME_PROOF/python-fixtures"
  mkdir -m 700 "$fixture_tmp"
  TMPDIR="$fixture_tmp" python3 -B -m unittest discover -s tests/python -p 'test_*.py'
else
  python3 -B -m unittest discover -s tests/python -p 'test_*.py'
fi

step "scripts/check-template.sh"
bash scripts/check-template.sh --reuse-worker-bundles

if [[ "${MAILDESK_SOURCE_QUALIFICATION:-}" == 1 ]]; then
  step "capture run-bound source qualification inputs"
  python3 -B scripts/source_qualification.py --capture-results
fi

printf '\nlocal CI OK\n'
