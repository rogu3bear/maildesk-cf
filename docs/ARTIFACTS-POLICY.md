# Artifact Policy

`maildesk-cf` is a public template. Runtime evidence, generated builds, local
dependencies, and account-specific receipts must stay out of tracked source.

## Classified Paths

| Path | Class | Policy |
| --- | --- | --- |
| `var/` | operator runtime and proof evidence | Ignored. May contain generated receipts, live evidence readbacks, proof plans, and local cargo-gate logs. Do not commit contents. |
| `target/` | Single Rust compiler envelope plus final site assets | Ignored. Ordinary compiler intermediates are disposable after all consumers settle; `target/site` and exact retained proof/runtime artifacts require their own preservation checks. |
| `build/`, `generated/` | Final Worker products and generated bindings | Ignored. Retain while consumers or exact release/proof obligations need them. |
| `node_modules/` | JavaScript dependency install | Ignored. Recreate with `bun install`. |
| `reports/` | optional generated reports | Ignored if created by local tools. Treat as evidence artifacts, not template source. |

## Receipts

Live receipts must not be committed. Store them under `var/` or another ignored
operator-controlled path. Public examples should use reserved documentation
domains only.

## Release Evidence

Template proof may cite commands and generated file paths, but source changes
should include only reusable code, docs, fixtures, schemas, and configuration
with placeholder resource IDs.

Cache retirement follows a qualified exact-path snapshot transaction after the
encompassing operation. Source/lockfiles, session history, active binaries and
retained proof are never inferred expendable from their location. A host cleanup
capability limited to a dev profile does not authorize release/triple siblings.
The repository consumer instead uses the installed held-exclusion API and an
independent exact dependency-payload classifier. Fingerprints, dep-info and
available source must establish regeneration. Unhashed workspace payloads also
require native Cargo workspace targets and matching crate types. Signed binaries
and products outside the compiler profiles remain protected. Only a unit whose payloads all
qualify may lose its dependency metadata. Retained or external hardlinks keep
the entire link set; unknown products, build-script outputs and diagnostics stay.
Only build-script compiler executables with their exact fingerprint and available
dep-info inputs qualify; generated `out/` contents do not follow them into retirement.
The transaction's plan, journal, hashes and readback remain under ignored `var/`.
Classification prepares a lexical keep-path membership index once per snapshot.
Queries check each name and its ancestors, preserving the existing Path component,
anchor and normalization rules without filesystem resolution or prefix guessing.
The same index protects payloads and their dependency metadata; persisted keep
paths and all eligibility, exclusion and readback gates remain unchanged.
External `build` and `generated` products remain outside retirement. Ordinary
directories keep their existing full content mapping; a regular file at either
name is retained and hashed as that exact path (including executable build
scripts). File hashing uses a no-follow, nonblocking descriptor and checks file
identity before/after reading. Absent paths remain absent; top-level symlinks,
including dangling links, and special files hold instead of being ignored or
treated as directories. Existing directory-interior inventory semantics remain
unchanged. These hashes are rechecked by the existing transaction gates.

The callable core optionally accepts
`prepare(..., transaction_limit_bytes=64 * 1024 * 1024)`. This emits a v3 plan
binding that limit to the entire new plan, journal and receipt. The complete
serialized snapshot (including source, workspace, keep/control data and external
`build`/`generated` products) is counted inside exclusion before opening the
plan. The plan must also fit the existing 32,000,000-byte reader limit. All
possible unlink intent/completion records and terminal evidence are reserved
before the plan is written; `apply` independently checks the exact plan and
reserves before journal creation. JSON escaping counts toward the limit.
No optional apply argument can enlarge the plan's bound. Default v2 calls and
the repository-fixed CLI retain their existing behavior.
Only v3 plan persistence uses compact JSON: all snapshot fields and values
remain unchanged, and the bound counts the exact compact bytes before writing.

The bounded receipt preserves acknowledged paths, effect-dispatch state and
partial/uncertain status. Its diagnostics explicitly retain only the first 1024
characters of an error and up to eight causes (128 characters per type name);
provider details are omitted.
Truncation is marked. A failed final measurement is recorded separately and
does not erase effect evidence. This is a serialized-byte limit, not a physical
allocation quota or a guarantee against unrelated write/fsync failures. The
caller must budget filesystem allocation and its own checkpoint/config/output
separately, durably checkpoint before dispatch, and block future transactions
until every missing, partial or uncertain terminal is reconciled. Never replay
a spent plan or journal; even a verified journal with a missing receipt is
unresolved for that caller. This interface alone does not qualify a host caller
or authorize installation, cleanup or activation.

On a v3 failure, `provider_reason` is a finite `PRESERVATION_` reason token or
`null`. It comes only from the already verified provider's actual `Hold`, with
matching v1 HOLD schema and reason/code; messages and arbitrary exception details
are never reason evidence. No provider is loaded or queried to extract it.
This field does not change partial/uncertain status or authorize reconciliation.
A caller considering a known pre-effect BUSY/LEASED disposition must independently
read back the exact plan-bound receipt, require `HELD_NO_EFFECT`, no dispatch and
no removed paths, and verify a complete STARTED/STOPPED-only journal. Any intent,
missing/contradictory evidence or unknown reason keeps the transaction held.
Any later eligible operation needs a fresh exact plan; old plans are never retried.

Settlement binds processes by PID and birth identity. Partial native records,
incomplete population coverage and unresolved generation changes retain the
cache. A later owned child may reuse a PID only after an independent identity
read established the earlier generation ended; both births remain in history.
The operation root never rebinds. A refused operation's receipt is immutable;
it cannot be replayed to authorize retirement.
