# Dormant ordinary-CI source generations

`prospective_source.py` prepares a public ordinary-CI source directory without
creating another checkout, worktree, index, or Git configuration. No workflow,
hook or package script selects it automatically. G stays operative; P, immutable
tested input, startup custody and effect closure remain unqualified. The existing
inactive `prospective_ci_profile.py` describes canonical-repository inputs and
does not admit this new layout. It is not silently promoted or replaced.

## Capture and source semantics

`capture(canonical_repository)` accepts only a clean committed candidate. It
reads the complete Git tree and blob object bytes, preserving 100644/100755 and
supported 120000 symlink modes. It does not use `git archive`, clean/smudge
filters, ignored files, private configuration, or the mutable index as source.
The tree is resolved from the captured immutable HEAD OID, never a second moving
HEAD reference. Final drift/dirty rejection remains. Git replacement objects and
ambient `GIT_*` overrides are unsupported except presentation-only `GIT_PAGER`;
every capture read explicitly disables paging with `--no-pager`. Gitlinks,
output/source collisions, path escapes, symlink chains, directory symlinks and
unexported link targets fail. A capture of dirty/untracked source fails rather
than omitting it. Symlinks to exported regular sources remain symlinks. The
component bounds total source bytes to 100MiB. Git object reads still depend on
the actual Git binary/configuration and external caller's candidate binding;
these dependencies need the later admitted tool closure.

`generation` requires original HOME value hash, original resource request hash
and preservation pins hash. `export_source` uses a new operation ID under the
canonical repository's `var/proof/prospective-native/<operation-id>/input/source`. Existing
or partially created generations cannot be reused; failures retain bytes for
owner reconciliation. It recomputes the Git tree from blob identities, records
SHA256 and lengths, preserves executable modes and refuses known redirected
parents. A clean candidate observation before/after capture is not an atomic
host snapshot or a complete startup/capability proof.

The adjacent `source-manifest.json` binds exact root, public profile, HEAD/tree,
every source path/mode/blob/SHA256 and physical generation mapping. Explicit
`MAILDESK_SOURCE_EXPORT_MANIFEST` and `MAILDESK_SOURCE_EXPORT_SHA256` select it
for the source readers. Verification checks source bytes, modes, symlink targets,
Git tree and inventory again. Source additions/deletions and redirected source
ancestors fail. Exact untracked presentation aliases are checked separately and
are excluded from Git source inventory; their targets remain producer outputs. Generated-output subtrees remain physically distinct from source; any file
created under input/source outside its manifest is rejected. The manifest and its digest are supplied inputs,
not authenticated receipts or independent certificates. Neither chmod, SHA256,
repeated checking nor the tree hash prevents same-UID writes or check/use races.
The host boundary must independently establish immutable tested input.

Exports below the primary checkout must never discover parent Git. Known fresh
generation source roots and adjacent manifests require explicit export selection
even when the manifest is missing. Normal Git consumers require their requested
root to equal Git's top level. An absent, mismatched or unsupported manifest does
not fall back to Git and cannot produce an empty passing inventory.

## Actual public ordinary consumers

| Consumer | Mapping / preserved semantics |
| --- | --- |
| `ci.sh` | Unchanged full check sequence, argv and default activation; source-root-relative invocation only after a later complete controller is admitted. |
| `build-root.ts`, Rust workspace | Physical `output/target` through an exact manifest-bound relative symlink. Cargo accepts only that verified physical target or its exact logical alias; ordinary symlink rejection and all three selector checks remain. |
| Worker bundles / router WASM | Physical `output/generated` through its exact relative alias, including staging/final manifests. Same complete rebuild/reuse checks remain. |
| UI / asset hashes / Worker shim | Exact relative aliases into `output/target`, `output/build/products`, `output/dist`. Same Leptos/worker-build versions and asset checks remain. |
| wasm-bindgen / pinned CLI tools | Nested exact alias `var/cargo-tools` into `output/cargo-tools`. Generic producer fixture/local `var` state maps to `output/build/var`, never outside-owner control/proof. Tool initialization still needs qualification. |
| `git-candidate.ts` and `compile-dark-plan.ts` | Exact declared candidate HEAD/tree after source verification, dirty=false only while the exported source inventory verifies. Ordinary checkouts retain actual Git dirty status. |
| template personal-data scan | Same exclusions and tracked plus non-ignored untracked inventory normally; complete exported source inventory in explicit mode. Inventory acquisition failure is no longer hidden by grep's no-match handling. |
| cfctl command-authority tests | Exported source inventory filtered by the same script/docs/ops prefixes. No installed cfctl/provider operation added. |
| live-evidence synthetic fixture HEAD | Shared candidate reader instead of direct parent-discovering Git. Fixture adapters remain synthetic; no live collection is invoked by the mapping. |
| Python preservation tests | Still the existing full suite in ordinary CI; their own disposable Git repositories retain real Git semantics. Future execution requires that fixture creation be included in the admitted operation. No tests are skipped for lack of Git metadata. |
| cache-lifetime wrapper / finalizer | Existing canonical owner remains unchanged. Export is not another retirement target. A later controller must supply genuine original lease FDs and complete finalization; no wrapper/finalizer activation is provided here. |

The exact physical mapping uses `input/source`, distinct `input/declared`,
`output/{target,generated,build,dist,wrangler,node_modules,cargo-tools}`, and
outside-owner `control/` plus `proof/`. No output is relocated beneath source.
Logical build products and producer var occupy separate internal subdirectories
of the approved output/build generation. The CI-only presentation uses explicit relative symlinks for untracked output
names only. No tracked path may be redirected. Every target and exact link text
is derived from the approved operation mapping and bound in the manifest.
Missing/wrong/escaping aliases fail verification. Targets remain distinct real
directories under output/. No mount, overlay, service or privilege is involved.
This implements a source component, not activation or full ordinary-CI equivalence.

The mapping puts Cargo/Bun/Rustup and user-cache proposals under `cache/`, temp
under `tmp/`, and operation proof under `proof/`, beside `input/` and `output/`. It preserves
original parent HOME provenance without changing the current environment.
`XDG_CACHE_HOME` is only a proposed mapping: it does not govern every macOS
HOME/Library cache. Complete dependency/configuration, toolchain initialization,
Bun env-file opt-out, inherited handles and broker effects remain explicit
unmapped obligations. No copying/reuse of existing tool caches, installation,
network request, external container path or HOME rewrite is implied. Mapping
these directories is not admission of all-tool compatibility or effect closure.


Artifact provenance recognizes only verified export aliases, rejects nested
redirects, and hashes every physical file under each supported artifact root
using the same logical repository-relative names as ordinary mode. Logical
`build` presents `output/build/products`; producer `var` is the sibling
`output/build/var`. The unchanged canonical routing-health config therefore
keeps `build/_worker.js` and `target/site`, without packaging producer state.
The bounded fixture uses that actual tracked config: extra/changed bytes in
build products or site change its digest; var bytes physically outside those
artifact roots do not. No physical file is silently omitted. Any future artifact
root spanning an independently mapped domain refuses unless an actual matching
package consumer exclusion is separately implemented and qualified. Generic
ordinary hashing, nested symlink and Git metadata rejection remain intact.

Negative config tests in compile-dark-plan, preflight and relay topology use
`source-test-fixture.ts` only when explicitly running in an export. It copies
all bound baseline source files/modes/symlinks to a unique producer-owned
`output/build/var/test-sources/<consumer>/source`, with a baseline digest manifest.
Mutations of copied configs preserve actual negative assertions and leave the
tested source untouched. These copies contain no Git metadata and always report
dirty, including before mutation; they cannot report an ordinary clean source
or supply a source inventory. Named compile-dark-plan/preflight/relay-topology copies and manifests are retained
and cannot be reused; parent admission can pre-enumerate these exact child roots.
Their exact output aliases retain existing built
product reads; independent fixture/process lifetime and full copied-code/input
execution still need whole-operation qualification. Ordinary checkout tests
retain their existing paths and behavior. This is not a private-input profile.

## Scope and later execution

Only `public_ordinary_ci` is supported. Private CI, provider-import and public
source qualification are rejected, not interpreted as successful because their
ignored files are absent. Export-mode source readers reject the source-
qualification and template-provider environment selectors. Root owns separate
private/provider declarations and integration. This module does not select
production preflight, emergency provider reads, deployment or publication.

Each real operation still needs source-bound plan/tool/config inputs, original
resource/preservation bindings, unchanged 12GB minimum plus honest additional
overhead, fresh normal Disk Guard admission and actual complete startup/effect/
stream/lease proof. No full CI/native controller or P execution is enabled by
this component. Email drain remains independently gated; routes, pending and
UNKNOWN records are outside this source scope.

The observed exported positive-preflight Cargo policy check is HELD by ordinary
Disk Guard `NESTED_RESERVATION`: copied workspace authority was not declared by
that parent operation. This is not repaired by suppressing its test, replacing
Cargo with a fake pass, changing tokens, or bypassing the guarded launcher. The
unchanged ordinary suite still includes the assertion. Later orchestration must
bind exact `child_workspaces` before fresh parent admission, target/build lanes,
original inherited descriptors, offline tool/dependency inputs and additive
growth. Canonical Cargo-root policy remains independently binding. No compiler
retry, network dependency fetch or whole ordinary-CI pass is supplied here.

The policy call now adds `--locked --offline` only after the existing verified
export observation succeeds (including its bound mutable test-copy context).
Ordinary argv and defaults are unchanged; malformed/missing export inputs
refuse. The actual preflight version/topology/catalog children forward the
original descriptor numbers too. Its one selected copied-source positive test
has a finite ten-minute cold-build budget; ordinary and other test budgets and
assertions stay unchanged. No compiler was run by the source-only flag tests.

Under a real inherited lease, `capture(..., pass_fds=original_numbers)` forwards
those exact descriptors through local inheritance validation and Git reads. No
FD is reopened, duplicated or reconstructed. Missing/invalid original capability
refuses capture; this forwarding observation is not startup/effect settlement.
