# Dormant controlled launch owner

This source candidate prepares callback-driven owner primitives and a separately
compiled OS adapter. It provides no runnable owner entrypoint, observer/client,
authenticated transport, runtime registration, installation or CI caller change.
Current G remains operative. Conditional permission to qualify P is not a pass.
Nothing here emits a population, host, containment, settlement or release receipt.

## Topology and source conditions

The restricted topology is **observer → distinct direct-child owner → producer**.
The operation/backend/observer epoch and observer process remain in `mf_origin`.
The owner has a separate exact process record. Its supplied parent token must
match the observer execution; the producer's fork parent must match the owner.
Native self-PID checks use the owner PID, not the observer PID. These supplied
field matches do not authenticate a transport or establish real ancestry.

Before runtime use, the owner must be a qualified minimal process with its exact
startup/library/creation graph, signal policy, inherited capabilities and lifetime
bound. It cannot be an arbitrary library caller or a co-located ES/UI/dispatch
process whose other reapers are unknown. No zero-startup-child assumption is made.
The observer must cover the owner from before creation and include every relevant
startup branch, or positively exclude that branch's effects. None of that runtime
graph is established by the current source or fake callback table.

Pinned XNU keeps running and unreaped zombie PIDs in its allocation hash and
removes a child during reaping. With no auto-reap, no competing waiter/handler,
no debugger/reparenting/external-custody interference and the parent alive, the
owner may retain its direct child's PID allocation through release. Blocking
SIGCHLD alone is insufficient. Pinned source is not proof of the target kernel.

## Exact plan and primitive behavior

`lo_plan` has a bounded absolute executable, exact argv and explicit environment;
there is no PATH-based executable lookup or `environ` merge in the adapter. The
command digest is a supplied identity, not a verified executable/plan hash.
Allowed environment names are deliberately limited; values are never returned
by snapshots. A CI profile is separately required; this generic primitive does
not prove that declared environment values lack capabilities.

Working directory uses a pre-opened FD plus device/inode. The adapter checks it
is a directory and adds a child-only `posix_spawn_file_actions_addfchdir` action.
It never changes parent cwd. The path label is display metadata; actual acquisition
and the directory-to-repository/source-tree join remain unqualified prerequisites.
Relative `scripts/ci.sh` resolution is therefore not inferred from argv hashes or
an inherited ambient cwd.

All three stdio targets and at least one lease FD must be explicit. Lease FDs keep
their original numbers through `addinherit_np`; stdio uses explicit dup2 from
pre-opened descriptors. The generic primitive permits shared stdio sources;
the inactive CI declaration separately rejects source-number aliases. Neither
policy establishes independent physical stream/EOF channels, which remain a
consumer gate. Cwd cannot alias a passed descriptor. The adapter fstats
exact declared FDs and uses START_SUSPENDED, CLOEXEC_DEFAULT, explicit child signal
mask/defaults and no SETEXEC. This does not authenticate the genuine reservation,
close all parent capabilities or qualify resource release. Original reservations,
resource estimates and preservation pins stay unchanged.

Setup blocks SIGCHLD before setting its default disposition without NOCLDWAIT,
then reads back the local policy. It saves restoration state even if a successful
native result carries an uncertain errno. Such observations do not prove absence
of other reapers. The native adapter is compile-only and has not made these calls.

A returned successful spawn PID is retained before processing later teardown
errors. Positive POSIX error returns are preserved as positive returns, not
rewritten to -1. Failure before any spawn call permits owned signal-policy
restoration; an attempted spawn with unknown child outcome is retained without
retry or an invented empty child set. Supplied fork/exec records must match exact
owner/observer bindings, the returned PID, birth and pre/post execution fields.
Sequence ordering is a diagnostic join only: it cannot prove a complete stream.

**Release has no success path.** Missing candidate facts record a mapping refusal;
even consistent supplied facts record and latch unsupported authenticated
transport. There is no SIGCONT, supplied-true override, eligibility flag or
environment switch that can release a producer. The current primitive is not a
complete launch controller; real enrollment and effect closure remain missing.

Explicit abort is separate from discovery/admission. `lo_abort(context, epoch)`
requires the full expected native child record, including opaque raw audit token,
birth/exec identity and exact parent join. It must come from the caller's
independently qualified authenticated transport/lifecycle source; this module
neither authenticates supplied data nor issues an authorization boolean or
certificate. Candidate diagnostics never provide a default abort target. A
caller cannot turn `lo_note_candidate` correlation into authenticated provenance.

The portable core checks complete structural fields, child/owner PID and parent
joins without decoding SDK token words. It retains the first explicit abort
input separately. Missing or structurally mismatched input consumes the single
request, records a logical failure without a callback and retains the unresolved
child. Native rejection without an attempted signal also forbids reaping through
this primitive. An unresolved context is not silently destroyed/reset/retried.

At the native boundary, the opaque token bytes are copied into the actual SDK
`audit_token_t` with a compile-time size check. Public libbsm accessors validate
PID, pidversion, effective UID/GID, and the parent token's exact owner join; no
counter increment, raw word indexing or POSIX-session/ASID equivalence is guessed.
A kernel `TASK_AUDIT_TOKEN` self observation must match the expected owner epoch
before mutation. These consistency observations do not replace external birth,
transport, startup or custody authentication. Incompatible owner context stops
callbacks and retains uncertainty.

The adapter makes at most one `proc_signal_with_audittoken(..., SIGKILL)` call,
never `kill(pid, ...)`, a group signal or token/PID reacquisition fallback. The
API's return is an errno **value**: result0 succeeds even if observed ambient
errno is33; both are retained independently. Stale/denied/other positive errors
and incompatible negative results remain failures, not child-terminal facts.
The native state and core each consume their attempt, including validation loss.

A separate real native compatibility fixture already established the selected
API's stale-epoch ESRCH, current handled signal despite ambient errno33 and
current owned SIGKILL/positive wait on its observed Darwin target. That retained
fixture proof is not an execution of this adapter or the complete controller,
not an authenticated future transport and not a P or outer-settlement pass.

Reap is allowed only after an actual abort signal attempt and intact owner
custody. It polls only the direct child with WNOHANG, at most64 calls. ESRCH is
retained, not interpreted as terminal. ECHILD, unexpected PID, stopped/continued
status, missing status or owner mismatch latches lost custody and stops native
callbacks. Only a valid direct-child terminal wait consumes the PID slot; later
signals are forbidden, including when another diagnostic remains uncertain.
Restoring parent signal state is deferred until child reaping or a known
pre-spawn failure. The internal lost-custody guard covers unproved/ambiguous
status and exhausted bounds; it does not prove an external actor's custody.

## Diagnostics and proof

Snapshots retain immutable first failure, first rejected candidate, accepted
candidate, setup/spawn/abort records, first wait, first wait failure, terminal and
restore separately, including exact signal-call presence, errno-value result and
raw ambient errno. Thus a later ECHILD or restore failure cannot disappear behind
an earlier mapping rejection. A native-call presence tag distinguishes native
result0/errno0 from a logical refusal with no native call. Snapshots copy fixed
bounded data; file-actions and spawn-attribute destruction each have independent
typed presence/result/errno records even after a primary error, including their
successful results. An absent record does not mean a successful teardown.
Snapshots omit command/env strings. No retained error can be cleared by
another candidate, backend or cleanup result. Cleanup facts are not settlement.

`launch_owner_unit_fixture.c` links only `native_launch_owner.c` and fake callbacks.
It does not link or execute `native_launch_owner_os.c`. Tests cover order, supplied
join/refusal, distinct identities, plan bounds, partial effects, diagnostic
retention, missing/mismatched/wrong-epoch inputs, stale/denied positive errors,
result0 with ambient errno33, no-repeat/lost-context stops, terminal preservation
and poll bounds. Failed fake
contexts intentionally remain retained until fixture exit; no real child exists.
Native adapter compilation proves SDK compatibility, not host execution.

## Public ordinary CI declaration

`prospective_ci_profile.py` is an inactive metadata specification for public
ordinary CI only. It binds the complete declared ordinary check sequence, exact
command/tool/environment hashes, descriptor roles including cwd/control/lease,
known repository/cache/tool-install/temp effect roots, config-denial inputs and
original resource/pin hashes. HOME metadata must retain its original-parent
origin; the module reads or changes no environment value. It is a required-input
subset, not a complete transitive dependency/config capability graph.

Private provider-import/optional provider inputs/private-policy checks and public
source-qualification capture are unsupported extensions requiring separate
source-bound declarations. Existing public/private consumers and checks remain
unchanged. Automatic env-file loading must be disabled in a future CI-only
consumer without removing legitimate normal/private configuration behavior;
opt-out alone does not revoke direct filesystem or broker access. Complete-looking
metadata still returns an inactive declaration and `require_execution()` always
refuses. No assistant-authored profile is a physical exclusion certificate.

Actual writer/broker exclusion must cover shared repository outputs, dependency
caches, user caches, temporary paths and tool installation, including unknown
same-UID holders. No existing isolation backend is asserted or created. A real
boundary, exact owner startup/control transport, available signature/entitlement
and a finite authorized host/consumer plan remain prerequisites for later use.
No OS spawn/signal/wait/process/FD/cwd/Mach/client probe, service, VM, UID, signing,
permission, provider, mail, replay, Actions, commit or push is authorized by this
source candidate. Source tests do not shorten CI or reopen earlier UNKNOWNs.
