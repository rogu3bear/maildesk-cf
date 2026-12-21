# Dormant positive event model

`scripts/native_positive_event_model.py` is a pure-data hypothesis for the
prospective P contract described in the retained backend feasibility design.
It is not an OS adapter or an operative scope choice. Current G remains operative.
No existing reader, validator, ABI, tracker, runtime caller or settlement code
imports this model. Dependencies are Python standard-library data helpers only.

Every snapshot is labelled `MODEL/SYNTHETIC ELIGIBILITY`, reports operation state
`UNPROVED`, and keeps actual permission, host, population, containment, settlement
and publication qualification false. Native-query, ACK and path-callback
authorization are always false. There is no callback argument, IO, loader,
timer, activation option, CLI executor or SETTLED issuer.

## Input contract

Inputs are exact frozen dataclasses, not unbounded JSON or arbitrary decoded
objects. An explicit binding identifies operation/backend digests, observer
epoch and complete observer process identity. Birth is PID plus start seconds
and microseconds; `exec_epoch` is a supplied **logical model epoch**, incremented
for each model EXEC. It is not a claim that native pidversion starts at one or
increments by one. Audit tokens here are supplied digests, not authenticated
kernel tokens. No identity or source digest is verified against a host.

Configuration supplies one exact message version (5–64), the four actual ES
subscription names `ES_EVENT_TYPE_NOTIFY_FORK`, `ES_EVENT_TYPE_NOTIFY_EXEC`,
`ES_EVENT_TYPE_NOTIFY_EXIT`, `ES_EVENT_TYPE_NOTIFY_CLOSE`, no muting/inversion
and two distinct file identities. File identities
include device/inode, supplied ctime, path digest, one link and no truncation.
They model a sentinel match, not filesystem isolation or an atomic host stat
protocol. A matched sentinel inode cannot be smuggled through as ordinary CLOSE
by omitting its slot. An unchanged configuration can be noted again; any change
latches uncertainty and cannot replace the original. Every nested field is
type/bounds checked before equality; malformed fields cannot invoke an equality
callback. This parser is for inert typed data, not a sandbox for arbitrary code.

`Genesis` explicitly supplies a complete, pre-release, pre-baseline initial
population rooted in the observer. At least one producer is required. Every
initial lineage must be rooted and acyclic; duplicates and live-PID conflicts
are rejected. The model accepts the premise as supplied; it does not establish
how to acquire complete genesis on macOS. Missing, denied, or incomplete genesis
is not an empty successful population.

Model messages contain the exact binding/version, global and per-type counters,
actor process and one typed payload: FORK, EXEC, EXIT, or CLOSE. The separate
`TransitionFact`/`note_transition` interface accepts explicit synthetic metadata
from `UNQUALIFIED_MODEL_SOURCE`, bound to the current global observation and
before/after process identities. It is **not a provider event, subscription or
implemented OS mapping**, and never advances or fills a provider counter. The
output always reports `transition_mapping_qualified: false`. Eventual coverage/translation,
including credential and reparent transitions, remains a source/host obligation.
FORK creates a new generation at logical exec epoch one; EXEC preserves birth
and advances its logical epoch. Explicit synthetic transitions preserve birth and epoch.
The current parent/group/session/credentials may change without deleting the
immutable lineage-parent edge. Parent exit never implies child exit.
EXIT preserves the exact accepted wait-format integer. Its conservative model
domain is the ordinary exit byte shifted by eight, or a supported Darwin signal
1–31 with optional core bit and zero exit byte. SDK `sys/wait.h:132–159` supplies
`W_EXITCODE`, `WCOREFLAG`, `_WSTATUS`, `WIFEXITED`, `WIFSIGNALED`, `WIFSTOPPED` and
`WIFCONTINUED`; `sys/signal.h:76–79` declares NSIG32. Pinned `kern_exit.c` masks
the returned wait status with 0xffff. The low-seven-bits127 stop/continue pattern,
mixed or unsupported encodings, and out-of-domain integers are rejected without
closing a generation. This narrowed model domain is not an exhaustive decoder
of every possible ES payload. It does not decode a kernel cause or synthesize an
EXEC for a killed exec attempt. SDK ESMessage.h:711–723 supplies EXIT's wait-format
contract; actual event mapping remains unqualified.

## Ordered model protocol

1. Supply complete genesis, then deliver the actual matching caller start CLOSE.
   Any lifecycle activity before this baseline fails closed.
2. Supply a LIVE, successful, outside-handler start barrier following syscall
   return and through the latest delivered counter. A null/destroyed client or a
   successful callback without the actual witness is insufficient.
3. Supply a binding-specific release receipt. Only then accept producer activity.
   Global counters must advance by one for every accepted message. Each type's
   first observed counter anchors its subsequence; later occurrences advance by
   one. No zero/one initial sequence or counter-query API is assumed. Complete
   global continuity covers intervening model messages even before another
   occurrence of a particular type. Leading bootstrap coverage is the separate
   explicit genesis/no-prebaseline premise.
4. After every enrolled birth has an explicit terminal EXIT, supply a creation
   closure receipt. Silence, a dead parent, or an empty current child list is
   insufficient. Then deliver the distinct matching caller end CLOSE and a LIVE
   end barrier through the latest counter. A dropped tail followed by an end
   witness exposes a gap; a missing end witness remains incomplete and a supplied
   timeout irreversibly latches uncertainty. The model has no wall clock.
5. Separately supply one immutable set of binding-specific effect premises and
   independent consumer gates. Effect premises separately name external brokers,
   legacy capabilities and same-UID writers. Gates separately require launch ACK,
   direct exit, both stream EOFs, exact natural lease release, outside owner,
   CI zero and absence of sticky errors. Omitted or false premises cannot become
   true from lineage, terminal state, scratch permissions or elapsed time.

`model_coverage_eligible`, `model_effects_eligible` and
`model_independent_gates_eligible` remain distinct. `model_eligible` is their
conjunction without uncertainty, only a hypothetical result over supplied data.
Even all true values cannot qualify a real population or operation. A later
message after the end barrier invalidates this sealed finite model span.

## Uncertainty, diagnostics and bounds

Malformed data, unknown birth/execution identity, contradictory/repeated terminal
events, sequence gap/reorder, premature lifecycle, epoch/configuration change,
incorrect sentinel/barrier or bounds exhaustion sets immutable first uncertainty.
The model no-query/ACK/path latch remains set. Later data may preserve a supplied
diagnostic but cannot resume lifecycle reduction, replace genesis/premises or
clear the latch. There is no error-reset/epoch-reset method. Constructing another
model is another untrusted hypothesis, not permission to reopen a spent operation.

Raw diagnostic fields preserve result, errno (including null), byte counts,
flavor, source and origin exactly after bounded validation. The first supplied
diagnostic and the first selected native failure are separate. Selection requires
a negative result or positive errno. Partial bytes/null errno alone remain
acquisition uncertainty. Result0/bytes0/expected136/errno1 is not rewritten as a
syscall result of -1. A selected negative result may retain unknown errno. Neither
field identifies a real OS denier or proves process ownership/nonownership.
Rejected malformed inputs retain only a bounded reason, not arbitrary strings.

At most 64 generations (including terminal history), 4096 accepted events and
4096 separately bounded synthetic metadata transitions,
64 historical references and fixed-size first diagnostics/witnesses/barriers are
retained. Oversized tuples are rejected before iteration/copy; strings must be
fixed-size digests or members of finite enums. Snapshots copy retained data so a
caller cannot mutate terminal receipts, history or the first uncertainty.

Historical global UNKNOWN references retain supplied operation/backend/observer
provenance, including nulls. Successful hypothetical P does not resolve G or
authenticate omitted history. Supplying all required historical references is a
consumer obligation; this model cannot discover or authenticate missing records.

## Source verification and future boundary

`tests/python/test_native_positive_event_model.py` contains fourteen finite
groups corresponding to the design matrix: hypothetical positive span; genesis;
fork/exec/exit identity; reparent/credential/parent exit; sequence/tail loss;
sentinels; barriers; configuration/malformed input; bounds; diagnostics/latch;
independent gates; external effects; binding epochs; and historical UNKNOWNs.
Run only this focused pure-data suite under the host's normal resource admission:

```sh
python3 -B -m unittest discover -s tests/python -p test_native_positive_event_model.py -v
```

This source work neither reruns unchanged watch/ledger tests nor supplies full CI,
native, host, installation or release proof. Exact prospective OS event mapping,
positive genesis, sequencing/ordering, reparent visibility, file identity and
live-barrier semantics remain unqualified. The proposed macOS 27+ descendants
transport additionally needs an exact reviewed candidate, appropriate Apple ES
entitlement/signature, a compatible non-root workload contract, independently
qualified effect/broker closure and a separately authorized finite host plan.
No signing, permission, service, live probe, provider, mail, replay or Actions
effect is part of this prototype. Integration and release remain with the owner.
