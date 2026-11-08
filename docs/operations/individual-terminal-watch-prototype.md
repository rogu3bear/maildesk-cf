# Dormant individual terminal watch prototype

This source prototype models one registered process birth's terminal evidence.
It is not installed, selected by build retirement, or accepted by source
publication. `native_processes.c/.py` remain ABI 5 with their strict UID checks;
the tracker and receipt validator are unchanged. No schema-v3 settlement issuer,
activation switch, CLI, OS transport adapter or native loader is provided.

The C module accepts injected operations. The only supplied transport is the
controlled test fixture. Running these tests exercises no real process query,
queue registration, credential transition, signal or permission change.

## Boundaries

`scripts/native_terminal_watch.h/.c` own prototype ABI 2, sample and receipt
layouts, admission, tokens, queue lifetime, event validation and retained errors.
This ABI is separate from the shipping process-reader ABI. Python's
`WatchPrototype` requires an explicitly supplied transport; its default
constructor refuses to run. It validates ctypes dimensions and decoded evidence,
and reports synthetic evidence with host, containment and settlement
qualification always false. Binding metadata does not activate anything.

Each transport must own a stable logical queue lifetime identity, keep its
descriptor private, serialize all calls and never recycle a handle within a
context. `describe` is an injected contract, not a claimed public kernel queue
generation identifier. No OS implementation of that contract has been supplied
or qualified. Descriptor loss or replacement cannot be repaired by re-opening a
queue; teardown must not close a descriptor whose ownership is lost.

The caller supplies an initial admitted sample under the existing
`(PID, start seconds, start microseconds)` generation model. The prototype does
not establish the caller's full relationship admission or authorization and
does not claim kernel-atomic, collision-free birth registration. An eventual
consumer must retain the original strict admission evidence independently.

## Admission and terminal evidence

1. Create an operation/backend-bound context with nonzero 32-byte bindings and
   a limit from 1 through 16,384. Check queue lifetime and close-on-exec status.
   The observer lifetime must remain the same; restart cannot restore watches.
2. Require a complete expected self-UID, active, non-exiting birth sample.
   Read a full SDK `kinfo_proc` pre-row and require the exact expected PID/birth
   and initial UID. Retain raw sampled UID, parent, group, flags and status.
3. Submit one `EVFILT_PROC` / `NOTE_EXIT` change with
   `EV_ADD|EV_ENABLE|EV_RECEIPT`, zero data, an opaque token and zero timeout.
   Require exactly one matching successful registration receipt
   (`EV_ERROR`, data zero). That receipt is never an exit event.
4. Verify the same queue lifetime, read and retain a complete self-UID active
   post-row of the same birth, then check queue lifetime again. Failed, absent,
   partial, foreign-UID, zombie, exiting or changed-birth samples fail admission.
   An exit racing the post-row remains UNKNOWN even if an event was queued.
5. Keep the same registration. A zero-event poll leaves it pending. Only a
   matching token, PID, filter, `NOTE_EXIT`, EOF/one-shot flags and zero data
   can record individual terminal evidence. No status/details were requested.
   Queue lifetime is checked before and after event delivery. A UID change
   after admission requires no new process read; the fixture verifies that
   polling cannot query the changed credential or manufacture a stable edge.
6. Retain terminal tombstones. Never re-add a PID/filter while unresolved, or
   re-admit an old birth. A later distinct birth using the PID needs its own
   full bracket after the old terminal was consumed. Root rebinding is not
   authorized by this prototype; there is no root/tracker integration.

Tokens contain a process-lifetime context serial and a process-lifetime sequence
that are never reused, including after failure or destruction. The queue's
opaque event token is that unique sequence. Both counters reject exhaustion;
receipts retain operation/backend bindings. These are correlation tokens, not
secrets or proof against a malicious same-process transport. Context isolation
and an honest, qualified backend are necessary assumptions.

Any denial, malformed result, unexpected count/flags, invalid token, changed
binding, queue loss or capacity failure poisons that context. Further register
or poll calls cannot recover it. Receipts remain inspectable for diagnostics.
Closing pending watches records unresolved teardown, never target exit.
`destroy` requires explicit close and only frees context memory. The owner must
retain snapshots before destruction. No detached monitor or cancellation exists.

Rejected poll output is separate from accepted birth receipts. Validation and
queue-lifetime checks precede committing a terminal event. Duplicate, stale or
malformed events cannot overwrite the first accepted terminal event, its order,
or admission evidence, including when no Python consumer has read it yet.
The individual terminal receipt remains true while the context becomes UNKNOWN.
`mw_rejections` exposes retained raw poll output, result/errno, stage/error,
context and operation/backend bindings, including an unattributed token. Its
bound is one output: sticky failure prevents any subsequent IO poll. An invalid
reported event count is retained with the single supplied output slot; this
does not invent missing outputs. The diagnostic reader remains usable after
failure and close, until context destruction; teardown does not replace it.
Python exposes those diagnostics without replacing its prior accepted cache.
Its cache may lag a C terminal if a fault occurs before Python consumes it;
the independent C lookup/snapshot retains the exact accepted receipt.
ABI 2 adds this diagnostic contract and a prototype `/v2` Python evidence schema;
ABI-1 prototype inputs are rejected rather than silently reinterpreted.

## Independent obligations remain independent

A registered parent's exit does not prove descendant exit, producer population
coverage, containment, launch acknowledgment, stdout/stderr EOF, exact lease
release, an outside owner or successful CI. The prototype accepts no settlement
record and cannot clear these obligations. Existing source qualification rejects
both the prototype evidence itself and any attempted reader-ABI substitution.
Tests also add valid individual terminal evidence to otherwise valid ABI-5
receipts with each independent gate broken and require continued rejection.

In particular, foreign-UID descendants and unregistered peer UID drift can leave
global containment UNKNOWN after all registered individuals have exited. There
is no fork-enrollment mechanism here. Historical failed operations and their
pending/UNKNOWN records must never be reopened or reinterpreted using this code.

## Synthetic checks

Use the normal resource guard with an admitted output directory for compilation
of `tests/python/terminal_watch_fixture.c`, then execute that fixture through the
same guard. The fixture replaces all identity/queue/descriptor operations and
checks pre/arm/post races, receipt confusion, partial/denied reads, PID reuse,
context/token forgery, zero polling, repeated events, bounds and lost descriptors.

The Python suite is `tests/python/test_native_terminal_watch.py`. It compiles
and loads only this injected fixture, preserving valid inherited reservation
descriptors. It retains compiler commands, admission, stdout/stderr and dependency
files in a temporary directory under the caller's admitted `TMPDIR`. Tests
require a Darwin SDK; they skip on other platforms. Loading the fixture does not
load a native OS transport. These tests are discoverable by ordinary CI, but
ordinary CI/retirement/publication still use the original ABI-5 observer.

No successful synthetic test establishes host kernel agreement, actual
cross-credential behavior, sandbox permission or descendant completeness.
Source review and separate prospective runtime qualification are required before
adding an OS adapter, enrolling live processes or selecting a new consumer ABI.
That later work requires its own bounded scope; this document authorizes none.

## API basis and remaining contracts

Apple's [kevent manual](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/kevent.2.html)
documents PID-based process events and registration receipts. Installed SDK
`sys/event.h` is the authority for actual constants. `NOTE_TRACK`,
`NOTE_TRACKERR` and `NOTE_CHILD` are unsupported; `NOTE_REAP` is deprecated.
`NOTE_FORK` does not return a child PID in the delivered event.

Apple XNU source at revision
`f6217f891ac0bb64f3d375211650a4c1ff8ca1ea` provides the implementation basis:
[attach/event/delivery](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_event.c),
[note transfer/drain](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_proc.c),
[exec transfer](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_exec.c),
[exec birth preservation](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_fork.c).
Plain `NOTE_EXIT` avoids the exit-status signaling/parent permission requirement;
this is not a claim that every host or sandbox permits registration. Debugger
reparenting can delay exit notification. Missing events never imply termination.

The assessed SDK was macOS 27.2; that source revision is not asserted to match
the running host. Only 64-bit Darwin fixture compilation has been exercised.
Open contracts include actual queue ownership/lifetime under an OS adapter,
runtime registration/exec/delivery semantics, birth-bracket races on supported
hosts, actual cross-credential behavior, and population coverage. Do not import
private kernel unique-ID selectors as though they were supported public APIs.

Rollback is simply to leave this dormant source unused. Existing ABI 5,
publication acceptance, routes, pending records, UNKNOWNs and prior receipts
retain their original meaning. No replay, publication or GitHub Actions follows
from a passing prototype test.
