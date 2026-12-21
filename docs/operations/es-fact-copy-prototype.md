# Dormant SDK fact-copy boundary

This candidate prepares a native interface with synthetic C tests, not an
enrolled population backend. No client, subscription, sync, reader, loader,
signing, install, permission or runtime activation path exists. Current global
contract G stays operative. P is a permitted conditional future contract; its
accepted model and all actual enrollment/coverage claims remain unqualified.
ABI5, existing readers, validators, callers and accepted watch/ledger/model
implementations are unchanged. Copier/Python changes in the unit-test successor
only clarify comments and documentation. There is no SETTLED or protected-operation
admission issuer.

## Concrete source boundary

`native_es_fact_copy.h/.c` copies a valid borrowed `es_message_t` into a fixed
516-byte frame. It neither acquires a message nor retains SDK pointers. A future
handler must call it only while the message and nested process/file pointers are
valid under the SDK lifetime contract. Arbitrary pointer safety cannot be proved
by this API. The only library calls beyond memory operations are documented
libbsm audit-token field accessors. The copier has no ES client calls, IO
operations, constructors, threads, callbacks or entrypoint. The earlier accepted
tree627efc38 supplied compile-only artifacts. Its unchanged copier object was
subsequently linked into the isolated `es_fact_unit_fixture.c` and executed only
on constructed SDK memory. It has not acquired real ES messages or been activated
as an observer, reader, service or runtime consumer.

Only explicit message profile5 NOTIFY_FORK/EXEC/EXIT/CLOSE is accepted. This is a
deliberately narrow profile using fields documented by the SDK; it is not a claim
about which version an actual host will deliver. Other versions or event/action
types fail explicitly. Profile expansion requires source review and fresh proof.
No undocumented queue counter or bootstrap replay is assumed.

The caller supplies operation/backend digests, observer epoch and observer field
record. These bind the output to supplied context but are not authenticated by
the copier. Actor, fork child and exec target fields come from the supplied SDK
message. Audit tokens are preserved as opaque 32-byte objects. PID, pidversion,
effective UID/GID and parent PID/pidversion are obtained through libbsm accessors,
never token slot indexing. Opaque token size changes fail compilation.

Birth is PID plus `start_time` seconds/microseconds. Native execution identity is
the source-documented `(pid, pidversion)` in this operation/observer context, not
a universally unique ID. The frame retains both birth and native execution
fields, current/original PPID, group/session, raw parent token and derived parent
execution. A parent token contains no birth time: parent birth remains unknown
unless an independently admitted record supplies it. Parent/UID/group/session
observations do not establish continuous lineage or effect containment.

EXEC preserves pre/post process records, requires equal birth/PID and differing
native execution versions/tokens. UID/GID differences are retained. The pure
consumer can increment a separately supplied logical epoch only from an exact
pre/post EXEC pair and exact supplied prior record whose `PriorExecution` carries
the same operation/backend/observer binding; it never starts a logical
epoch from pidversion, computes native+1, or infers a missing EXEC from a later
snapshot. Snapshot deltas are explicitly unqualified metadata coverage, not a
fictional ES subscription. Fork parent-field matches are reported only as field
matches; they provide neither parent birth nor enrollment of a population.

EXIT uses the accepted model's conservative Darwin terminal representation subset
(ordinary exit byte, or supported signal with optional core bit). Stopped,
continued, mixed and unsupported encodings are rejected. Raw rejected wait status
is retained in a bounded rejection record; no errno or kernel cause is invented.
CLOSE copies numeric device/inode/ctime/mode/link/truncation/modification fields,
never path strings or contents. A file fact is not an authenticated sentinel
match, delivered boundary witness, file-generation guarantee or scope exclusion.

## Wire and failure contract

All integers use explicit big endian encoding; audit token bytes remain opaque
native objects. No C struct padding is serialized. Header112 bytes contains
magic `MDESF001`, ABI1, event kind, message profile, zero proof flags, the supplied
global/per-type sequence values, operation/backend and observer epoch. Three
116-byte process records follow (observer, actor, optional related process).
The 56-byte footer contains file fields, raw accepted wait status and a zero
reserved field. Unused related/file/wait fields must be all zero. Event kinds1–4
mean FORK, EXEC, EXIT, CLOSE. Neither proof flags nor reserved space may assert
qualification. Numeric device representation retains the SDK's 32-bit device bit
pattern widened to uint64; this is not a filesystem identity proof.

`mf_copy_message` returns a typed error, with version/event/action and bounded
rejected wait metadata when available. With correct output capacity its frame
starts zeroed and remains invalid on failure. With invalid buffer arguments no
valid output is promised: consumers must check the return and never reuse an old
frame. The API has no persistent state or retry policy. No runtime caller exists;
a future caller must latch failure before any further acquisition, ACK or path
effect under the operative contract. This stateless copier cannot clear the
accepted ledger/model's uncertainty or change historical records.

`native_es_fact_wire.py` is a separate standard-library consumer of **supplied**
bytes, with strict length/type, profile, canonical unused fields and explicit
origin checks. It has no native loader or callbacks. Its qualification report
always says UNPROVED and leaves actual token, emitter execution, host, population,
containment, settlement, publication and native/ACK/path authorization false.
Injected fixture token bytes are intentionally not claimed as real audit tokens;
Python has no libbsm accessor/authentication proof. Its qualification flags are
unsupported claims for the parsed frame, not a count of tests run elsewhere.
No snapshot or frame parsing success can supply a whole-operation or no-gap
certificate.

## Genesis and dependent implementation stop

`mf_genesis_status()` always returns `MF_UNSUPPORTED_GENESIS`;
`require_enrollment()` always raises `UnsupportedGenesis`. There is no manifest
argument, supplied-true flag, empty-list shortcut or alternate success path.
This is an explicit missing acquisition protocol, not an entitlement error.

Retained SDK27.2 `ESClient.h:799–830` makes existing descendants eligible for
events; it does not promise an initial census/replay. `es_subscriptions` reads
subscriptions, not existing descendants. `ESClient.h:699–734` drains an event
queue after a marker but supplies neither the missing initial birth set nor a
terminal sequence-counter snapshot; destroyed/null-client callbacks are not live
drain proof. The retained libproc/XNU list/lookup path is non-atomic and can leave
denied/unbound candidates. A suspended producer prevents that producer's later
instructions before release; it does not prove the observer had no earlier
children, exclude brokers, or classify current G's unbound rows.

There is a constructive prospective alternative to initial replay: configure
observation and establish the actual start witness before one serialized
`posix_spawn` using `POSIX_SPAWN_START_SUSPENDED`; bind the returned PID to actual
matching native birth/exec records and observer/parent execution; establish a
live queue barrier and complete enrollment while that producer is still held;
only then release that exact generation. Retained pinned `kern_exec.c:2220–2232`
stops a start-suspended process before it runs. This is source support for a
possible launch barrier, not a qualified genesis protocol.

This alternative does not require declaring the observer's initial child set
empty. It does require positive identification of the **new operation's producer
frontier**, with a source-qualified correlation between that exact serialized
spawn, returned PID and generation-bound native events. Ambiguous/reused PID,
pre-admission exit, missing creation/exec record or any loss must refuse admission.
The exact FORK/EXEC coverage and ordering of the spawn path, client startup and
muting state, continued suspension through enrollment and release identity still
need a qualified native contract. Pinned XNU calls `fork1` on the spawn path,
but that alone does not prove Endpoint Security's event emission/ordering on the
target host. No child/client/observer was started to test this proposal.

Other preexisting observer descendants cannot be silently dropped as irrelevant.
Their effects must be positively outside the chosen producer/resource capability
scope, or included and completely enrolled; otherwise genesis/effect closure is
incomplete. Startup threads, runtime initialization, external brokers, inherited
handles and same-UID writers remain explicit obligations. Suspending one new child
does not establish any of these exclusions. No arbitrary same-UID isolation follows
from a fresh directory or a source helper's intended behavior.

Release also needs generation-safe custody. A bare birth check followed by a PID
signal is insufficient. One source-grounded candidate retains exclusive direct-
child reaping custody: pinned `kern_fork.c:950–970` excludes both running and zombie
processes from PID allocation, and `kern_exit.c:2707–2841` removes a child from the
PID hash during reaping. With auto-reap disabled, no competing waiter/handler and
the parent alive, the child's unreaped PID slot can remain reserved through signal
release. The parent must not reap before release or treat a stopped/continued
wait result as terminal. This is a conditional source argument, not a qualified
current launch owner or target-kernel proof. `P_NOCLDWAIT`, parent death, another
reaper or unsupported platform semantics invalidate it. Blocking SIGCHLD alone
does not exclude competing waiters. An object-bound task right is an alternative;
its acquisition and exclusive custody are separate unqualified requirements.

Client enrollment, transport startup and any completeness consumer are therefore
stopped at this incomplete protocol. Granting/signing the ES entitlement alone
does not resolve it. The exact next source work is to bind a concrete controlled
launcher and its complete startup/creation/effect graph, resolve the above native
event correlation and suspension/release obligations, then return that protocol
for independent review. Conditional permission to qualify P does not supply
those facts and cannot replace current G or clear spent UNKNOWNs.
Alternatively retain G held and supply a supported acquisition contract that
positively resolves all its candidates. An assumption of empty genesis is not an
available repair. No user permission is requested for an unprepared execution.

## Proof and future plan

The original object and `es_fact_compile_fixture.c` use the pinned SDK, explicit
arm64 macOS27 target and normal resource admission. That compile fixture has no
main or constructor and remains unexecuted. The separate `es_fact_unit_fixture.c`
has a test-only main and executes the copier and libbsm accessors on constructed
memory. It has no client/reader, process query, spawn, signal, wait or loader API.
Its vectors check frame bytes, rejections and output-buffer guards; they establish
synthetic C behavior only. Undefined-symbol inspection is retained separately.
`test_native_es_fact_wire.py` exercises supplied byte frames, not actual C-emitted
host messages. Compiler success proves SDK/source compatibility; neither suite
proves real message acquisition, genesis, containment or native host behavior.
Original receipts remain retained. Existing watch/ledger/model tests are reused
unchanged, not rerun.

The retained source map covers SDK ESMessageCore.h:36–125 (birth/audit identities),
ESMessage.h:232–248 (exec pre/post), fork/exit/CLOSE records and message sequence
fields; libbsm.h:1410–1578 (supported accessors and opaque representation warning);
and wait/signal headers for the conservative terminal subset. None identifies
the running kernel or constitutes actual host qualification.

After an actual genesis/effect protocol exists: review exact source and finite
producer/resource scope; prepare a concrete inactive client-transport candidate;
review signing/Apple entitlement and workload restrictions; present exact host,
artifact and bounded fixture/rollback decision; then, only with that authority,
qualify live birth/exec/transition/order/loss/sentinel/drain and independent consumer
composition. Source, artifact, host, release and mail acceptance remain separate.
