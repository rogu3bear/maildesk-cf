# Dormant population/admission ledger

`scripts/native_population_ledger.py` is a pure, typed data reducer. It does not
enumerate processes, open files, query leases, invoke callbacks, load native code,
activate a sampler or issue settlement. Existing readers, ABI 5, Tracker and
publication acceptance remain unchanged. The separate individual-watch prototype
also remains dormant. No consumer imports this ledger in a runtime path.

## Versioned contract

The output schema is `maildesk-population-ledger-prototype/v1`. Inputs are frozen
`Birth`, `Identity`, `Read`, `Candidate`, `Scan`, `Layout` and `Origin` records. This is a
synthetic fixture contract, not an authenticated backend receipt or SDK layout
decoder. Input declarations do not establish runtime permission or host behavior.

Construct `PopulationLedger` with explicit operation/backend digests, observer
identity, listing record size, SDK exiting flag, native identity layout
declarations and finite bounds. A layout declares native function, optional
flavor and expected bytes. These remain supplied declarations until separately
qualified against a real backend. No sizes or privileges are inferred by probing.

Each epoch records its index, backend and observer birth. Operation identity is
fixed for the ledger lifetime. A new epoch adds an unresolved boundary and never
resets old candidates, errors or terminal references. A new operation requires a
distinct ledger; it cannot upgrade an old ledger's evidence.

`Scan` retains listing function/result/errno, returned bytes, capacity and optional
producer hash. `Candidate` can contain either an already listed identity or just
a listed PID with no identity. The latter requires a supplied B1 identity read
before S1/B2/S2/B3. Every retained candidate is represented, including unbound,
denied, invalid and unexamined entries. No admitted-history filter is applied.

`Read` preserves function, stage, native result, returned/expected bytes, errno,
optional flavor and typed projected fields. `proc_pidinfo` uses byte-count
semantics; zero bytes with errno 1 and expected bytes 136 remains exactly that.
It is not converted into a presumed underlying syscall return of -1. A `sysctl`
status result is validated separately, and `getsid` has scalar session semantics.
Absent errno remains absent. Raw UID/parent/group/birth/status/flags stay visible;
foreign UID, changed birth or changing relationship remains unresolved.

A complete supplied acquisition requires bounded consistent table dimensions,
valid unique PIDs, a successfully projected observer, correct native stage order,
matching declared byte semantics, exact birth/UID brackets and stable supplied
relationship samples. This yields only `complete_scoped_acquisition` for that
supplied frame. It is not continuous population coverage, generation-bound
lineage, exclusion evidence or whole-operation completeness. Even a fully
projected unbound row retains unknown ownership and nonownership. Admission
history is supplied metadata, never proof of either membership or exclusion.

## Accounting

Counts describe supplied fixture records, not calls this reducer executed:

- `supplied_candidates = accounted_candidates + omitted_by_bound`.
- `accounted_candidates = attempted_candidates + unexamined_candidates`.
- `attempted_candidates = resolved_candidates + unresolved_candidates`.

An attempted candidate has one or more supplied read records. Unresolved means
attempted but not resolved; it excludes unexamined rows. Partially read tails are
unresolved, with the supplied prefix retained. Invalid candidate records retain
their index and supplied-read count when safely available. Candidates omitted by
a finite bound are explicitly counted; they never become a truncated success.

The candidate bound defaults to 16,384. The exact/full bound, empty/unaligned
frame, failed native result, duplicates, missing observer, malformed fields and
unexamined tails all prevent a complete frame claim. Lower fixture bounds do not
grant runtime admission. Native layout declarations are bounded to 16.

## Retention, latch and independent obligations

The first acquisition diagnostic is retained separately from native failure.
A successful native result rejected for dimensions, bounds or malformed supplied
fields does not occupy `first_native_failure`. That field requires a supplied
negative native return or positive native errno; an incomplete successful return
is acquisition uncertainty without an invented native error.
The field is a supplied native-read acquisition diagnostic, not a determination
of an OS failure cause. Its presence does not establish a known errno, an
underlying syscall return, a denying policy, ownership or nonownership. A negative
return with null errno is selected with errno still null. Partial/inconsistent
byte semantics or unresolved errno alone remain acquisition uncertainty; they
can accompany a selected record but do not independently satisfy this predicate.
The first native failure retains its operation/backend/observer-epoch reference,
sequence, raw function/result/byte/errno semantics and supplied producer hash.
It is never replaced by a later failure or successful frame. Error history
retains first occurrences of distinct raw diagnostics; an identical repeat may
share the first record, while a different failing stage or payload gets a
separate record. First candidate observations remain immutable; latest candidate
observations are separate. Previous successful frames are summarized, not kept
as a claim of interval coverage.

Error, generation, epoch and terminal storage are bounded. Exhaustion is explicit
and permanently prevents completeness; earliest retained evidence is preserved.
An exhausted buffer does not claim to retain every omitted raw record. There is
no reset/clear method, implicit history eviction or counter fast-forward API.

`first_uncertainty_latched` stays true after any retained gap or exhaustion.
`authorizes_native_query`, `authorizes_ACK` and `authorizes_path_callback` are
always false. Supplying later fixture data can describe a later frame; it grants
no native scan, ACK or path-discovery callback after a consumer's no-query latch.
No callback executor exists. A stronger operational latch remains the consumer's
responsibility and is not integrated or tested here.

`note_gap` retains supplied historical or coverage uncertainty. Its epoch and
sequence describe ingestion into this synthetic ledger, not a reconstruction of
an unknown historical operation. An original source receipt can be referenced
by digest. `Origin` preserves a supplied original operation/backend/observer epoch;
unknown origin fields stay null rather than defaulting to the ingestion context.
Unknown historical errno remains null. No later EPERM is imported
into that old record.

`note_terminal` stores a supplied birth/receipt-digest reference without validating
or promoting its claimed origin. It clears no error, membership, population or
descendant obligation. Accepted raw terminal bytes and rejected raw event
diagnostics remain owned by the separate watch ABI 2. This ledger can retain a
terminal reference beside a rejected-event gap without substituting one for the
other; it does not implement a second watch decoder.

`note_gates` records explicit supplied ACK, direct child exit, each EOF, exact
natural lease release, outside owner, CI, error-free, uncertainty-free and
complete positive generation-end facts.
Caller-supplied true values cannot override retained errors or uncertainties.
The output always reports `operation_state: UNPROVED`; runtime permission, host,
containment and settlement qualification remain false. No SETTLED/success marker,
consumer receipt cutover or runtime activation switch is provided.

## Tests and remaining integration

`tests/python/test_native_population_ledger.py` maps the ten shared discrimination
cases to tests 01–10 and adds two provider-side composition checks (11–12).
Test 13 distinguishes shape-only rejection from a later genuine supplied native
failure and requires preservation of both diagnostics.
Test 14 rejects oversized invalid function names with a null function marker and
bounded diagnostics, while preserving a later valid native failure verbatim.
All inputs are synthetic; test 01 performs 48,638 actual pure reductions before
the supplied byte-count failure with constant successful-history storage. It
also covers zero and one prior complete frames. Arbitrarily larger counts are
not executed; the source invariant never uses earlier good-frame count to clear
a failure. No large-counter shortcut or fake sampler receipt is used.

The positive composition checks a new operation's complete scoped *acquisition*
and exact accounting; it remains unqualified for settlement. The forensic
composition checks immutable terminal references beside rejected-event gaps and
the absence of an IO/callback loader. Actual accepted C terminal immutability is
proved by the independent watch controls, not by this reducer's opaque reference.

The consuming owner still owns receipt authentication/decoding, ordinary and
canonical caller composition, its no-query latch, positive SETTLED acceptance
under a genuinely complete qualified scope, output preservation and wrapper exit
semantics. Those consumer tests have not been run or implemented by this change.
Host acquisition, actual credential transitions, broker/foreign-descendant
coverage and Endpoint Security permission/activation remain unproved. Nothing
here repairs an old UNKNOWN or authorizes a new sampler to avoid a denial.
