# Audit-token signal compatibility fixture

This is a real Darwin API compatibility test, separate from the dormant launch
owner and all active G/ABI5/controller/CI consumers. It does not qualify whole P,
complete acquisition, independent native observation, resource settlement or
shipping. Source preparation does not authorize running it.

## Exact finite case

The standalone parent verifies the explicitly supplied genuine lease descriptor
numbers, creates two private nonblocking pipes and forks exactly once. Its child
uses `task_info(mach_task_self(), TASK_AUDIT_TOKEN, ...)` to obtain its actual
kernel audit token. No arbitrary PID/token is accepted as input. Raw tokens/PIDs
and inherited environment values are never printed or stored in the event log.
The one-child PID exists only in process memory for the kernel child-list wait
and verifying the child's genuine self-token messages.

1. Child sends the initial token through the private report pipe and waits for a
   one-byte userspace command. Parent commands one real `execv` of the same
   frozen binary. There is no synthetic pidversion change, signal-based release
   or task-control export. Child reinstalls its handler/timer after exec and
   sends its current kernel self-token.
2. Parent verifies same direct-child PID, a changed actual audit pidversion and
   unchanged original-number lease identities in both messages. It signals the
   old epoch using `proc_signal_with_audittoken(..., SIGUSR1)`. This case requires
   the positive errno value `ESRCH`; a different failure is retained failure,
   not a compatible stale-epoch result.
3. A private-pipe ping must prove that the same now-exec'd child remains
   responsive, reports the current token and has handled zero signals. Parent
   then presets ambient `errno=EDOM` and calls the API with the current token and
   harmless handled `SIGUSR1`. Only API return0 means success, independently of
   the separately recorded ambient errno. Child must report exactly one handled
   signal and the same token. The library may change ambient errno; that alone
   cannot reject or certify the API result.
4. Parent deliberately calls the current token with `SIGKILL`, the selected
   optional-abort primitive. It requires return0, a positive own-child `waitpid`
   with `WIFSIGNALED/SIGKILL`, report-pipe EOF and unchanged leases. No SIGSTOP,
   SIGCONT, numeric `kill`, process group or PID-reacquisition path exists.

The main program has no later fork, attach/adoption or other waiter. The internal
`--after-exec` entry is only a cooperative child mode; invoking it manually
cannot select a signal target or launch a second child. Genuine lease
validation remains the guard's responsibility, not a claim derived from fstat.

## Bounded failure and custody

All control pipes are nonblocking. Each read/write/EOF operation has a monotonic
3-second deadline. Each child epoch arms a checked real-time interval timer for
12 seconds; its handler uses `_exit(124)`. A pre-exec timer is armed before the
exec command and the post-exec setup rearms it. The self-exec interval needs the
normal target timer/exec semantics in the reviewed host applicability proof;
there is no stop trap. Child protocol failure returns125. Neither code can be
accepted as the deliberate SIGKILL success case.

The parent has one 32-second absolute wait deadline, polls only its own child's
wait status, and records raw wait status separately from a normalized PID-free
result. ECHILD, interruption, nonterminal status or deadline is uncertainty; a
failed wait is not retried. Before a wait attempt, an earlier protocol failure
may send `Q` through its own control pipe and close its writer so the child can
exit naturally. It never signals a numeric PID as cleanup. All close results
are retained; close(EINTR) is not retried against an uncertain descriptor.
Child/parent process exit naturally releases their own original-number copies.
The caller's copy remains until its command exits. No lease FD is renumbered,
forged, unlocked, proactively closed or used to infer complete settlement.

These are finite userspace bounds under normal scheduling/syscall progress, not
an ability to interrupt every kernel stall or defeat external SIGSTOP/debugging.
Any ambiguous/live process retains its actual inherited lease/custody and must
be reconciled by Root under the exact fresh operation; no retry, kill fallback,
cache retirement or cleanup/delete is authorized. The fixture is not an
independent trace/custody observer, so local success cannot establish absence of
all interference or populate a complete P lifecycle ledger.

## Qualification command and resource plan

Root reviews the exact three source files and private finite plan before any
compiler, linker or fixture invocation. No explicit codesign/entitlement command
is required; normal toolchain executable-link behavior (including target-default
ad-hoc signing) must be included in that reviewed compile effect. The driver
uses exact source-bound compiler/SDK arguments and rejects compiler/loader overrides without printing
their values. It preserves parent HOME and guard provenance, redirects new TMPDIR
and module-cache locations into the fresh operation, and freezes the exact C
bytes before compiling. It changes no original output/cache/pin.

Root must create one new admitted private operation root as an immediate child
of `var/proof/prospective-native`, and bind its exact command/cwd/resource request.
The existing conservative12GB Maildesk minimum and original write-scope/pins
remain unreduced; add a separately declared0.10GB estimate for this fixture's
fresh source/binary/dependency/output/temp/metadata overhead. This is a caller
estimate, not a measurement or permission to resize/reuse a spent lease. Preserve
all original required volumes and add the fresh operation root to explicit write
and exclusive output scopes. Use normal Disk Guard explain/run admission on the
exact command and environment; a hold is handled by the owner, never bypassed.

The public command shape (instantiate the exact root in Root's private plan) is:

```sh
"$QUALIFIED_PYTHON" -I -S -B tests/native/qualify_audit_token_signal.py \
  --operation-root "$FIXTURE_OPERATION_ROOT" \
  --compiler "$QUALIFIED_CLANG" --sdk "$QUALIFIED_SDK"
```

`QUALIFIED_PYTHON` is the already-bound ACTUAL interpreter binary, not a
developer-tool shim. The upstream orchestrator must use that same direct binary
as well; otherwise it can inherit compiler search additions introduced earlier
in the launcher chain. The source-selected direct method preserves the original
caller environment; it does not clear already-present variables. In particular,
foreign/missing CPATH or LIBRARY_PATH entries still fail the unchanged driver.
The selected normal Disk Guard CLI remains mandatory and is source-bound in
Root's finite plan; no private runtime entry point or global launcher edit is
used. Local xcrun documentation and paired same-parent metadata explain why the
extra developer-launch stage is excluded from this specific startup contract.

The exact interpreter mode is `-I -S -B`: no user-site/PYTHONPATH/sitecustomize
startup, no site initialization and no bytecode writes. The driver requires all
three actual startup flags before any repository helper is imported; it does not
set a mutable flag afterward to manufacture this condition. Both imported
repository modules (`build_readers.py` and `build_cache_retirement.py`) are
executed from their bound source bytes in memory, avoiding unbound existing pyc
caches. The actual `sys.executable` file/real path and both executed source
bindings are retained in the result and Root's exact finite plan. Normal trusted
stdlib/interpreter/loader applicability remains a separately reviewed host input.
Original HOME and guard environment are inherited; isolation is declared mode,
not a change to those values. No third-party import is added.

The driver creates a fresh `audit-token-signal` subdirectory exclusively. Its
existing `inherited_fds` helper validates the genuine Disk Guard provenance;
`pass_fds` retains all such descriptors at their original numbers for the
compiler and native command, without environment/token dumps. It never performs
old PID/lease scans. No direct fixture execution without the genuine NEW lease. Python bytecode writes
are disabled. The selected canonical clang help metadata confirms
`--no-default-config` (disable loading default configuration files); that exact
option is required on the actual compile argv, before other options. This closes
automatic user/system clang.cfg inputs without adding an alternate compiler
configuration or changing HOME. Retain that compiler binding and help output
with the future run; a different/unproved compiler is a new applicability input.
Compiler verbose output retains actual frontend/linker commands
privately, without a runtime discovery/cache-refresh command.

Bounds are compile30seconds and native45seconds. There is no runtime xcrun/cache
discovery command; Root supplies the exact already-bound compiler and SDK paths.
A timeout records UNKNOWN with nonfinal raw output paths and does not kill or
replay the command. Those are parent observation limits, not completion proof;
live commands can retain leases and continue writing private output. On normal
exit, raw stdout/stderr and command exit codes are retained independently of case
interpretation. The corrected receipt schema is `maildesk.audit-token-signal.compatibility.v2`.
Step metadata says `outputs_captured_after_command_exit=true` and
`all_writer_EOF_proved=false`; file hashes after immediate-command exit do not
prove final output, last-writer EOF, compiler descendant settlement or lease
closure. The earlier r3 receipt's `outputs_final=true` field remains unmodified
as history, interpreted only as captured after command exit. The accepted native
API cases are not rerun for this reporting correction. If framing/result validation fails, retain the failure rather
than turning command0 into acceptance. Only the fixture's exact case results and
its own direct-child terminal are interpreted by the compatibility status.

Retain source/driver/binary/tool/SDK-dependency bindings, platform metadata,
commands, raw outputs, case results and all failures. Dependency hashes captured
after compile are provenance snapshots, not proof of immutable SDK contents
throughout compilation. Root separately binds the approved compiler/SDK/loader
TCB and any changing dependencies. The exact outer admission/resource request,
original resource/pin hashes and guard result are separate retained evidence,
not synthesized by this driver. Natural lease release/output EOFs and complete
consumer settlement remain separate Root checks. No whole-P receipt is emitted.

## Preparation checks and limits

Source-only review may parse the Python AST and inspect the fixed C/API protocol
without launching compiler/fixture/observer. Actual compile/link, native stale
and current-token cases, errno-value behavior, SIGKILL terminal, lease inheritance
and target applicability remain unverified until Root consumes the concrete
plan and performs normal admitted execution. A native failure is useful retained
counterevidence; preserve it and do not weaken the case or replay the operation.
