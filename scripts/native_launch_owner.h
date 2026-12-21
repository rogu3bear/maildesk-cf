/* Dormant exclusive-parent primitives. No executable entrypoint/admission ABI. */
#ifndef MAILDESK_NATIVE_LAUNCH_OWNER_H
#define MAILDESK_NATIVE_LAUNCH_OWNER_H
#include "native_es_fact_copy.h"
#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#define LO_ARGS 16
#define LO_ENV 24
#define LO_TEXT 512
#define LO_FDS 8
#define LO_WAIT_LIMIT 64
enum lo_error { LO_OK, LO_INVALID, LO_ORDER, LO_NATIVE, LO_OWNER_CHANGED,
    LO_CUSTODY_LOST, LO_MAPPING, LO_UNSUPPORTED_AUTH_TRANSPORT, LO_BUSY, LO_LATCHED, LO_BOUND };
enum lo_stage { LO_SETUP=1, LO_SPAWN, LO_ABORT, LO_WAIT, LO_RESTORE,
    LO_PID, LO_MASK, LO_ACTION, LO_ACTION_READ, LO_MASK_READ, LO_FD,
    LO_ATTR, LO_FILES, LO_FLAGS, LO_FILE_ACTION, LO_SPAWN_CALL, LO_CLEANUP, LO_RELEASE, LO_CWD,
    LO_ABORT_INPUT, LO_ABORT_TOKEN, LO_ABORT_OWNER_TOKEN, LO_ABORT_SIGNAL };
enum lo_phase { LO_NEW, LO_PREPARED, LO_HELD, LO_REAPED, LO_CLOSED };
enum lo_fd_role { LO_STDIO=1, LO_LEASE=2 };
enum { LO_DFL=1, LO_NO_AUTOREAP=2, LO_CHLD_BLOCKED=4 };
struct lo_fd { int source, target; uint32_t role; uint64_t device, inode; };
struct lo_plan {
    uint8_t command_sha256[32]; /* Supplied identity, not authenticated here. */
    char executable[LO_TEXT];
    char cwd_label[LO_TEXT]; /* Display only; FD identity/source-tree join is separate. */
    int32_t cwd_fd;
    uint64_t cwd_device, cwd_inode;
    uint32_t argc, envc, fdc;
    char argv[LO_ARGS][LO_TEXT], env[LO_ENV][LO_TEXT];
    struct lo_fd fds[LO_FDS];
};
struct lo_teardown { uint32_t present; int32_t result, native_errno; };
struct lo_call {
    uint32_t adapter_error, stage, policy, pid_present, spawn_result_present, status_present, native_call_present;
    int32_t result, native_errno, owner_pid, pid, wait_status, spawn_result;
    uint64_t observed_device, observed_inode;
    uint32_t observed_mode;
    uint32_t signal_call_present, owner_audit_count;
    int32_t signal_result, signal_errno; /* errno-value API result vs raw ambient errno. */
    struct lo_teardown file_actions_destroy, attributes_destroy;
};
/* Callbacks are serialized. A supplied fake table proves no physical custody.
 * A real caller must be an independently qualified dedicated minimal owner:
 * exact startup/library/FD graph, no other reaper/handler, no external ptrace or
 * reparenting, no auto-reap, parent alive, and qualified platform semantics.
 * Setup observations alone cannot establish those premises. */
struct lo_io {
    void *user;
    void (*setup)(void *, int32_t, struct lo_call *);
    void (*spawn_held)(void *, int32_t, const struct lo_plan *, struct lo_call *);
    void (*abort_child)(void *, const struct mf_process *, const struct mf_process *, struct lo_call *);
    void (*wait_child)(void *, int32_t, int32_t, struct lo_call *);
    void (*restore)(void *, int32_t, struct lo_call *);
};
struct lo_candidate {
    struct mf_origin origin;
    struct mf_process owner;
    struct mf_process fork_child, exec_pre, exec_post;
    uint64_t start_sequence, fork_sequence, exec_sequence, end_sequence;
    uint8_t source_sha256[32];
};
struct lo_snapshot {
    uint32_t phase, attempted_spawn, candidate_present, abort_attempted, custody_lost;
    uint32_t first_failure_present, terminal_present, restore_attempted;
    uint32_t setup_attempted, release_attempted, release_refusal;
    uint32_t wait_calls, wait_bound_reached, first_wait_present, first_wait_failure_present;
    int32_t child_pid;
    struct lo_call first_failure, terminal, cleanup;
    struct lo_call setup_call, spawn_call, abort_call, first_wait_call, first_wait_failure, restore_call;
    uint32_t first_rejection;
    uint32_t rejected_candidate_present, abort_epoch_present;
    struct mf_process abort_epoch; /* First explicit input, never derived from candidate. */
    struct lo_candidate candidate, rejected_candidate;
    struct mf_origin observation;
    struct mf_process owner;
    uint8_t command_sha256[32];
};
struct lo_context;
/* Restricted topology: observer -> distinct direct-child owner -> producer.
 * All fields are supplied until authenticated transport exists. */
struct lo_context *lo_create(const struct lo_io *, const struct mf_origin *,
                             const struct mf_process *, const struct lo_plan *, int *);
int lo_prepare(struct lo_context *);
int lo_spawn_held(struct lo_context *);
/* Consistent supplied SDK fields are diagnostic only, never authentication. */
int lo_note_candidate(struct lo_context *, const struct lo_candidate *);
/* Always refuses: no authenticated transport/physical effect boundary exists. */
int lo_release(struct lo_context *);
/* Explicit input must originate from the caller's independently qualified,
 * authenticated transport/lifecycle source. This API does not authenticate data
 * or issue an auth flag/certificate. Never promote diagnostic candidate fields.
 * One request, including missing/rejected epoch, is consumed. No PID/group or
 * reacquisition fallback. Missing input retains the unresolved child/context. */
int lo_abort(struct lo_context *, const struct mf_process *expected_child_epoch);
int lo_reap(struct lo_context *);
int lo_close(struct lo_context *);
int lo_snapshot(const struct lo_context *, struct lo_snapshot *);
int lo_destroy(struct lo_context *);

/* Real OS adapter: compile only; tests never link/call this implementation. */
/* Fresh all-zero state, privately owned by one serialized context; do not
 * reinitialize/reuse it while restoration or child custody remains pending. */
struct lo_native_state { struct sigaction old_action; sigset_t old_mask; int mask_saved, action_saved, abort_attempted; };
struct lo_io lo_native_io(struct lo_native_state *);
#endif
