/* Pure callback-driven owner ordering. No OS adapter or admission issuer. */
#include "native_launch_owner.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct lo_context {
    struct lo_io io;
    struct mf_origin origin;
    struct mf_process owner;
    struct lo_plan plan;
    struct lo_snapshot retained;
};
static int nonzero(const uint8_t *p) {
    unsigned v = 0; for (size_t i=0; i<32; ++i) v |= p[i]; return v != 0;
}
static int process_valid(const struct mf_process *p) {
    return p->pid>0 && p->birth_seconds>0 && p->birth_microseconds>=0 &&
        p->birth_microseconds<1000000 && p->ppid>=0 && p->original_ppid>=0 &&
        p->pgid>0 && p->session>0 && p->parent_pid>=0 && nonzero(p->audit);
}
static int text_valid(const char *p, int nonempty) {
    const char *end = memchr(p, 0, LO_TEXT);
    return end && (!nonempty || end!=p);
}
static int environment_valid(const char *p) {
    static const char *keys[] = {"PATH=", "LANG=", "LC_ALL=", "TMPDIR=", "HOME=",
        "CARGO_TARGET_DIR=", "CARGO_HOME=", "RUSTUP_HOME=", "BUN_INSTALL_CACHE_DIR=",
        "MAILDESK_BUILD_COMPONENT=", "MAILDESK_BUILD_LIFETIME_PROOF=",
        "DISK_GUARD_RESERVATION=", "DISK_GUARD_CUSTODY="};
    if (!text_valid(p, 1)) return 0;
    for (size_t i=0; i<sizeof(keys)/sizeof(*keys); ++i)
        if (strncmp(p, keys[i], strlen(keys[i]))==0 && p[strlen(keys[i])]) return 1;
    return 0;
}
static int plan_valid(const struct lo_plan *p) {
    if (!nonzero(p->command_sha256) || !text_valid(p->executable, 1) || p->executable[0]!='/' ||
        !text_valid(p->cwd_label,1) || p->cwd_label[0]!='/' || p->cwd_fd<3 ||
        p->cwd_device>UINT32_MAX || !p->cwd_inode ||
        !p->argc || p->argc>LO_ARGS || p->envc>LO_ENV || p->fdc<4 || p->fdc>LO_FDS) return 0;
    for (uint32_t i=0; i<p->argc; ++i) if (!text_valid(p->argv[i], i==0)) return 0;
    if (strcmp(p->argv[0], p->executable)) return 0;
    for (uint32_t i=0; i<p->envc; ++i) {
        if (!environment_valid(p->env[i])) return 0;
        size_t key = (size_t)(strchr(p->env[i], '=')-p->env[i]);
        for (uint32_t j=0; j<i; ++j)
            if (!strncmp(p->env[i], p->env[j], key) && p->env[j][key]=='=') return 0;
    }
    unsigned stdio=0, leases=0;
    for (uint32_t i=0; i<p->fdc; ++i) {
        const struct lo_fd *f=&p->fds[i];
        if (f->source<3 || f->target<0 || !f->inode || f->device>UINT32_MAX) return 0;
        if (f->source==p->cwd_fd || f->target==p->cwd_fd) return 0;
        if (f->role==LO_STDIO && f->target<3) stdio |= 1u<<f->target;
        else if (f->role==LO_LEASE && f->source==f->target) ++leases;
        else return 0;
        for (uint32_t j=0; j<i; ++j) {
            const struct lo_fd *old=&p->fds[j];
            if (old->target==f->target ||
                ((old->role==LO_LEASE || f->role==LO_LEASE) && old->source==f->source)) return 0;
        }
    }
    return stdio==7 && leases;
}
static int fail(struct lo_context *c, int error, const struct lo_call *call) {
    if (!c->retained.first_failure_present) {
        c->retained.first_failure_present=1;
        c->retained.first_failure=call ? *call : (struct lo_call){.adapter_error=(uint32_t)error};
    }
    return error;
}
static int ready(struct lo_context *c, uint32_t phase) {
    if (!c) return LO_INVALID;
    if (c->retained.first_failure_present) return LO_LATCHED;
    if (c->retained.phase!=phase) return fail(c, LO_ORDER, NULL);
    return LO_OK;
}
struct lo_context *lo_create(const struct lo_io *io, const struct mf_origin *origin,
                             const struct mf_process *owner, const struct lo_plan *plan, int *error) {
    if (!error) return NULL;
    *error=LO_INVALID;
    if (!io || !io->setup || !io->spawn_held || !io->abort_child || !io->wait_child || !io->restore ||
        !origin || !nonzero(origin->operation) || !nonzero(origin->backend) || !origin->observer_epoch ||
        !process_valid(&origin->observer) || !owner || !process_valid(owner) ||
        owner->pid==origin->observer.pid || owner->parent_pid!=origin->observer.pid ||
        owner->parent_pidversion!=origin->observer.pidversion ||
        memcmp(owner->parent_audit,origin->observer.audit,32) ||
        owner->birth_seconds<origin->observer.birth_seconds ||
        (owner->birth_seconds==origin->observer.birth_seconds &&
         owner->birth_microseconds<origin->observer.birth_microseconds) ||
        !plan || !plan_valid(plan)) return NULL;
    struct lo_context *c=calloc(1, sizeof(*c));
    if (!c) { *error=LO_NATIVE; return NULL; }
    c->io=*io; c->origin=*origin; c->owner=*owner; c->plan=*plan;
    c->retained.observation=*origin; c->retained.owner=*owner;
    memcpy(c->retained.command_sha256, plan->command_sha256, 32);
    *error=LO_OK; return c;
}
int lo_prepare(struct lo_context *c) {
    int e=ready(c, LO_NEW); if (e) return e;
    c->retained.setup_attempted=1;
    struct lo_call call={0}; c->io.setup(c->io.user, c->owner.pid, &call);
    c->retained.setup_call=call;
    if (!call.native_call_present || call.adapter_error || call.result!=0 || call.native_errno || call.owner_pid!=c->owner.pid ||
        call.policy!=(LO_DFL|LO_NO_AUTOREAP|LO_CHLD_BLOCKED)) {
        if (call.owner_pid!=c->owner.pid) c->retained.custody_lost=1;
        int reason=call.owner_pid!=c->owner.pid ? LO_OWNER_CHANGED :
            (call.policy!=(LO_DFL|LO_NO_AUTOREAP|LO_CHLD_BLOCKED) ? LO_CUSTODY_LOST : LO_NATIVE);
        return fail(c,reason,&call);
    }
    c->retained.phase=LO_PREPARED; return LO_OK;
}
int lo_spawn_held(struct lo_context *c) {
    int e=ready(c, LO_PREPARED); if (e) return e;
    struct lo_call call={0}; c->retained.attempted_spawn=1;
    c->io.spawn_held(c->io.user, c->owner.pid, &c->plan, &call);
    c->retained.spawn_call=call;
    /* Retain a real partial child effect even when later attribute teardown
     * fails. A positive POSIX spawn error is never rewritten as native -1. */
    if (call.spawn_result_present && call.spawn_result==0 && call.pid_present &&
        call.pid>0 && call.pid!=c->owner.pid && call.pid!=c->origin.observer.pid) {
        c->retained.child_pid=call.pid; c->retained.phase=LO_HELD;
    }
    if (!call.native_call_present || call.adapter_error || call.result!=0 || call.native_errno || call.owner_pid!=c->owner.pid ||
        !c->retained.child_pid || !call.spawn_result_present || call.spawn_result!=0) {
        if (call.owner_pid!=c->owner.pid) c->retained.custody_lost=1;
        return fail(c, LO_NATIVE, &call);
    }
    return LO_OK;
}
static int same_birth(const struct mf_process *a, const struct mf_process *b) {
    return a->pid==b->pid && a->birth_seconds==b->birth_seconds && a->birth_microseconds==b->birth_microseconds;
}
static int same_process(const struct mf_process *a, const struct mf_process *b) {
    return same_birth(a,b) && a->pidversion==b->pidversion && !memcmp(a->audit,b->audit,32) &&
        !memcmp(a->parent_audit,b->parent_audit,32) && a->ppid==b->ppid && a->original_ppid==b->original_ppid &&
        a->pgid==b->pgid && a->session==b->session && a->parent_pid==b->parent_pid &&
        a->parent_pidversion==b->parent_pidversion && a->euid==b->euid && a->egid==b->egid;
}
int lo_note_candidate(struct lo_context *c, const struct lo_candidate *v) {
    int e=ready(c, LO_HELD); if (e) return e;
    if (!v || c->retained.candidate_present || c->retained.abort_attempted ||
        memcmp(v->origin.operation,c->origin.operation,32) ||
        memcmp(v->origin.backend,c->origin.backend,32) || v->origin.observer_epoch!=c->origin.observer_epoch ||
        !same_process(&v->origin.observer,&c->origin.observer) || !nonzero(v->source_sha256) ||
        !same_process(&v->owner,&c->owner) ||
        !process_valid(&v->fork_child) || !process_valid(&v->exec_pre) || !process_valid(&v->exec_post) ||
        v->fork_child.pid!=c->retained.child_pid || !same_process(&v->fork_child,&v->exec_pre) ||
        !same_birth(&v->exec_pre,&v->exec_post) || v->exec_pre.pidversion==v->exec_post.pidversion ||
        !memcmp(v->exec_pre.audit,v->exec_post.audit,32) ||
        v->fork_child.parent_pid!=c->owner.pid ||
        v->fork_child.parent_pidversion!=c->owner.pidversion ||
        memcmp(v->fork_child.parent_audit,c->owner.audit,32) ||
        v->fork_child.birth_seconds<c->owner.birth_seconds ||
        (v->fork_child.birth_seconds==c->owner.birth_seconds &&
         v->fork_child.birth_microseconds<c->owner.birth_microseconds) ||
        !(v->start_sequence<v->fork_sequence && v->fork_sequence<v->exec_sequence &&
          v->exec_sequence<v->end_sequence)) {
        c->retained.first_rejection=LO_MAPPING;
        if (v) { c->retained.rejected_candidate=*v; c->retained.rejected_candidate_present=1; }
        return fail(c,LO_MAPPING,NULL);
    }
    c->retained.candidate=*v; c->retained.candidate_present=1;
    return LO_OK; /* Stored supplied correlation only; not an admission. */
}
int lo_release(struct lo_context *c) {
    if (!c) return LO_INVALID;
    int first=!c->retained.release_attempted; c->retained.release_attempted=1;
    int e=ready(c,LO_HELD);
    if (e) { if (first) c->retained.release_refusal=e; return e; }
    int refusal=c->retained.candidate_present ? LO_UNSUPPORTED_AUTH_TRANSPORT : LO_MAPPING;
    c->retained.release_refusal=(uint32_t)refusal;
    struct lo_call call={.adapter_error=(uint32_t)refusal,.stage=LO_RELEASE};
    return fail(c,refusal,&call); /* No signal/override. */
}
static int abort_epoch_valid(const struct lo_context *c, const struct mf_process *p) {
    return p && process_valid(p) && p->pid==c->retained.child_pid &&
        p->ppid==c->owner.pid && p->original_ppid==c->owner.pid &&
        p->parent_pid==c->owner.pid && p->parent_pidversion==c->owner.pidversion &&
        !memcmp(p->parent_audit,c->owner.audit,32) &&
        (p->birth_seconds>c->owner.birth_seconds ||
         (p->birth_seconds==c->owner.birth_seconds &&
          p->birth_microseconds>=c->owner.birth_microseconds));
}
int lo_abort(struct lo_context *c, const struct mf_process *expected) {
    if (!c) return LO_INVALID;
    if (c->retained.phase==LO_REAPED) return LO_ORDER;
    if (c->retained.phase!=LO_HELD || !c->retained.child_pid || c->retained.custody_lost ||
        c->retained.abort_attempted) return LO_CUSTODY_LOST;
    c->retained.abort_attempted=1;
    struct lo_call call={.stage=LO_ABORT_INPUT};
    if (expected) { c->retained.abort_epoch=*expected; c->retained.abort_epoch_present=1; }
    if (!abort_epoch_valid(c,expected)) {
        call.adapter_error=LO_MAPPING; c->retained.abort_call=call; c->retained.cleanup=call;
        return fail(c,LO_MAPPING,&call); /* No callback or invented missing-child cleanup. */
    }
    c->io.abort_child(c->io.user,&c->owner,&c->retained.abort_epoch,&call);
    c->retained.abort_call=call;
    c->retained.cleanup=call;
    int compatible=call.native_call_present && call.signal_call_present &&
        call.owner_pid==c->owner.pid && call.stage==LO_ABORT_SIGNAL &&
        call.result==call.signal_result && call.native_errno==call.signal_errno && call.signal_result>=0;
    if (!compatible || call.adapter_error==LO_OWNER_CHANGED || call.adapter_error==LO_CUSTODY_LOST)
        c->retained.custody_lost=1;
    if (!compatible || call.adapter_error || call.signal_result!=0)
        return fail(c,call.adapter_error==LO_MAPPING ? LO_MAPPING : LO_NATIVE,&call);
    return LO_OK; /* API result0 is success even with ambient errno33. Not a terminal. */
}

static int terminal(int s) {
    if (s<0 || s>0xffff) return 0;
    unsigned signal=(unsigned)s&127;
    return (signal==0 && (s&255)==0) || (signal>0 && signal<32 && (s>>8)==0);
}
int lo_reap(struct lo_context *c) {
    if (!c) return LO_INVALID;
    if (c->retained.phase!=LO_HELD || !c->retained.abort_attempted || !c->retained.abort_call.signal_call_present ||
        c->retained.custody_lost) return LO_ORDER;
    if (c->retained.wait_calls==LO_WAIT_LIMIT) {
        c->retained.wait_bound_reached=1; c->retained.custody_lost=1;
        return fail(c,LO_BOUND,NULL);
    }
    ++c->retained.wait_calls;
    struct lo_call call={0}; c->io.wait_child(c->io.user,c->owner.pid,c->retained.child_pid,&call);
    if (!c->retained.first_wait_present) { c->retained.first_wait_present=1; c->retained.first_wait_call=call; }
    if (call.owner_pid!=c->owner.pid) c->retained.custody_lost=1;
    if (!c->retained.custody_lost && call.native_call_present && call.status_present &&
        call.result==c->retained.child_pid && terminal(call.wait_status)) {
        c->retained.terminal=call; c->retained.terminal_present=1; c->retained.phase=LO_REAPED;
        /* Reaping consumed the PID even if another returned diagnostic is
         * uncertain. Never signal it again or overwrite its terminal record. */
        if (call.adapter_error || call.native_errno || c->retained.custody_lost) {
            if (!c->retained.first_wait_failure_present) {
                c->retained.first_wait_failure_present=1; c->retained.first_wait_failure=call;
            }
            return fail(c,LO_NATIVE,&call);
        }
        return LO_OK;
    }
    if (!call.native_call_present || call.adapter_error || call.native_errno || call.result!=0 || call.status_present || c->retained.custody_lost) {
        if (!c->retained.first_wait_failure_present) {
            c->retained.first_wait_failure_present=1; c->retained.first_wait_failure=call;
        }
        c->retained.custody_lost=1; return fail(c,LO_CUSTODY_LOST,&call);
    }
    return LO_BUSY;
}
int lo_close(struct lo_context *c) {
    if (!c) return LO_INVALID;
    if (c->retained.phase==LO_CLOSED) return LO_ORDER;
    if (((c->retained.spawn_call.spawn_result_present || c->retained.child_pid) &&
         c->retained.phase!=LO_REAPED) || c->retained.custody_lost) return LO_BUSY;
    if (c->retained.restore_attempted) return LO_LATCHED;
    c->retained.restore_attempted=1;
    if (c->retained.setup_attempted) {
        struct lo_call call={0}; c->io.restore(c->io.user,c->owner.pid,&call);
        c->retained.restore_call=call;
        c->retained.cleanup=call;
        if (!call.native_call_present || call.adapter_error || call.native_errno || call.owner_pid!=c->owner.pid ||
            (call.result!=0 && !(call.stage==LO_PID && call.result==call.owner_pid))) return fail(c,LO_NATIVE,&call);
    }
    c->retained.phase=LO_CLOSED; return LO_OK;
}
int lo_snapshot(const struct lo_context *c, struct lo_snapshot *out) {
    if (!c || !out) return LO_INVALID;
    *out=c->retained; return LO_OK;
}
int lo_destroy(struct lo_context *c) {
    if (!c) return LO_INVALID;
    if (c->retained.phase!=LO_CLOSED) return LO_BUSY;
    memset(c,0,sizeof(*c)); free(c); return LO_OK;
}
