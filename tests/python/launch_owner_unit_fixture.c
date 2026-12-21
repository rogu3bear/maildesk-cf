/* Injected source primitives only. Never link native_launch_owner_os.c. */
#include "native_launch_owner.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

static unsigned checks, contexts;
#define CHECK(x) do { ++checks; if (!(x)) { \
    fprintf(stderr,"FAIL %s:%u: %s\n",__func__,__LINE__,#x); return 1; \
} } while (0)
struct fake { char trace[256]; unsigned calls; int setup_mode, spawn_mode, abort_mode, wait_mode, restore_mode;
    unsigned signal_calls; struct mf_process abort_epoch; };
static void trace(struct fake *f, char ch) { if (f->calls<255) f->trace[f->calls++]=ch; }
static void setup(void *p, int32_t owner, struct lo_call *c) {
    struct fake *f=p; trace(f,'P'); c->owner_pid=owner; c->stage=LO_MASK_READ; c->native_call_present=1;
    c->policy=LO_DFL|LO_NO_AUTOREAP|LO_CHLD_BLOCKED;
    if (f->setup_mode==1) c->policy &= ~LO_NO_AUTOREAP;
    if (f->setup_mode==2) ++c->owner_pid;
    if (f->setup_mode==3) { c->result=-1; c->native_errno=EPERM; c->adapter_error=LO_NATIVE; }
}
static void spawn_held(void *p, int32_t owner, const struct lo_plan *plan, struct lo_call *c) {
    struct fake *f=p; trace(f,'S'); c->owner_pid=owner; c->stage=LO_SPAWN_CALL; c->native_call_present=1;
    c->spawn_result_present=1; c->pid_present=1; c->pid=owner+1;
    if (strcmp(plan->executable,"/usr/bin/true") || plan->fdc!=4 ||
        plan->cwd_fd!=9 || plan->cwd_inode!=109 || strcmp(plan->cwd_label,"/example/maildesk") ||
        plan->fds[3].role!=LO_LEASE || plan->fds[3].source!=plan->fds[3].target) c->adapter_error=LO_INVALID;
    if (f->spawn_mode==1) {
        c->result=ENOENT; c->spawn_result=ENOENT; c->pid_present=0; c->pid=0; c->adapter_error=LO_NATIVE;
    }
    if (f->spawn_mode==2) {
        c->stage=LO_CLEANUP; c->result=EIO; c->adapter_error=LO_NATIVE;
        c->file_actions_destroy=(struct lo_teardown){1,EIO,0};
        c->attributes_destroy=(struct lo_teardown){1,EBUSY,0};
    }
    if (f->spawn_mode==3) { c->stage=LO_FD; c->adapter_error=LO_INVALID; c->spawn_result_present=0; c->pid_present=0; c->pid=0; }
    if (f->spawn_mode==4) {
        c->result=ENOENT; c->spawn_result=ENOENT; c->pid_present=0; c->pid=0; c->adapter_error=LO_NATIVE;
        c->file_actions_destroy=(struct lo_teardown){1,EIO,0};
        c->attributes_destroy=(struct lo_teardown){1,EBUSY,0};
    }
}
static void abort_child(void *p, const struct mf_process *owner,
                        const struct mf_process *epoch, struct lo_call *c) {
    struct fake *f=p; trace(f,'K'); c->owner_pid=owner->pid;
    f->abort_epoch=*epoch; c->stage=LO_ABORT_SIGNAL; c->native_call_present=1;
    if (epoch->pid!=owner->pid+1) c->adapter_error=LO_INVALID;
    if (f->abort_mode==2) {
        ++c->owner_pid; c->adapter_error=LO_OWNER_CHANGED; c->stage=LO_ABORT_OWNER_TOKEN; return;
    }
    if (f->abort_mode==5) {
        c->adapter_error=LO_MAPPING; c->stage=LO_ABORT_TOKEN; c->native_call_present=0; return;
    }
    if (f->abort_mode==6) return; /* No API-call presence must never imply success. */
    ++f->signal_calls; c->signal_call_present=1;
    if (f->abort_mode==1) { c->result=ESRCH; c->native_errno=ESRCH; c->adapter_error=LO_NATIVE; }
    if (f->abort_mode==3) c->native_errno=EDOM; /* API result0 with observed ambient33. */
    if (f->abort_mode==4) { c->result=EPERM; c->adapter_error=LO_NATIVE; }
    if (f->abort_mode==7) { c->result=-1; c->native_errno=EIO; c->adapter_error=LO_NATIVE; }
    c->signal_result=c->result; c->signal_errno=c->native_errno;
}

static void wait_child(void *p, int32_t owner, int32_t pid, struct lo_call *c) {
    struct fake *f=p; trace(f,'W'); c->owner_pid=owner; c->stage=LO_WAIT; c->native_call_present=1;
    c->result=pid; c->status_present=1; c->wait_status=9;
    if (f->wait_mode==1) { c->result=0; c->status_present=0; c->wait_status=0; }
    if (f->wait_mode==2) { c->result=-1; c->status_present=0; c->native_errno=ECHILD; c->adapter_error=LO_NATIVE; }
    if (f->wait_mode==3) c->wait_status=0x137f;
    if (f->wait_mode==4) c->status_present=0;
    if (f->wait_mode==5) { c->native_errno=EIO; c->adapter_error=LO_NATIVE; }
    if (f->wait_mode==6) ++c->owner_pid;
    if (f->wait_mode==7) c->native_call_present=0;
}
static void restore(void *p, int32_t owner, struct lo_call *c) {
    struct fake *f=p; trace(f,'R'); c->owner_pid=owner; c->stage=LO_RESTORE; c->native_call_present=1;
    if (f->restore_mode) { c->result=-1; c->native_errno=EIO; c->adapter_error=LO_NATIVE; }
}
static struct mf_origin origin(void) {
    struct mf_origin o={.observer_epoch=7}; memset(o.operation,1,32); memset(o.backend,2,32);
    o.observer=(struct mf_process){.pid=900001,.pidversion=17,.birth_seconds=100,
        .birth_microseconds=1,.ppid=1,.original_ppid=1,.pgid=90,.session=90};
    memset(o.observer.audit,3,32); return o;
}
static struct lo_plan plan(void) {
    struct lo_plan p={.argc=1,.envc=2,.fdc=4}; memset(p.command_sha256,4,32);
    strcpy(p.executable,"/usr/bin/true"); strcpy(p.argv[0],p.executable);
    strcpy(p.cwd_label,"/example/maildesk"); p.cwd_fd=9; p.cwd_device=1; p.cwd_inode=109;
    strcpy(p.env[0],"PATH=/usr/bin:/bin"); strcpy(p.env[1],"LANG=C");
    for (int i=0;i<3;++i) p.fds[i]=(struct lo_fd){5+i,i,LO_STDIO,1,101u+(unsigned)i};
    p.fds[3]=(struct lo_fd){8,8,LO_LEASE,1,104}; return p;
}
static struct mf_process owner(void) {
    struct mf_origin o=origin();
    struct mf_process p={.pid=900010,.pidversion=18,.birth_seconds=101,.birth_microseconds=1,
        .ppid=900001,.original_ppid=900001,.pgid=90,.session=90,.parent_pid=900001,.parent_pidversion=17};
    memset(p.audit,4,32); memcpy(p.parent_audit,o.observer.audit,32); return p;
}
static struct lo_context *make(struct fake *f) {
    struct lo_io io={f,setup,spawn_held,abort_child,wait_child,restore};
    struct mf_origin o=origin(); struct mf_process parent=owner(); struct lo_plan p=plan(); int error=0;
    struct lo_context *c=lo_create(&io,&o,&parent,&p,&error); if (c) ++contexts;
    return error ? NULL : c;
}
/* Synthetic unit input only, not a token source or authentication certificate.
 * It is deliberately constructed independently of diagnostic candidates. */
static struct mf_process expected_epoch(void) {
    struct mf_process parent=owner();
    struct mf_process p={.pid=900011,.pidversion=31,.birth_seconds=102,.birth_microseconds=2,
        .ppid=900010,.original_ppid=900010,.pgid=90,.session=90,.parent_pid=900010,.parent_pidversion=18};
    memset(p.audit,7,32); memcpy(p.parent_audit,parent.audit,32); return p;
}
static int abort_expected(struct lo_context *c) {
    struct mf_process p=expected_epoch(); return lo_abort(c,&p);
}
static struct lo_candidate candidate(void) {
    struct lo_candidate v={.origin=origin(),.owner=owner(),.start_sequence=10,.fork_sequence=12,.exec_sequence=14,.end_sequence=17};
    memset(v.source_sha256,5,32);
    v.fork_child=(struct mf_process){.pid=900011,.pidversion=30,.birth_seconds=102,.birth_microseconds=2,
        .ppid=900010,.original_ppid=900010,.pgid=90,.session=90,.parent_pid=900010,.parent_pidversion=18};
    memset(v.fork_child.audit,6,32); memcpy(v.fork_child.parent_audit,v.owner.audit,32);
    v.exec_pre=v.fork_child; v.exec_post=v.exec_pre; v.exec_post.pidversion=31;
    memset(v.exec_post.audit,7,32); return v;
}
static int clean(struct lo_context *c) {
    CHECK(abort_expected(c)==LO_OK); CHECK(lo_reap(c)==LO_OK); CHECK(lo_close(c)==LO_OK);
    CHECK(lo_destroy(c)==LO_OK); return 0;
}
static int ordering_and_refusal(void) {
    struct fake f={0}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
    CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
    struct lo_candidate v=candidate(); CHECK(lo_note_candidate(c,&v)==LO_OK);
    CHECK(lo_release(c)==LO_UNSUPPORTED_AUTH_TRANSPORT);
    CHECK(lo_snapshot(c,&s)==LO_OK); CHECK(s.release_attempted && s.release_refusal==LO_UNSUPPORTED_AUTH_TRANSPORT);
    CHECK(s.first_failure_present && s.first_failure.stage==LO_RELEASE);
    CHECK(!s.first_failure.native_call_present);
    CHECK(s.candidate_present && s.child_pid==900011 && !s.terminal_present);
    CHECK(s.observation.observer.pid==900001 && s.owner.pid==900010);
    CHECK(lo_spawn_held(c)==LO_LATCHED); CHECK(lo_release(c)==LO_LATCHED);
    CHECK(!strcmp(f.trace,"PS")); CHECK(clean(c)==0); CHECK(!strcmp(f.trace,"PSKWR"));
    f=(struct fake){0}; c=make(&f); CHECK(c);
    CHECK(lo_release(c)==LO_ORDER); CHECK(lo_close(c)==LO_OK); CHECK(lo_destroy(c)==LO_OK);
    CHECK(f.calls==0); return 0;
}
static int invalid_plans(void) {
    struct fake f={0}; struct lo_io io={&f,setup,spawn_held,abort_child,wait_child,restore};
    struct mf_origin o=origin(); struct mf_process parent=owner(); struct lo_plan p; int error=0;
    for (int mode=0;mode<14;++mode) {
        p=plan();
        if (mode==0) p.argc=LO_ARGS+1;
        if (mode==1) p.executable[0]='x';
        if (mode==2) strcpy(p.argv[0],"/different");
        if (mode==3) strcpy(p.env[0],"RUSTC_WRAPPER=/example/tool");
        if (mode==4) strcpy(p.env[1],"PATH=/duplicate");
        if (mode==5) p.fds[3].target=9;
        if (mode==6) p.fds[3].source=p.fds[0].source;
        if (mode==7) p.fds[1].target=0;
        if (mode==8) p.fds[0].source=0;
        if (mode==9) memset(p.argv[0],'x',LO_TEXT);
        if (mode==10) p.fds[0].device=UINT64_MAX;
        if (mode==11) p.cwd_fd=p.fds[3].source;
        if (mode==12) p.cwd_inode=0;
        if (mode==13) p.cwd_label[0]='x';
        CHECK(lo_create(&io,&o,&parent,&p,&error)==NULL); CHECK(error==LO_INVALID); CHECK(f.calls==0);
    }
    p=plan(); CHECK(lo_create(&io,&o,&o.observer,&p,&error)==NULL); CHECK(f.calls==0);
    ++parent.parent_pidversion; CHECK(lo_create(&io,&o,&parent,&p,&error)==NULL); CHECK(f.calls==0);
    return 0;
}
static int setup_and_spawn_failures(void) {
    for (int mode=1;mode<=3;++mode) {
        struct fake f={.setup_mode=mode}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
        CHECK(lo_prepare(c)!=LO_OK); CHECK(lo_spawn_held(c)==LO_LATCHED);
        CHECK(lo_snapshot(c,&s)==LO_OK); CHECK(s.setup_attempted && s.first_failure_present);
        CHECK(!strcmp(f.trace,"P"));
        if (mode!=2) { CHECK(lo_close(c)==LO_OK); CHECK(lo_destroy(c)==LO_OK); }
        else CHECK(lo_close(c)==LO_BUSY); /* Unknown custody retained, not freed. */
    }
    struct fake f={.spawn_mode=1}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
    CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_NATIVE); CHECK(lo_snapshot(c,&s)==LO_OK);
    CHECK(s.spawn_call.spawn_result==ENOENT && s.spawn_call.result==ENOENT && s.spawn_call.native_errno==0);
    CHECK(!s.spawn_call.pid_present && !s.child_pid); CHECK(lo_spawn_held(c)==LO_LATCHED);
    CHECK(abort_expected(c)==LO_CUSTODY_LOST); CHECK(lo_close(c)==LO_BUSY); CHECK(!strcmp(f.trace,"PS"));
    f=(struct fake){.spawn_mode=2}; c=make(&f); CHECK(c);
    CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_NATIVE); CHECK(lo_snapshot(c,&s)==LO_OK);
    CHECK(s.phase==LO_HELD && s.child_pid==900011 && s.spawn_call.stage==LO_CLEANUP);
    CHECK(s.spawn_call.file_actions_destroy.present && s.spawn_call.file_actions_destroy.result==EIO);
    CHECK(s.spawn_call.attributes_destroy.present && s.spawn_call.attributes_destroy.result==EBUSY);
    CHECK(clean(c)==0);
    f=(struct fake){.spawn_mode=3}; c=make(&f); CHECK(c); CHECK(lo_prepare(c)==LO_OK);
    CHECK(lo_spawn_held(c)==LO_NATIVE); CHECK(lo_close(c)==LO_OK); CHECK(lo_destroy(c)==LO_OK);
    CHECK(!strcmp(f.trace,"PSR"));
    f=(struct fake){.spawn_mode=4}; c=make(&f); CHECK(c); CHECK(lo_prepare(c)==LO_OK);
    CHECK(lo_spawn_held(c)==LO_NATIVE); CHECK(lo_snapshot(c,&s)==LO_OK);
    CHECK(s.first_failure.result==ENOENT && s.first_failure.native_errno==0);
    CHECK(s.first_failure.file_actions_destroy.result==EIO && s.first_failure.attributes_destroy.result==EBUSY);
    CHECK(s.spawn_call.file_actions_destroy.present && s.spawn_call.attributes_destroy.present);
    CHECK(lo_close(c)==LO_BUSY); CHECK(!strcmp(f.trace,"PS")); return 0;
}
static int mapping_and_cleanup_diagnostics(void) {
    struct fake f={.abort_mode=1,.wait_mode=1}; struct lo_context *c=make(&f); struct lo_snapshot s, after;
    CHECK(c); CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
    struct lo_candidate v=candidate(); ++v.origin.observer_epoch;
    CHECK(lo_note_candidate(c,&v)==LO_MAPPING); CHECK(lo_snapshot(c,&s)==LO_OK);
    CHECK(s.first_rejection==LO_MAPPING && s.rejected_candidate.origin.observer_epoch==8);
    CHECK(abort_expected(c)==LO_NATIVE); CHECK(lo_reap(c)==LO_BUSY); f.wait_mode=2;
    CHECK(lo_reap(c)==LO_CUSTODY_LOST); CHECK(lo_close(c)==LO_BUSY);
    CHECK(lo_snapshot(c,&after)==LO_OK); CHECK(!memcmp(&s.first_failure,&after.first_failure,sizeof(s.first_failure)));
    CHECK(after.abort_call.result==ESRCH && after.abort_call.native_errno==ESRCH);
    CHECK(after.abort_call.signal_call_present && after.abort_call.signal_result==ESRCH);
    CHECK(after.first_wait_present && after.first_wait_call.result==0);
    CHECK(after.first_wait_failure_present && after.first_wait_failure.result==-1 && after.first_wait_failure.native_errno==ECHILD);
    CHECK(!after.terminal_present && after.custody_lost); unsigned calls=f.calls;
    CHECK(abort_expected(c)==LO_CUSTODY_LOST); CHECK(lo_reap(c)==LO_ORDER); CHECK(f.calls==calls);
    f=(struct fake){.wait_mode=5,.restore_mode=1}; c=make(&f); CHECK(c);
    CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK); CHECK(lo_note_candidate(c,&v)==LO_MAPPING);
    CHECK(abort_expected(c)==LO_OK); CHECK(lo_reap(c)==LO_NATIVE); CHECK(lo_close(c)==LO_NATIVE);
    CHECK(lo_snapshot(c,&after)==LO_OK); CHECK(after.first_failure.adapter_error==LO_MAPPING);
    CHECK(after.terminal_present && after.phase==LO_REAPED && after.first_wait_failure.native_errno==EIO);
    CHECK(after.restore_call.native_errno==EIO && after.abort_call.result==0);
    struct lo_call terminal=after.terminal; calls=f.calls;
    CHECK(abort_expected(c)==LO_ORDER); CHECK(lo_reap(c)==LO_ORDER); CHECK(lo_close(c)==LO_LATCHED); CHECK(f.calls==calls);
    CHECK(lo_snapshot(c,&after)==LO_OK); CHECK(!memcmp(&terminal,&after.terminal,sizeof(terminal)));
    return 0;
}
static int identity_and_candidate_refusals(void) {
    for (int mode=0;mode<14;++mode) {
        struct fake f={0}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
        CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
        struct lo_candidate v=candidate();
        if (mode==0) ++v.origin.operation[0];
        if (mode==1) ++v.origin.backend[0];
        if (mode==2) ++v.origin.observer_epoch;
        if (mode==3) ++v.origin.observer.pidversion;
        if (mode==4) ++v.owner.pidversion;
        if (mode==5) ++v.fork_child.pid;
        if (mode==6) v.fork_child.parent_pid=v.origin.observer.pid;
        if (mode==7) ++v.exec_pre.birth_seconds;
        if (mode==8) ++v.exec_post.birth_seconds;
        if (mode==9) v.exec_post.pidversion=v.exec_pre.pidversion;
        if (mode==10) v.exec_sequence=v.fork_sequence;
        if (mode==11) { v.fork_child.birth_seconds=1; v.exec_pre.birth_seconds=1; v.exec_post.birth_seconds=1; }
        if (mode==12) memset(v.source_sha256,0,32);
        CHECK(lo_note_candidate(c,mode==13 ? NULL : &v)==LO_MAPPING);
        CHECK(lo_snapshot(c,&s)==LO_OK); CHECK(s.first_rejection==LO_MAPPING);
        CHECK(s.rejected_candidate_present==(unsigned)(mode!=13));
        CHECK(lo_release(c)==LO_LATCHED); CHECK(!strcmp(f.trace,"PS")); CHECK(clean(c)==0);
    }
    return 0;
}
static int waiter_bounds_and_snapshots(void) {
    for (int mode=3;mode<=7;++mode) {
        if (mode==5) continue;
        struct fake f={.wait_mode=mode}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
        CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK); CHECK(abort_expected(c)==LO_OK);
        CHECK(lo_reap(c)==LO_CUSTODY_LOST); CHECK(lo_snapshot(c,&s)==LO_OK);
        CHECK(!s.terminal_present && s.first_wait_failure_present && s.custody_lost);
    }
    struct fake f={.wait_mode=1}; struct lo_context *c=make(&f); struct lo_snapshot s; CHECK(c);
    CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK); CHECK(abort_expected(c)==LO_OK);
    for (int i=0;i<LO_WAIT_LIMIT;++i) CHECK(lo_reap(c)==LO_BUSY);
    unsigned calls=f.calls; CHECK(lo_reap(c)==LO_BOUND); CHECK(f.calls==calls);
    CHECK(lo_snapshot(c,&s)==LO_OK); CHECK(s.wait_calls==64 && s.wait_bound_reached && !s.terminal_present);
    f=(struct fake){0}; c=make(&f); CHECK(c); CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
    struct lo_candidate v=candidate(); CHECK(lo_note_candidate(c,&v)==LO_OK); CHECK(lo_snapshot(c,&s)==LO_OK);
    s.candidate.exec_post.pid=123; CHECK(lo_snapshot(c,&s)==LO_OK); CHECK(s.candidate.exec_post.pid==900011);
    CHECK(clean(c)==0); return 0;
}
static int explicit_abort_epoch_required(void) {
    for (int mode=0; mode<8; ++mode) {
        struct fake f={0}; struct lo_context *c=make(&f); struct lo_snapshot before, after;
        CHECK(c); CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
        struct lo_candidate v=candidate(); CHECK(lo_note_candidate(c,&v)==LO_OK);
        struct mf_process p=expected_epoch();
        if (mode==1) ++p.pid;
        if (mode==2) ++p.parent_pidversion;
        if (mode==3) ++p.parent_audit[0];
        if (mode==4) p.birth_seconds=1;
        if (mode==5) p.ppid=1;
        if (mode==6) memset(p.audit,0,32);
        if (mode==7) p.original_ppid=1;
        CHECK(lo_abort(c,mode ? &p : NULL)==LO_MAPPING);
        CHECK(lo_snapshot(c,&before)==LO_OK); CHECK(before.abort_attempted);
        CHECK(before.abort_epoch_present==(unsigned)(mode!=0));
        CHECK(before.abort_call.stage==LO_ABORT_INPUT && !before.abort_call.native_call_present);
        CHECK(!before.abort_call.signal_call_present && f.signal_calls==0);
        CHECK(before.candidate_present && before.phase==LO_HELD && before.child_pid==900011);
        unsigned calls=f.calls;
        CHECK(abort_expected(c)==LO_CUSTODY_LOST); CHECK(lo_reap(c)==LO_ORDER);
        CHECK(lo_close(c)==LO_BUSY); CHECK(f.calls==calls);
        CHECK(lo_snapshot(c,&after)==LO_OK);
        CHECK(!memcmp(&before.abort_call,&after.abort_call,sizeof(before.abort_call)));
        CHECK(!memcmp(&before.first_failure,&after.first_failure,sizeof(before.first_failure)));
    }
    return 0;
}
static int audit_signal_results_and_lost_context(void) {
    for (int mode=0; mode<=7; ++mode) {
        struct fake f={.abort_mode=mode}; struct lo_context *c=make(&f); struct lo_snapshot before, after;
        CHECK(c); CHECK(lo_prepare(c)==LO_OK); CHECK(lo_spawn_held(c)==LO_OK);
        struct mf_process p=expected_epoch();
        if (mode==5) { ++p.pidversion; ++p.audit[0]; } /* Native decoder/epoch mismatch injection. */
        int want=(mode==0 || mode==3) ? LO_OK : mode==5 ? LO_MAPPING : LO_NATIVE;
        CHECK(lo_abort(c,&p)==want); CHECK(lo_snapshot(c,&before)==LO_OK);
        CHECK(before.abort_epoch_present && before.abort_epoch.pidversion==p.pidversion);
        CHECK(!memcmp(before.abort_epoch.audit,p.audit,32));
        CHECK(!memcmp(f.abort_epoch.audit,p.audit,32));
        CHECK(f.abort_epoch.birth_seconds==p.birth_seconds);
        CHECK(before.abort_call.signal_call_present==(unsigned)(mode!=2 && mode!=5 && mode!=6));
        CHECK(f.signal_calls==(unsigned)(mode!=2 && mode!=5 && mode!=6));
        if (mode==1) CHECK(before.abort_call.result==ESRCH && before.abort_call.signal_result==ESRCH);
        if (mode==3) CHECK(before.abort_call.result==0 && before.abort_call.native_errno==EDOM &&
                           before.abort_call.signal_errno==EDOM && !before.first_failure_present);
        if (mode==4) CHECK(before.abort_call.result==EPERM && before.abort_call.native_errno==0);
        if (mode==2) CHECK(before.custody_lost && before.abort_call.stage==LO_ABORT_OWNER_TOKEN);
        if (mode==7) CHECK(before.custody_lost && before.abort_call.signal_result==-1);
        p.audit[0]++; /* Caller mutation cannot rewrite retained first input. */
        unsigned calls=f.calls;
        CHECK(lo_abort(c,&p)==LO_CUSTODY_LOST); CHECK(f.calls==calls);
        CHECK(lo_snapshot(c,&after)==LO_OK);
        CHECK(!memcmp(&before.abort_call,&after.abort_call,sizeof(before.abort_call)));
        CHECK(!memcmp(&before.abort_epoch,&after.abort_epoch,sizeof(before.abort_epoch)));
        if (mode==2 || mode==5 || mode==6 || mode==7) {
            CHECK(lo_reap(c)==LO_ORDER); CHECK(lo_close(c)==LO_BUSY); CHECK(f.calls==calls);
        } else {
            CHECK(lo_reap(c)==LO_OK); CHECK(lo_close(c)==LO_OK); CHECK(lo_destroy(c)==LO_OK);
        }
    }
    return 0;
}
int main(void) {
    if (ordering_and_refusal() || invalid_plans() || setup_and_spawn_failures() ||
        mapping_and_cleanup_diagnostics() || identity_and_candidate_refusals() || waiter_bounds_and_snapshots() ||
        explicit_abort_epoch_required() || audit_signal_results_and_lost_context()) return 1;
    printf("{\"schema\":\"maildesk-launch-owner-injected/v1\",\"contexts\":%u,"
           "\"checks\":%u,\"failures\":0,\"OS_adapter_linked\":false}\n",contexts,checks);
    return 0;
}
