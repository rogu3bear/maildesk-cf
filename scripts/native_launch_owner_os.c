/* DORMANT OS adapter. Compile only; no entrypoint or runtime caller. */
#include "native_launch_owner.h"
#include <errno.h>
#include <bsm/libbsm.h>
#include <libproc.h>
#include <mach/mach.h>
#include <spawn.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int self(struct lo_call *c, int32_t expected) {
    errno=0; c->owner_pid=getpid(); c->result=c->owner_pid; c->native_call_present=1;
    c->native_errno=errno; c->stage=LO_PID;
    if (c->owner_pid!=expected || c->native_errno) { c->adapter_error=LO_OWNER_CHANGED; return 0; }
    return 1;
}
static int unix_result(struct lo_call *c, uint32_t stage, int result) {
    c->stage=stage; c->result=result; c->native_errno=errno; c->native_call_present=1;
    if (result<0 || c->native_errno) { c->adapter_error=LO_NATIVE; return 0; }
    return 1;
}
static int posix_result(struct lo_call *c, uint32_t stage, int result) {
    c->stage=stage; c->result=result; c->native_errno=errno; c->native_call_present=1;
    if (result || c->native_errno) { c->adapter_error=LO_NATIVE; return 0; }
    return 1;
}
static void setup(void *user, int32_t expected, struct lo_call *c) {
    struct lo_native_state *s=user; sigset_t block, current; struct sigaction observed;
    if (!s || !self(c,expected)) return;
    if (s->mask_saved || s->action_saved) { c->adapter_error=LO_ORDER; return; }
    errno=0; if (!unix_result(c,LO_MASK,sigemptyset(&block))) return;
    errno=0; if (!unix_result(c,LO_MASK,sigaddset(&block,SIGCHLD))) return;
    errno=0; int result=sigprocmask(SIG_BLOCK,&block,&s->old_mask);
    if (result==0) s->mask_saved=1;
    if (!unix_result(c,LO_MASK,result)) return;
    struct sigaction action={0}; action.sa_handler=SIG_DFL;
    errno=0; if (!unix_result(c,LO_ACTION,sigemptyset(&action.sa_mask))) return;
    errno=0; result=sigaction(SIGCHLD,&action,&s->old_action);
    if (result==0) s->action_saved=1;
    if (!unix_result(c,LO_ACTION,result)) return;
    errno=0; if (!unix_result(c,LO_ACTION_READ,sigaction(SIGCHLD,NULL,&observed))) return;
    if (observed.sa_handler==SIG_DFL) c->policy|=LO_DFL;
    if (!(observed.sa_flags&SA_NOCLDWAIT)) c->policy|=LO_NO_AUTOREAP;
    errno=0; if (!unix_result(c,LO_MASK_READ,sigprocmask(SIG_BLOCK,NULL,&current))) return;
    errno=0; int member=sigismember(&current,SIGCHLD);
    if (member==1 && !errno) c->policy|=LO_CHLD_BLOCKED;
    else { c->result=member; c->native_errno=errno; c->adapter_error=LO_NATIVE; }
    if (c->policy!=(LO_DFL|LO_NO_AUTOREAP|LO_CHLD_BLOCKED)) c->adapter_error=LO_CUSTODY_LOST;
    /* These are local signal observations, never proof of exclusive waiters. */
}
static void cleanup_result(struct lo_call *c, struct lo_teardown *record, int result, int error) {
    *record=(struct lo_teardown){1,result,error};
    if (!result && !error) return;
    if (!c->adapter_error) {
        c->adapter_error=LO_NATIVE; c->stage=LO_CLEANUP;
        c->result=result; c->native_errno=error; c->native_call_present=1;
    }
}
static void spawn_held(void *user, int32_t expected, const struct lo_plan *p, struct lo_call *c) {
    (void)user;
    posix_spawnattr_t attr; posix_spawn_file_actions_t files;
    int have_attr=0, have_files=0; sigset_t mask, defaults;
    if (!self(c,expected)) return;
    struct stat directory;
    errno=0; if (!unix_result(c,LO_CWD,fstat(p->cwd_fd,&directory))) return;
    c->observed_device=(uint32_t)directory.st_dev; c->observed_inode=directory.st_ino;
    c->observed_mode=directory.st_mode;
    if (!S_ISDIR(directory.st_mode) || c->observed_device!=p->cwd_device || c->observed_inode!=p->cwd_inode) {
        c->adapter_error=LO_INVALID; return;
    }
    /* Fstat only exact supplied descriptors; no directory/PID enumeration.
     * Lease authenticity and complete inherited-capability closure remain
     * separate prerequisites; these inode observations do not grant either. */
    for (uint32_t i=0; i<p->fdc; ++i) {
        struct stat st;
        errno=0; if (!unix_result(c,LO_FD,fstat(p->fds[i].source,&st))) return;
        c->observed_device=(uint32_t)st.st_dev; c->observed_inode=st.st_ino;
        c->observed_mode=st.st_mode;
        if (c->observed_device!=p->fds[i].device || c->observed_inode!=p->fds[i].inode) {
            c->adapter_error=LO_INVALID; return;
        }
    }
    errno=0; int init_result=posix_spawnattr_init(&attr);
    if (init_result==0) have_attr=1;
    if (!posix_result(c,LO_ATTR,init_result)) goto done;
    errno=0; init_result=posix_spawn_file_actions_init(&files);
    if (init_result==0) have_files=1;
    if (!posix_result(c,LO_FILES,init_result)) goto done;
    errno=0;
    if (!posix_result(c,LO_CWD,posix_spawn_file_actions_addfchdir(&files,p->cwd_fd))) goto done;
    errno=0; if (!unix_result(c,LO_FLAGS,sigemptyset(&mask))) goto done;
    errno=0; if (!unix_result(c,LO_FLAGS,sigfillset(&defaults))) goto done;
    errno=0; if (!unix_result(c,LO_FLAGS,sigdelset(&defaults,SIGKILL))) goto done;
    errno=0; if (!unix_result(c,LO_FLAGS,sigdelset(&defaults,SIGSTOP))) goto done;
    errno=0; if (!posix_result(c,LO_FLAGS,posix_spawnattr_setsigmask(&attr,&mask))) goto done;
    errno=0; if (!posix_result(c,LO_FLAGS,posix_spawnattr_setsigdefault(&attr,&defaults))) goto done;
    short flags=POSIX_SPAWN_START_SUSPENDED|POSIX_SPAWN_CLOEXEC_DEFAULT|
        POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF;
    errno=0; if (!posix_result(c,LO_FLAGS,posix_spawnattr_setflags(&attr,flags))) goto done;
    for (uint32_t i=0; i<p->fdc; ++i) {
        errno=0;
        int result=p->fds[i].role==LO_LEASE ?
            posix_spawn_file_actions_addinherit_np(&files,p->fds[i].source) :
            posix_spawn_file_actions_adddup2(&files,p->fds[i].source,p->fds[i].target);
        if (!posix_result(c,LO_FILE_ACTION,result)) goto done;
    }
    char *argv[LO_ARGS+1]={0}, *env[LO_ENV+1]={0};
    for (uint32_t i=0; i<p->argc; ++i) argv[i]=(char *)p->argv[i];
    for (uint32_t i=0; i<p->envc; ++i) env[i]=(char *)p->env[i];
    pid_t pid=0;
    errno=0; int result=posix_spawn(&pid,p->executable,&files,&attr,argv,env);
    c->spawn_result_present=1; c->spawn_result=result;
    c->pid=pid; c->pid_present=(result==0 && pid>0);
    posix_result(c,LO_SPAWN_CALL,result);
done:
    if (have_files) {
        errno=0; int result=posix_spawn_file_actions_destroy(&files), error=errno;
        cleanup_result(c,&c->file_actions_destroy,result,error);
    }
    if (have_attr) {
        errno=0; int result=posix_spawnattr_destroy(&attr), error=errno;
        cleanup_result(c,&c->attributes_destroy,result,error);
    }
}
/* No raw token word layout or guessed epoch counter in the portable core. */
_Static_assert(sizeof(audit_token_t)==sizeof(((struct mf_process *)0)->audit),
               "Opaque fact token must match the actual public SDK audit token");
static int epoch_token(const struct mf_process *p, audit_token_t *token) {
    memcpy(token,p->audit,sizeof(*token));
    return audit_token_to_pid(*token)==p->pid &&
        audit_token_to_pidversion(*token)==p->pidversion &&
        audit_token_to_euid(*token)==p->euid && audit_token_to_egid(*token)==p->egid;
}
static void abort_child(void *user, const struct mf_process *owner,
                        const struct mf_process *epoch, struct lo_call *c) {
    struct lo_native_state *s=user;
    c->stage=LO_ABORT_INPUT;
    if (!s) { c->adapter_error=LO_INVALID; return; }
    if (s->abort_attempted) { c->adapter_error=LO_ORDER; return; }
    s->abort_attempted=1;
    if (!owner || !epoch || owner->pid<=0 || epoch->pid<=0 || epoch->pid==owner->pid ||
        epoch->ppid!=owner->pid || epoch->original_ppid!=owner->pid) {
        c->adapter_error=LO_INVALID; return;
    }
    audit_token_t token, expected_owner, current_owner, parent;
    c->stage=LO_ABORT_TOKEN;
    if (!epoch_token(epoch,&token) || !epoch_token(owner,&expected_owner)) {
        c->adapter_error=LO_MAPPING; return;
    }
    memcpy(&parent,epoch->parent_audit,sizeof(parent));
    if (epoch->parent_pid!=owner->pid || epoch->parent_pidversion!=owner->pidversion ||
        audit_token_to_pid(parent)!=owner->pid ||
        audit_token_to_pidversion(parent)!=owner->pidversion ||
        memcmp(&parent,&expected_owner,sizeof(parent))) {
        c->adapter_error=LO_MAPPING; return;
    }
    if (!self(c,owner->pid)) return;
    mach_msg_type_number_t count=TASK_AUDIT_TOKEN_COUNT;
    errno=0;
    kern_return_t kr=task_info(mach_task_self(),TASK_AUDIT_TOKEN,(task_info_t)&current_owner,&count);
    c->stage=LO_ABORT_OWNER_TOKEN; c->result=kr; c->native_errno=errno;
    c->native_call_present=1; c->owner_audit_count=count;
    if (kr!=KERN_SUCCESS) { c->adapter_error=LO_NATIVE; return; }
    if (count!=TASK_AUDIT_TOKEN_COUNT || memcmp(&current_owner,&expected_owner,sizeof(current_owner))) {
        c->adapter_error=LO_OWNER_CHANGED; return;
    }
    /* The caller/transport must qualify full birth/epoch/custody provenance.
     * Token field consistency and a self check do not authenticate its source. */
    errno=0;
    int result=proc_signal_with_audittoken(&token,SIGKILL), observed_errno=errno;
    c->stage=LO_ABORT_SIGNAL; c->result=result; c->native_errno=observed_errno;
    c->signal_call_present=1; c->signal_result=result; c->signal_errno=observed_errno;
    if (result!=0) c->adapter_error=LO_NATIVE; /* Positive errno VALUE, not ambient errno. */
}

static void wait_child(void *user, int32_t expected, int32_t pid, struct lo_call *c) {
    (void)user; if (!self(c,expected)) return;
    int status=0;
    errno=0; int result=waitpid(pid,&status,WNOHANG);
    c->stage=LO_WAIT; c->result=result; c->native_errno=errno;
    if (result>0) { c->wait_status=status; c->status_present=1; }
    if (result<0 || c->native_errno) c->adapter_error=LO_NATIVE;
}
static void restore(void *user, int32_t expected, struct lo_call *c) {
    struct lo_native_state *s=user; if (!s || !self(c,expected)) return;
    if (s->action_saved) {
        errno=0; int result=sigaction(SIGCHLD,&s->old_action,NULL);
        if (result==0) s->action_saved=0;
        if (!unix_result(c,LO_RESTORE,result)) return;
    }
    if (s->mask_saved) {
        errno=0; int result=sigprocmask(SIG_SETMASK,&s->old_mask,NULL);
        if (result==0) s->mask_saved=0;
        if (!unix_result(c,LO_RESTORE,result)) return;
    }
}
struct lo_io lo_native_io(struct lo_native_state *state) {
    if (!state) return (struct lo_io){0};
    return (struct lo_io){state,setup,spawn_held,abort_child,wait_child,restore};
}
