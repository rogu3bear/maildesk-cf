/* All queue, identity, descriptor and credential operations are injected.
 * This file never calls kqueue, kevent, sysctl, getsid, kill or getuid. */
#include "../../scripts/native_terminal_watch.c"
#include <assert.h>
#include <stdio.h>

static struct {
    struct kinfo_proc rows[2];
    struct kevent armed, emitted;
    int reads, arms, polls, closes, descriptions;
    int open_error, describe_error, read_error, read_fail, short_read, extra_read, absent_read;
    int arm_error, arm_count, poll_error, poll_count, close_error;
    int flags, replace_at, corrupt_arm, corrupt_post;
    uint64_t identity;
} f;
static int controls;
static int fx_open(void *u) { assert(u == &f); if (f.open_error) { errno = f.open_error; return -1; } return 42; }
static int fx_describe(void *u, int fd, uint64_t *identity, int *flags) {
    assert(u == &f && fd == 42); ++f.descriptions;
    if (f.describe_error) { errno = f.describe_error; return -1; }
    *identity = f.identity + (f.replace_at && f.descriptions >= f.replace_at);
    *flags = f.flags; return 0;
}
static int fx_read(void *u, int pid, struct kinfo_proc *out, size_t *bytes) {
    assert(u == &f && pid > 0 && *bytes == sizeof(*out)); ++f.reads;
    if (f.read_fail == f.reads) { errno = f.read_error; return -1; }
    *out = f.rows[f.reads == 1 ? 0 : 1];
    if (f.corrupt_post && f.reads > 1) out->kp_proc.p_pid++;
    *bytes = f.absent_read == f.reads ? 0 : sizeof(*out) - (f.short_read == f.reads) + (f.extra_read == f.reads);
    return 0;
}
static int fx_events(void *u, int fd, const struct kevent *changes, int nchanges,
                     struct kevent *out, int capacity, const struct timespec *timeout) {
    assert(u == &f && fd == 42 && capacity == 1 && timeout && !timeout->tv_sec && !timeout->tv_nsec);
    if (nchanges) {
        assert(nchanges == 1 && changes); ++f.arms; f.armed = *changes;
        assert(changes->filter == EVFILT_PROC && changes->flags == (EV_ADD | EV_ENABLE | EV_RECEIPT));
        assert(changes->fflags == NOTE_EXIT && changes->data == 0 && changes->udata);
        if (f.arm_error) { errno = f.arm_error; return -1; }
        *out = *changes; out->flags |= EV_ERROR;
        if (f.corrupt_arm == 1) out->flags &= ~EV_ERROR;
        if (f.corrupt_arm == 2) out->data = ESRCH;
        if (f.corrupt_arm == 3) out->udata = NULL;
        if (f.corrupt_arm == 4) out->ident++;
        if (f.corrupt_arm == 5) out->fflags = NOTE_EXEC;
        if (f.corrupt_arm == 6) out->flags |= EV_EOF;
        if (f.corrupt_arm == 7) out->filter = EVFILT_READ;
        return f.arm_count;
    }
    assert(!changes); ++f.polls;
    if (f.poll_error) { errno = f.poll_error; return -1; }
    *out = f.emitted; return f.poll_count;
}
static int fx_close(void *u, int fd) {
    assert(u == &f && fd == 42); ++f.closes;
    if (f.close_error) { errno = f.close_error; return -1; } return 0;
}
void fx_reset(void) {
    memset(&f, 0, sizeof(f));
    f.identity = 100; f.flags = FD_CLOEXEC; f.arm_count = 1;
    f.rows[0].kp_proc.p_pid = 1234; f.rows[0].kp_proc.p_stat = 2;
    f.rows[0].kp_proc.p_starttime.tv_sec = 100; f.rows[0].kp_proc.p_starttime.tv_usec = 500;
    f.rows[0].kp_eproc.e_ucred.cr_uid = 501;
    f.rows[0].kp_eproc.e_ppid = 1; f.rows[0].kp_eproc.e_pgid = 1234;
    f.rows[1] = f.rows[0];
}
struct mw_sample fx_expected(void) {
    return (struct mw_sample){.seconds=100, .microseconds=500, .pid=1234,
        .ppid=1, .pgid=1234, .uid=501, .status=2};
}
struct mw_context *fx_create(const uint8_t *op, const uint8_t *backend, size_t limit, int *error) {
    const struct mw_io io = {&f, fx_open, fx_describe, fx_read, fx_events, fx_close};
    return mw_create(&io, op, backend, 501, limit, error);
}
void fx_exit(void) {
    f.emitted = f.armed; f.emitted.flags = EV_EOF | EV_ONESHOT | EV_CLEAR;
    f.emitted.fflags = NOTE_EXIT; f.emitted.data = 0; f.poll_count = 1;
}
void fx_poll_error(int code) { f.poll_error = code; }
void fx_uid(int uid) { f.rows[1].kp_eproc.e_ucred.cr_uid = uid; }
void fx_bad_event(int mode) {
    if (mode == 1) f.emitted.data = 17;
    if (mode == 2) f.emitted.udata = NULL;
}
int fx_reads(void) { return f.reads; }
static struct mw_context *create(size_t limit) {
    uint8_t op[32] = {1}, backend[32] = {2}; int error;
    struct mw_context *c = fx_create(op, backend, limit, &error);
    assert(c && !error); return c;
}
static struct mw_receipt admit(struct mw_context *c) {
    struct mw_receipt r; struct mw_sample expected = fx_expected();
    assert(mw_register(c, &expected, &r) == 0 && r.admitted == 1 && r.state == MW_PENDING);
    assert(r.order < r.arm_order && r.arm_order < r.post_order); return r;
}
static void dispose(struct mw_context *c) { mw_close(c); assert(mw_destroy(c) == 0); }
static void rejected(struct mw_context *c, int expected) {
    struct mw_receipt r; struct mw_sample row = fx_expected();
    assert(mw_register(c, &row, &r) == -expected && mw_error(c) == expected);
    assert(r.state == MW_UNKNOWN && r.error == expected);
    int reads = f.reads, arms = f.arms;
    assert(mw_register(c, &row, &r) == -expected && mw_poll(c) == -expected);
    assert(f.reads == reads && f.arms == arms); dispose(c); ++controls;
}
int main(void) {
    _Static_assert(EVFILT_PROC == -5 && EV_ERROR == 0x4000 && EV_EOF == 0x8000, "SDK event ABI");
    _Static_assert(NOTE_EXIT == 0x80000000 && EV_ONESHOT == 0x10 && EV_CLEAR == 0x20, "SDK event ABI");
    _Static_assert(EV_ADD == 1 && EV_ENABLE == 4 && EV_RECEIPT == 0x40, "SDK receipt ABI");
    struct mw_receipt r, got; struct mw_context *c; struct mw_sample expected;
    fx_reset(); c = create(4); r = admit(c);
    assert(mw_poll(c) == 0 && mw_lookup(c, r.token, &got) == 0 && got.state == MW_PENDING);
    /* Even a changed fixture credential is never queried after registration. */
    fx_uid(0); fx_exit(); assert(mw_poll(c) == 1 && f.reads == 2);
    assert(mw_lookup(c, r.token, &got) == 0 && got.state == MW_TERMINAL && got.terminal_order > got.post_order);
    assert(mw_close(c) == 0 && mw_destroy(c) == 0); ++controls;

    for (int phase = 1; phase <= 2; ++phase) {
        fx_reset(); c = create(4); f.read_fail = phase; f.read_error = EPERM; rejected(c, EPERM);
        fx_reset(); c = create(4); f.short_read = phase; rejected(c, EPROTO);
        fx_reset(); c = create(4); f.extra_read = phase; rejected(c, EPROTO);
        fx_reset(); c = create(4); f.absent_read = phase; rejected(c, EPROTO);
        fx_reset(); c = create(4); f.rows[phase-1].kp_proc.p_starttime.tv_sec++; rejected(c, ESTALE);
        fx_reset(); c = create(4); f.rows[phase-1].kp_eproc.e_ucred.cr_uid = 0; rejected(c, ESTALE);
        fx_reset(); c = create(4); f.rows[phase-1].kp_proc.p_flag |= P_WEXIT; rejected(c, ESTALE);
        fx_reset(); c = create(4); f.rows[phase-1].kp_proc.p_stat = 5; rejected(c, ESTALE);
    }
    /* Exact supplied shape stays an unqualified transition, never a birth end. */
    fx_reset(); c = create(4); f.rows[0].kp_proc.p_flag = 4;
    f.rows[1].kp_eproc.e_ucred.cr_uid = 0; f.rows[1].kp_proc.p_flag = 16644;
    expected = fx_expected(); assert(mw_register(c, &expected, &r) == -ESTALE);
    assert(r.pre.uid == 501 && r.pre.flags == 4 && r.post.uid == 0 && r.post.flags == 16644);
    assert(r.state == MW_UNKNOWN && r.admitted == 0 && !r.terminal_order); dispose(c); ++controls;
    /* Mutable relationship fields are raw samples, never asserted stable. */
    fx_reset(); c = create(4); f.rows[1].kp_eproc.e_ppid = 3; f.rows[1].kp_eproc.e_pgid = 9;
    r = admit(c); assert(r.pre.ppid == 1 && r.post.ppid == 3 && r.post.pgid == 9);
    dispose(c); ++controls;
    for (int mode = 1; mode <= 7; ++mode) {
        fx_reset(); c = create(4); f.corrupt_arm = mode; rejected(c, EPROTO);
    }
    const int errors[] = {ESRCH, EPERM, EACCES, EINVAL, EINTR, EIO};
    for (size_t i = 0; i < sizeof(errors)/sizeof(errors[0]); ++i) {
        fx_reset(); c = create(4); f.arm_error = errors[i]; rejected(c, errors[i]);
        fx_reset(); c = create(4); admit(c); f.poll_error = errors[i];
        assert(mw_poll(c) == -errors[i] && mw_error(c) == errors[i]); dispose(c); ++controls;
    }
    for (int count = 0; count <= 2; count += 2) {
        fx_reset(); c = create(4); f.arm_count = count; rejected(c, EPROTO);
        fx_reset(); c = create(4); admit(c); f.poll_count = 2;
        assert(mw_poll(c) == -EPROTO); dispose(c); ++controls;
    }
    for (int mode = 1; mode <= 10; ++mode) {
        fx_reset(); c = create(4); r = admit(c); fx_exit();
        if (mode == 1) f.emitted = f.armed, f.emitted.flags |= EV_ERROR; /* receipt is not exit */
        if (mode == 2) f.emitted.udata = NULL;
        if (mode == 3) f.emitted.ident++;
        if (mode == 4) f.emitted.filter = EVFILT_READ;
        if (mode == 5) f.emitted.flags = EV_EOF;
        if (mode == 6) f.emitted.fflags = NOTE_EXEC;
        if (mode == 7) f.emitted.flags |= EV_ERROR;
        if (mode == 8) f.emitted.data = 1;
        if (mode == 9) f.emitted.flags |= EV_DISPATCH;
        if (mode == 10) f.emitted.udata = (void *)(uintptr_t)(r.token.sequence + 1);
        assert(mw_poll(c) == -EPROTO && mw_error(c)); dispose(c); ++controls;
    }
    fx_reset(); c = create(4); r = admit(c); fx_exit(); assert(mw_poll(c) == 1);
    assert(mw_poll(c) == -EPROTO); dispose(c); ++controls; /* duplicate terminal */

    fx_reset(); c = create(4); r = admit(c); expected = fx_expected();
    assert(mw_register(c, &expected, &got) == -ESTALE); dispose(c); ++controls;
    fx_reset(); c = create(4); r = admit(c); expected = fx_expected(); expected.seconds++;
    assert(mw_register(c, &expected, &got) == -ESTALE); dispose(c); ++controls; /* unresolved PID reuse */
    fx_reset(); c = create(1); admit(c); expected = fx_expected(); expected.pid++;
    assert(mw_register(c, &expected, &got) == -EOVERFLOW); dispose(c); ++controls;

    for (int phase = 2; phase <= 6; ++phase) {
        fx_reset(); c = create(4); f.replace_at = phase;
        if (phase <= 4) rejected(c, EPROTO);
        else { admit(c); fx_exit(); assert(mw_poll(c) == -EPROTO); dispose(c); ++controls; }
    }
    fx_reset(); c = create(4); admit(c); f.describe_error = EBADF;
    assert(mw_poll(c) == -EBADF); dispose(c); assert(!f.closes); ++controls;
    fx_reset(); c = create(4); admit(c); f.identity++;
    assert(mw_close(c) == -EINPROGRESS && !f.closes); assert(mw_destroy(c) == 0); ++controls;
    fx_reset(); c = create(4); f.flags = 0; rejected(c, EPROTO);
    fx_reset(); c = create(4); r = admit(c);
    assert(mw_destroy(c) == -EINVAL && mw_close(c) == -EINPROGRESS);
    assert(mw_lookup(c, r.token, &got) == 0 && got.state == MW_UNKNOWN && got.stage == MW_TEARDOWN);
    assert(mw_destroy(c) == 0); ++controls;
    fx_reset(); c = create(4); r = admit(c); fx_exit(); assert(mw_poll(c) == 1); f.close_error = EIO;
    assert(mw_close(c) == -EIO && mw_poll(c) == -EIO); assert(mw_destroy(c) == 0); ++controls;

    /* Tokens from destroyed contexts cannot authorize a same-PID new context. */
    fx_reset(); c = create(4); r = admit(c); dispose(c);
    fx_reset(); c = create(4); got = admit(c);
    assert(got.token.context != r.token.context && got.token.sequence != r.token.sequence);
    fx_exit(); f.emitted.udata = (void *)(uintptr_t)r.token.sequence;
    assert(mw_poll(c) == -EPROTO); dispose(c); ++controls;
    fx_reset(); c = create(4); admit(c);
    assert(mw_lookup(c, r.token, &got) == -EPROTO); dispose(c); ++controls;
    /* A new birth can be admitted only after consumption of the old terminal. */
    fx_reset(); c = create(4); r = admit(c); fx_exit(); assert(mw_poll(c) == 1);
    f.rows[0].kp_proc.p_starttime.tv_sec++; f.rows[1] = f.rows[0];
    expected = sample(&f.rows[0]);
    assert(mw_register(c, &expected, &got) == 0 && got.token.sequence != r.token.sequence);
    assert(mw_lookup(c, r.token, &r) == 0 && r.state == MW_TERMINAL); dispose(c); ++controls;

    /* Initial admission/creation negatives cannot enroll or touch a target. */
    fx_reset(); c = create(4); expected = fx_expected(); expected.uid = 0;
    assert(mw_register(c, &expected, &got) == -EINVAL && !f.reads && !f.arms); dispose(c); ++controls;
    fx_reset(); c = create(4); expected = fx_expected(); expected.microseconds = 1000000;
    assert(mw_register(c, &expected, &got) == -EINVAL && !f.reads); dispose(c); ++controls;
    fx_reset(); c = create(4); expected = fx_expected(); expected.pid = -1;
    assert(mw_register(c, &expected, &got) == -EINVAL && !f.reads); dispose(c); ++controls;
    fx_reset(); c = create(4); assert(mw_register(c, NULL, &got) == -EINVAL && mw_error(c)); dispose(c); ++controls;
    fx_reset(); c = create(4); r = admit(c); size_t count = 99;
    assert(mw_snapshot(c, &got, 0, &count) == -EINVAL && mw_error(c)); dispose(c); ++controls;
    uint8_t op[32] = {1}, backend[32] = {2}, empty[32] = {0}; int error;
    assert(!fx_create(op, backend, 0, &error) && error == EINVAL);
    assert(!fx_create(op, backend, MW_LIMIT+1, &error) && error == EINVAL);
    assert(!fx_create(empty, backend, 1, &error) && error == EINVAL); ++controls;
    fx_reset(); f.open_error = EMFILE; c = fx_create(op, backend, 1, &error);
    assert(c && error == EMFILE && mw_poll(c) == -EMFILE); dispose(c); assert(!f.closes); ++controls;
    fx_reset(); f.describe_error = EACCES; c = fx_create(op, backend, 1, &error);
    assert(c && error == EACCES && mw_poll(c) == -EACCES); dispose(c); assert(!f.closes); ++controls;
    fx_reset(); f.flags = 0; c = fx_create(op, backend, 1, &error);
    assert(c && error == EPROTO); dispose(c); assert(!f.closes); ++controls;

    /* A later rejected event cannot rewrite an accepted terminal tombstone,
     * even if no Python consumer has ever read that tombstone. */
    for (int mode = 0; mode < 3; ++mode) {
        fx_reset(); c = create(4); r = admit(c); fx_exit(); assert(mw_poll(c) == 1);
        struct mw_receipt accepted, snapshot;
        assert(mw_lookup(c, r.token, &accepted) == 0);
        if (mode == 1) f.emitted.data = 17;
        if (mode == 2) f.emitted.filter = EVFILT_READ;
        struct mw_event rejected = event(&f.emitted);
        assert(mw_poll(c) == -EPROTO && mw_error(c) == EPROTO);
        assert(mw_lookup(c, r.token, &got) == 0 && memcmp(&accepted, &got, sizeof(got)) == 0);
        size_t records = 0;
        assert(mw_snapshot(c, &snapshot, 1, &records) == 0 && records == 1);
        assert(memcmp(&accepted, &snapshot, sizeof(snapshot)) == 0);
        struct mw_rejection diagnostic, first; size_t rejected_count = 0;
        assert(mw_rejections(c, &diagnostic, 1, &rejected_count) == 0 && rejected_count == 1);
        assert(diagnostic.context == r.token.context && diagnostic.order > accepted.terminal_order);
        assert(diagnostic.native_result == 1 && diagnostic.native_errno == 0 && diagnostic.stage == MW_EVENT);
        assert(diagnostic.error == EPROTO && diagnostic.raw.ident == rejected.ident &&
               diagnostic.raw.token == rejected.token && diagnostic.raw.data == rejected.data &&
               diagnostic.raw.filter == rejected.filter && diagnostic.raw.flags == rejected.flags &&
               diagnostic.raw.fflags == rejected.fflags);
        first = diagnostic;
        int polls = f.polls; assert(mw_poll(c) == -EPROTO && f.polls == polls);
        assert(mw_close(c) == -EPROTO);
        assert(mw_lookup(c, r.token, &got) == 0 && memcmp(&accepted, &got, sizeof(got)) == 0);
        assert(mw_rejections(c, &diagnostic, 1, &rejected_count) == 0 &&
               memcmp(&first, &diagnostic, sizeof(first)) == 0);
        assert(mw_destroy(c) == 0); ++controls;
    }
    /* Unattributed token: preserve every supplied raw field, without assigning
     * that event to or mutating an admitted birth. */
    fx_reset(); c = create(4); r = admit(c); fx_exit();
    f.emitted.ident = 9876; f.emitted.udata = NULL; f.emitted.filter = EVFILT_READ;
    f.emitted.flags = EV_ERROR; f.emitted.fflags = NOTE_EXEC; f.emitted.data = 19;
    assert(mw_poll(c) == -EPROTO && mw_lookup(c, r.token, &got) == 0);
    assert(memcmp(&r, &got, sizeof(r)) == 0);
    struct mw_rejection diagnostic; size_t rejected_count;
    assert(mw_rejections(c, &diagnostic, 1, &rejected_count) == 0 && rejected_count == 1);
    assert(diagnostic.stage == MW_TOKEN && diagnostic.raw.ident == 9876 && diagnostic.raw.token == 0 &&
           diagnostic.raw.filter == EVFILT_READ && diagnostic.raw.flags == EV_ERROR &&
           diagnostic.raw.fflags == NOTE_EXEC && diagnostic.raw.data == 19 && diagnostic.native_result == 1);
    assert(mw_rejections(c, &diagnostic, 0, &rejected_count) == -EINVAL);
    dispose(c); ++controls;

    printf("individual watch controls passed: %d; ABI=%u sample=%zu receipt=%zu rejection=%zu kernel=%zu exit_flag=%u\n",
           controls, mw_version(), mw_sample_size(), mw_receipt_size(), mw_rejection_size(), mw_kernel_size(), mw_exit_flag());
    return 0;
}
