/* Synthetic/injected prototype: deliberately has no syscall transport. */
#include "native_terminal_watch.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc.h>
_Static_assert(sizeof(uintptr_t) == sizeof(uint64_t), "Prototype requires 64-bit Darwin");

struct mw_context {
    struct mw_io io;
    uint8_t operation[MW_DIGEST], backend[MW_DIGEST];
    uint64_t serial, order, queue_identity;
    uint32_t uid;
    size_t count, limit;
    int fd, error, closed, queue_lost;
    struct mw_receipt *receipts;
    struct mw_rejection rejection;
    size_t rejected_count;
};
/* Serialized, process-lifetime serial; never reused, including failed creates. */
static uint64_t serial;
static uint64_t sequence;
uint32_t mw_version(void) { return MW_ABI; }
size_t mw_receipt_size(void) { return sizeof(struct mw_receipt); }
size_t mw_sample_size(void) { return sizeof(struct mw_sample); }
size_t mw_rejection_size(void) { return sizeof(struct mw_rejection); }
size_t mw_rejection_limit(void) { return MW_REJECT_LIMIT; }
size_t mw_kernel_size(void) { return sizeof(struct kinfo_proc); }
uint32_t mw_exit_flag(void) { return P_WEXIT; }

static int poison(struct mw_context *c, struct mw_receipt *r, uint32_t stage, int error) {
    if (!error) error = EIO;
    if (!c->error) c->error = error;
    if (r && r->state != MW_TERMINAL) { r->state = MW_UNKNOWN; r->stage = stage; r->error = error; }
    return -error;
}
static int digest_valid(const uint8_t *p) {
    if (!p) return 0;
    uint8_t value = 0;
    for (size_t i = 0; i < MW_DIGEST; ++i) value |= p[i];
    return value != 0;
}
static int descriptor(struct mw_context *c, struct mw_receipt *r) {
    uint64_t identity = 0; int flags = 0;
    errno = 0;
    int result = c->io.describe(c->io.user, c->fd, &identity, &flags), error = errno;
    if (r) { r->native_result = result; r->native_errno = error; }
    if (result != 0 || !identity || !(flags & FD_CLOEXEC) ||
        (c->queue_identity && identity != c->queue_identity)) {
        c->queue_lost = 1;
        return poison(c, r, MW_DESCRIPTOR, result < 0 ? error : EPROTO);
    }
    c->queue_identity = identity;
    return 0;
}
struct mw_context *mw_create(const struct mw_io *io, const uint8_t *operation,
                             const uint8_t *backend, uint32_t uid, size_t limit, int *error) {
    if (!error) return NULL;
    *error = EINVAL;
    if (!io || !io->open || !io->describe || !io->read || !io->events || !io->close ||
        !digest_valid(operation) || !digest_valid(backend) || !limit || limit > MW_LIMIT || serial == UINT64_MAX)
        return NULL;
    struct mw_context *c = calloc(1, sizeof(*c));
    if (!c) { *error = ENOMEM; return NULL; }
    c->fd = -1; c->io = *io; c->uid = uid; c->limit = limit; c->serial = ++serial;
    memcpy(c->operation, operation, MW_DIGEST); memcpy(c->backend, backend, MW_DIGEST);
    c->receipts = calloc(limit, sizeof(*c->receipts));
    if (!c->receipts) { free(c); *error = ENOMEM; return NULL; }
    errno = 0; c->fd = io->open(io->user); int native_error = errno;
    if (c->fd < 0) c->error = native_error ? native_error : EIO;
    else descriptor(c, NULL);
    *error = c->error;
    return c; /* Even an open failure is retained until explicit teardown. */
}
static int valid(const struct mw_sample *s, uint32_t uid) {
    return s->pid > 0 && s->seconds > 0 && s->microseconds >= 0 && s->microseconds < 1000000 &&
           s->uid == uid && s->ppid >= 0 && s->pgid > 0 &&
           (s->status == 2 || s->status == 3 || s->status == 4 || s->status == 6 || s->status == 7) &&
           !(s->flags & P_WEXIT);
}
static int birth_equal(const struct mw_sample *a, const struct mw_sample *b) {
    return a->pid == b->pid && a->seconds == b->seconds && a->microseconds == b->microseconds;
}
static struct mw_sample sample(const struct kinfo_proc *p) {
    return (struct mw_sample){.seconds = p->kp_proc.p_starttime.tv_sec,
        .microseconds = p->kp_proc.p_starttime.tv_usec, .pid = p->kp_proc.p_pid,
        .ppid = p->kp_eproc.e_ppid, .pgid = p->kp_eproc.e_pgid,
        .uid = p->kp_eproc.e_ucred.cr_uid, .status = p->kp_proc.p_stat, .flags = p->kp_proc.p_flag};
}
static int read_sample(struct mw_context *c, struct mw_receipt *r, int post) {
    struct kinfo_proc row = {0}; size_t bytes = sizeof(row);
    errno = 0;
    int result = c->io.read(c->io.user, r->expected.pid, &row, &bytes), error = errno;
    r->native_result = result; r->native_errno = error;
    struct mw_sample *out = post ? &r->post : &r->pre;
    if (post) r->post_bytes = bytes; else r->pre_bytes = bytes;
    /* Retain projected raw fields even when the native record is short/denied. */
    *out = sample(&row);
    if (result != 0 || bytes != sizeof(row))
        return poison(c, r, post ? MW_POST : MW_PRE, result < 0 ? error : EPROTO);
    if (!valid(out, c->uid) || !birth_equal(out, &r->expected))
        return poison(c, r, post ? MW_POST : MW_PRE, ESTALE);
    return 0;
}
static struct mw_event event(const struct kevent *e) {
    return (struct mw_event){.ident = e->ident, .token = (uintptr_t)e->udata,
        .data = e->data, .filter = e->filter, .flags = e->flags, .fflags = e->fflags};
}
static int reject_event(struct mw_context *c, const struct kevent *raw, int count,
                        int native_error, uint32_t stage, int error) {
    /* No subsequent poll runs after poison. Never replace accepted receipts or
     * the first rejection, even if this helper is reused by a future caller. */
    if (!c->rejected_count) {
        struct mw_rejection *r = &c->rejection;
        r->context = c->serial; r->order = ++c->order;
        memcpy(r->operation, c->operation, MW_DIGEST); memcpy(r->backend, c->backend, MW_DIGEST);
        r->raw = event(raw); r->native_result = count; r->native_errno = native_error;
        r->stage = stage; r->error = error ? error : EIO; c->rejected_count = 1;
    }
    return poison(c, NULL, stage, error);
}
int mw_register(struct mw_context *c, const struct mw_sample *expected, struct mw_receipt *out) {
    if (!c) return -EINVAL;
    if (!out || !expected) return poison(c, NULL, MW_EXPECTED, EINVAL);
    memset(out, 0, sizeof(*out));
    if (c->error || c->closed) return -(c->error ? c->error : EBADF);
    if (c->count == c->limit || sequence == UINT64_MAX) return poison(c, NULL, MW_BOUND, EOVERFLOW);
    /* No PID/filter re-add while unresolved; no reuse of any admitted birth. */
    for (size_t i = 0; i < c->count; ++i) {
        struct mw_receipt *old = &c->receipts[i];
        if ((old->expected.pid == expected->pid && old->state != MW_TERMINAL) ||
            birth_equal(&old->expected, expected)) return poison(c, NULL, MW_TOKEN, ESTALE);
    }
    struct mw_receipt *r = &c->receipts[c->count++];
    r->token = (struct mw_token){c->serial, ++sequence};
    memcpy(r->operation, c->operation, MW_DIGEST); memcpy(r->backend, c->backend, MW_DIGEST);
    r->expected = *expected; r->state = MW_PENDING; r->order = ++c->order;
    int result;
    if (!valid(expected, c->uid)) result = poison(c, r, MW_EXPECTED, EINVAL);
    else if ((result = descriptor(c, r)) == 0 && (result = read_sample(c, r, 0)) == 0) {
        struct kevent change = {0}, receipt = {0}; const struct timespec zero = {0};
        EV_SET(&change, expected->pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_RECEIPT,
               NOTE_EXIT, 0, (void *)(uintptr_t)r->token.sequence);
        errno = 0;
        int count = c->io.events(c->io.user, c->fd, &change, 1, &receipt, 1, &zero), error = errno;
        r->arm = event(&receipt); r->arm_order = ++c->order;
        r->native_result = count; r->native_errno = error;
        const uint32_t allowed = EV_ADD | EV_ENABLE | EV_RECEIPT | EV_ERROR | EV_CLEAR;
        if (count != 1 || receipt.ident != change.ident || receipt.filter != EVFILT_PROC ||
            receipt.udata != change.udata || !(receipt.flags & EV_ERROR) ||
            (receipt.flags & ~allowed) || receipt.fflags != NOTE_EXIT || receipt.data != 0)
            result = poison(c, r, MW_ARM, count < 0 ? error : EPROTO);
        else if ((result = descriptor(c, r)) == 0 && (result = read_sample(c, r, 1)) == 0 &&
                 (result = descriptor(c, r)) == 0) {
            r->post_order = ++c->order; r->admitted = 1;
        }
    }
    *out = *r;
    return result;
}
int mw_poll(struct mw_context *c) {
    if (!c) return -EINVAL;
    if (c->error || c->closed) return -(c->error ? c->error : EBADF);
    if (descriptor(c, NULL)) return -c->error;
    /* One event at a time bounds stack use; empty poll is only pending. */
    struct kevent raw = {0}; const struct timespec zero = {0};
    errno = 0;
    int count = c->io.events(c->io.user, c->fd, NULL, 0, &raw, 1, &zero), error = errno;
    if (count == 0) return 0;
    if (count != 1) return reject_event(c, &raw, count, error, MW_EVENT, count < 0 ? error : EPROTO);
    uint64_t token = (uintptr_t)raw.udata;
    struct mw_receipt *r = NULL;
    for (size_t i = 0; i < c->count; ++i)
        if (c->receipts[i].token.sequence == token) r = &c->receipts[i];
    if (!r) return reject_event(c, &raw, count, error, MW_TOKEN, EPROTO);
    const uint32_t required = EV_EOF | EV_ONESHOT, allowed = required | EV_CLEAR;
    if (!r->admitted || r->state != MW_PENDING || raw.ident != (uintptr_t)r->expected.pid ||
        raw.filter != EVFILT_PROC || raw.fflags != NOTE_EXIT || raw.data != 0 ||
        (raw.flags & required) != required || (raw.flags & ~allowed))
        return reject_event(c, &raw, count, error, MW_EVENT, EPROTO);
    if (descriptor(c, NULL)) return reject_event(c, &raw, count, error, MW_DESCRIPTOR, c->error);
    r->terminal = event(&raw); r->terminal_order = ++c->order;
    r->state = MW_TERMINAL;
    return 1;
}
int mw_lookup(struct mw_context *c, struct mw_token token, struct mw_receipt *out) {
    if (!c) return -EINVAL;
    if (!out) return poison(c, NULL, MW_TOKEN, EINVAL);
    if (token.context != c->serial || !token.sequence)
        return poison(c, NULL, MW_TOKEN, EPROTO);
    for (size_t i = 0; i < c->count; ++i) {
        if (c->receipts[i].token.sequence == token.sequence) {
            *out = c->receipts[i]; return 0;
        }
    }
    return poison(c, NULL, MW_TOKEN, EPROTO);
}
int mw_snapshot(struct mw_context *c, struct mw_receipt *out, size_t capacity, size_t *count) {
    if (!c) return -EINVAL;
    if (!out || !count || capacity < c->count) return poison(c, NULL, MW_BOUND, EINVAL);
    memcpy(out, c->receipts, c->count * sizeof(*out)); *count = c->count;
    return 0;
}
int mw_error(const struct mw_context *c) { return c ? c->error : EINVAL; }
int mw_rejections(const struct mw_context *c, struct mw_rejection *out, size_t capacity, size_t *count) {
    if (!c || !out || !count || capacity < c->rejected_count) return -EINVAL;
    if (c->rejected_count) *out = c->rejection;
    *count = c->rejected_count; return 0;
}
int mw_close(struct mw_context *c) {
    if (!c) return -EINVAL;
    if (c->closed) return -(c->error ? c->error : EBADF);
    c->closed = 1;
    for (size_t i = 0; i < c->count; ++i)
        if (c->receipts[i].state == MW_PENDING)
            poison(c, &c->receipts[i], MW_TEARDOWN, EINPROGRESS);
    /* A reused/lost descriptor is not ours to close. A failed check cannot be
     * retried to manufacture ownership; retain the failure and leave it alone. */
    if (c->fd >= 0 && !c->queue_lost && descriptor(c, NULL) == 0) {
        errno = 0;
        int result = c->io.close(c->io.user, c->fd), error = errno;
        if (result != 0) poison(c, NULL, MW_TEARDOWN, result < 0 ? error : EPROTO);
    }
    return -c->error;
}
int mw_destroy(struct mw_context *c) {
    if (!c || !c->closed) return -EINVAL;
    free(c->receipts); free(c); return 0;
}
