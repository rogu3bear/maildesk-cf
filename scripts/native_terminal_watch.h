/* Dormant, injected individual-exit prototype. Not a settlement ABI. */
#ifndef MAILDESK_TERMINAL_WATCH_H
#define MAILDESK_TERMINAL_WATCH_H
#include <stddef.h>
#include <stdint.h>
#include <sys/event.h>
#include <sys/sysctl.h>

#define MW_ABI 2
#define MW_LIMIT 16384
#define MW_DIGEST 32
/* Sticky failure prevents another IO poll: retain its one rejected output. */
#define MW_REJECT_LIMIT 1
enum mw_state { MW_PENDING = 1, MW_TERMINAL = 2, MW_UNKNOWN = 3 };
enum mw_stage {
    MW_OPEN = 1, MW_DESCRIPTOR, MW_EXPECTED, MW_PRE, MW_ARM, MW_POST,
    MW_EVENT, MW_BOUND, MW_TOKEN, MW_TEARDOWN
};
struct mw_token { uint64_t context, sequence; };
struct mw_sample {
    int64_t seconds, microseconds;
    int32_t pid, ppid, pgid;
    uint32_t uid, status, flags;
};
struct mw_event {
    uint64_t ident, token;
    int64_t data;
    int32_t filter;
    uint32_t flags, fflags;
};
struct mw_receipt {
    struct mw_token token;
    uint8_t operation[MW_DIGEST], backend[MW_DIGEST];
    struct mw_sample expected, pre, post;
    struct mw_event arm, terminal;
    uint64_t order, arm_order, post_order, terminal_order;
    uint64_t pre_bytes, post_bytes;
    uint32_t state, stage;
    int32_t error, native_errno, native_result;
    uint32_t admitted;
};
struct mw_rejection {
    uint64_t context, order;
    uint8_t operation[MW_DIGEST], backend[MW_DIGEST];
    struct mw_event raw;
    int32_t native_result, native_errno;
    uint32_t stage;
    int32_t error;
};
/* No OS adapter is supplied. The fixture owns every operation below.
 * describe() returns a backend-owned, stable queue-lifetime identity, not a
 * claimed kernel generation ID. A future OS adapter must qualify that contract.
 * Calls are serialized; the queue handle must never be exposed to producers. */
struct mw_io {
    void *user;
    int (*open)(void *);
    int (*describe)(void *, int, uint64_t *, int *);
    int (*read)(void *, int, struct kinfo_proc *, size_t *);
    int (*events)(void *, int, const struct kevent *, int,
                  struct kevent *, int, const struct timespec *);
    int (*close)(void *, int);
};
struct mw_context;
uint32_t mw_version(void);
size_t mw_receipt_size(void);
size_t mw_sample_size(void);
size_t mw_rejection_size(void);
size_t mw_rejection_limit(void);
size_t mw_kernel_size(void);
uint32_t mw_exit_flag(void);
struct mw_context *mw_create(const struct mw_io *, const uint8_t *, const uint8_t *,
                             uint32_t, size_t, int *);
int mw_register(struct mw_context *, const struct mw_sample *, struct mw_receipt *);
int mw_poll(struct mw_context *);
int mw_lookup(struct mw_context *, struct mw_token, struct mw_receipt *);
int mw_snapshot(struct mw_context *, struct mw_receipt *, size_t, size_t *);
int mw_error(const struct mw_context *);
/* Pure retained-state read; valid after sticky failure and after close. */
int mw_rejections(const struct mw_context *, struct mw_rejection *, size_t, size_t *);
/* Close retains receipts; destroy only releases context memory after close. */
int mw_close(struct mw_context *);
int mw_destroy(struct mw_context *);
#endif
