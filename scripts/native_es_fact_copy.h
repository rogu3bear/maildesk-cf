/* Dormant borrowed-message copier. No ES client, enrollment or readiness ABI. */
#ifndef MAILDESK_ES_FACT_COPY_H
#define MAILDESK_ES_FACT_COPY_H
#include <EndpointSecurity/EndpointSecurity.h>
#include <stddef.h>
#include <stdint.h>

#define MF_ABI 1u
#define MF_MESSAGE_PROFILE 5u
#define MF_PROCESS_BYTES 116u
#define MF_FRAME_BYTES 516u
enum mf_kind { MF_FORK = 1, MF_EXEC = 2, MF_EXIT = 3, MF_CLOSE = 4 };
enum mf_error {
    MF_COPIED = 0, MF_BAD_ARGUMENT = 1, MF_UNSUPPORTED_VERSION,
    MF_UNSUPPORTED_EVENT, MF_BAD_PROCESS, MF_BAD_EXEC_PAIR,
    MF_BAD_WAIT_STATUS, MF_BAD_FILE, MF_UNSUPPORTED_GENESIS
};
/* Raw audit tokens stay opaque bytes; derived values use libbsm accessors. */
struct mf_process {
    int32_t pid, pidversion;
    uint8_t audit[32], parent_audit[32];
    int64_t birth_seconds;
    int32_t birth_microseconds, ppid, original_ppid, pgid, session;
    int32_t parent_pid, parent_pidversion;
    uint32_t euid, egid;
};
/* Supplied operation context, not authenticated by the copier. */
struct mf_origin {
    uint8_t operation[32], backend[32];
    uint64_t observer_epoch;
    struct mf_process observer;
};
struct mf_rejection {
    uint32_t error, message_version, event_type, action_type;
    int32_t raw_wait_status;
    uint32_t wait_status_present;
};
/* Always MF_UNSUPPORTED_GENESIS. No census/replay/start function exists. */
uint32_t mf_genesis_status(void);
/* Caller must supply valid borrowed SDK memory during its documented lifetime.
 * This cannot validate arbitrary pointers, obtain facts or retain ES messages.
 * Frame is big endian except opaque token bytes, proof_flags=0, no raw paths.
 * On failure with a valid output/capacity, frame is zeroed; check return first.
 * No errno/kernel cause is invented. Nothing from this ABI authorizes a query. */
uint32_t mf_copy_message(const es_message_t *, const struct mf_origin *,
                         uint8_t *, size_t, struct mf_rejection *);
#endif
