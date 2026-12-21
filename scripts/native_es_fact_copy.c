/* Dormant SDK copier: copies borrowed message memory; never creates a client. */
#include "native_es_fact_copy.h"
#include <bsm/libbsm.h>
#include <string.h>
#include <sys/stat.h>

_Static_assert(sizeof(audit_token_t) == 32, "Requalify changed opaque token size");
_Static_assert(sizeof(int) == 4, "SDK wait/pidversion int width required");

uint32_t mf_genesis_status(void) { return MF_UNSUPPORTED_GENESIS; }

static void u32(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (24 - 8*i));
}
static void u64(uint8_t *p, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(value >> (56 - 8*i));
}
static int nonzero(const uint8_t *p) {
    uint8_t value = 0;
    for (size_t i = 0; i < 32; ++i) value |= p[i];
    return value != 0;
}
static int process_valid(const struct mf_process *p) {
    audit_token_t token, parent;
    memcpy(&token, p->audit, sizeof(token));
    memcpy(&parent, p->parent_audit, sizeof(parent));
    return p->pid > 0 && p->birth_seconds > 0 &&
        p->birth_microseconds >= 0 && p->birth_microseconds < 1000000 &&
        p->ppid >= 0 && p->original_ppid >= 0 && p->pgid > 0 && p->session > 0 &&
        p->parent_pid >= 0 && p->pid == audit_token_to_pid(token) &&
        p->pidversion == audit_token_to_pidversion(token) &&
        p->euid == audit_token_to_euid(token) && p->egid == audit_token_to_egid(token) &&
        p->parent_pid == audit_token_to_pid(parent) &&
        p->parent_pidversion == audit_token_to_pidversion(parent);
}
static int copy_process(const es_process_t *p, struct mf_process *out) {
    if (!p) return 0;
    *out = (struct mf_process){.pid = audit_token_to_pid(p->audit_token),
        .pidversion = audit_token_to_pidversion(p->audit_token),
        .birth_seconds = p->start_time.tv_sec, .birth_microseconds = p->start_time.tv_usec,
        .ppid = p->ppid, .original_ppid = p->original_ppid, .pgid = p->group_id,
        .session = p->session_id, .parent_pid = audit_token_to_pid(p->parent_audit_token),
        .parent_pidversion = audit_token_to_pidversion(p->parent_audit_token),
        .euid = audit_token_to_euid(p->audit_token), .egid = audit_token_to_egid(p->audit_token)};
    memcpy(out->audit, &p->audit_token, 32);
    memcpy(out->parent_audit, &p->parent_audit_token, 32);
    return process_valid(out);
}
static void write_process(uint8_t *out, const struct mf_process *p) {
    u32(out, (uint32_t)p->pid); u32(out+4, (uint32_t)p->pidversion);
    memcpy(out+8, p->audit, 32); memcpy(out+40, p->parent_audit, 32);
    u64(out+72, (uint64_t)p->birth_seconds);
    u32(out+80, (uint32_t)p->birth_microseconds);
    u32(out+84, (uint32_t)p->ppid); u32(out+88, (uint32_t)p->original_ppid);
    u32(out+92, (uint32_t)p->pgid); u32(out+96, (uint32_t)p->session);
    u32(out+100, (uint32_t)p->parent_pid); u32(out+104, (uint32_t)p->parent_pidversion);
    u32(out+108, p->euid); u32(out+112, p->egid);
}
static int same_birth(const struct mf_process *a, const struct mf_process *b) {
    return a->pid == b->pid && a->birth_seconds == b->birth_seconds &&
        a->birth_microseconds == b->birth_microseconds;
}
static int terminal_wait(int value) {
    /* Same conservative terminal subset as the accepted pure model, not all
     * possible native encodings. Unsupported formats remain a hard failure. */
    if (value < 0 || value > 0xffff) return 0;
    unsigned signal = (unsigned)value & 0x7f;
    return (signal == 0 && (value & 0xff) == 0) ||
        (signal > 0 && signal < 32 && (value >> 8) == 0);
}

uint32_t mf_copy_message(const es_message_t *m, const struct mf_origin *origin,
                         uint8_t *out, size_t capacity, struct mf_rejection *rejected) {
    if (rejected) memset(rejected, 0, sizeof(*rejected));
    if (out && capacity == MF_FRAME_BYTES) memset(out, 0, capacity);
    uint32_t error = MF_BAD_ARGUMENT, kind = 0;
    struct mf_process actor, related;
    const es_file_t *file = NULL;
    if (!m || !origin || !out || capacity != MF_FRAME_BYTES || !rejected) goto fail;
    rejected->message_version = m->version;
    if (m->version != MF_MESSAGE_PROFILE) { error = MF_UNSUPPORTED_VERSION; goto fail; }
    rejected->event_type = m->event_type; rejected->action_type = m->action_type;
    if (!nonzero(origin->operation) || !nonzero(origin->backend) ||
        !origin->observer_epoch || !process_valid(&origin->observer)) goto fail;
    if (m->action_type != ES_ACTION_TYPE_NOTIFY) { error = MF_UNSUPPORTED_EVENT; goto fail; }
    switch (m->event_type) {
        case ES_EVENT_TYPE_NOTIFY_FORK: kind = MF_FORK; break;
        case ES_EVENT_TYPE_NOTIFY_EXEC: kind = MF_EXEC; break;
        case ES_EVENT_TYPE_NOTIFY_EXIT: kind = MF_EXIT; break;
        case ES_EVENT_TYPE_NOTIFY_CLOSE: kind = MF_CLOSE; break;
        default: error = MF_UNSUPPORTED_EVENT; goto fail;
    }
    error = MF_BAD_PROCESS;
    if (!copy_process(m->process, &actor)) goto fail;
    if (kind == MF_FORK && !copy_process(m->event.fork.child, &related)) goto fail;
    if (kind == MF_EXEC) {
        if (!copy_process(m->event.exec.target, &related)) goto fail;
        if (!same_birth(&actor, &related) || actor.pidversion == related.pidversion ||
            memcmp(actor.audit, related.audit, 32) == 0) { error = MF_BAD_EXEC_PAIR; goto fail; }
    }
    if (kind == MF_EXIT) {
        rejected->wait_status_present = 1; rejected->raw_wait_status = m->event.exit.stat;
        if (!terminal_wait(m->event.exit.stat)) { error = MF_BAD_WAIT_STATUS; goto fail; }
    }
    if (kind == MF_CLOSE) {
        file = m->event.close.target;
        if (!file || !file->stat.st_ino || !file->stat.st_nlink ||
            file->stat.st_ctimespec.tv_sec < 0 || file->stat.st_ctimespec.tv_nsec < 0 ||
            file->stat.st_ctimespec.tv_nsec >= 1000000000) { error = MF_BAD_FILE; goto fail; }
    }
    memcpy(out, "MDESF001", 8); u32(out+8, MF_ABI); u32(out+12, kind);
    u32(out+16, m->version); /* proof_flags at20 remains0. */
    u64(out+24, m->global_seq_num); u64(out+32, m->seq_num);
    memcpy(out+40, origin->operation, 32); memcpy(out+72, origin->backend, 32);
    u64(out+104, origin->observer_epoch);
    write_process(out+112, &origin->observer); write_process(out+228, &actor);
    if (kind == MF_FORK || kind == MF_EXEC) write_process(out+344, &related);
    if (file) {
        u64(out+460, (uint32_t)file->stat.st_dev); u64(out+468, file->stat.st_ino);
        u64(out+476, (uint64_t)file->stat.st_ctimespec.tv_sec);
        u64(out+484, (uint64_t)file->stat.st_ctimespec.tv_nsec);
        u32(out+492, file->stat.st_mode); u32(out+496, file->stat.st_nlink);
        u32(out+500, file->path_truncated ? 1 : 0); u32(out+504, m->event.close.modified ? 1 : 0);
    }
    if (kind == MF_EXIT) u32(out+508, (uint32_t)m->event.exit.stat);
    /* reserved at512 remains0. No readiness or genesis bit can be asserted. */
    memset(rejected, 0, sizeof(*rejected));
    return MF_COPIED;
fail:
    if (rejected) rejected->error = error;
    return error;
}
