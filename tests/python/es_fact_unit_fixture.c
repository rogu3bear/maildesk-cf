/* Synthetic C vectors only. No ES client, OS reader, PID query or producer.
 * Tokens are opaque constructed bytes, never real host audit tokens. */
#include "native_es_fact_copy.h"
#include <bsm/libbsm.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static unsigned checks, vectors;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr, "FAIL %s:%u: %s\n", __func__, __LINE__, #expr); return 1; \
} } while (0)

static uint32_t read32(const uint8_t *p) {
    uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) v = (v << 8) | p[i];
    return v;
}
static uint64_t read64(const uint8_t *p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
static int zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i]) return 0;
    return 1;
}
static audit_token_t token(unsigned char value) {
    audit_token_t result;
    memset(&result, value, sizeof(result));
    return result;
}
static es_process_t process(unsigned char value, audit_token_t parent) {
    es_process_t p = {0};
    p.audit_token = token(value); p.parent_audit_token = parent;
    p.start_time.tv_sec = 100 + value; p.start_time.tv_usec = value;
    p.ppid = audit_token_to_pid(parent); p.original_ppid = 27;
    p.group_id = 300; p.session_id = 400;
    return p;
}
static struct mf_process observer_fields(const es_process_t *p) {
    struct mf_process v = {.pid = audit_token_to_pid(p->audit_token),
        .pidversion = audit_token_to_pidversion(p->audit_token),
        .birth_seconds = p->start_time.tv_sec, .birth_microseconds = p->start_time.tv_usec,
        .ppid = p->ppid, .original_ppid = p->original_ppid, .pgid = p->group_id,
        .session = p->session_id, .parent_pid = audit_token_to_pid(p->parent_audit_token),
        .parent_pidversion = audit_token_to_pidversion(p->parent_audit_token),
        .euid = audit_token_to_euid(p->audit_token), .egid = audit_token_to_egid(p->audit_token)};
    memcpy(v.audit, &p->audit_token, 32); memcpy(v.parent_audit, &p->parent_audit_token, 32);
    return v;
}
static struct mf_origin origin(void) {
    es_process_t p = process(1, token(0));
    struct mf_origin v = {.observer_epoch = 7, .observer = observer_fields(&p)};
    memset(v.operation, 0xa1, 32); memset(v.backend, 0xb2, 32);
    return v;
}
static es_message_t message(es_process_t *p, es_event_type_t event) {
    es_message_t m = {.version = MF_MESSAGE_PROFILE, .process = p,
        .action_type = ES_ACTION_TYPE_NOTIFY, .event_type = event,
        .global_seq_num = UINT64_C(0x1122334455667788), .seq_num = UINT64_C(0x8877665544332211)};
    return m;
}
static int call(const es_message_t *m, const struct mf_origin *o, uint32_t expected,
                uint8_t *frame, struct mf_rejection *rejected) {
    uint8_t guarded[16 + MF_FRAME_BYTES + 16];
    memset(guarded, 0xa5, sizeof(guarded)); ++vectors;
    uint32_t result = mf_copy_message(m, o, guarded + 16, MF_FRAME_BYTES, rejected);
    CHECK(result == expected);
    for (size_t i = 0; i < 16; ++i) {
        CHECK(guarded[i] == 0xa5); CHECK(guarded[16+MF_FRAME_BYTES+i] == 0xa5);
    }
    if (expected == MF_COPIED) CHECK(zero((const uint8_t *)rejected, sizeof(*rejected)));
    else { CHECK(rejected->error == expected); CHECK(zero(guarded+16, MF_FRAME_BYTES)); }
    memcpy(frame, guarded+16, MF_FRAME_BYTES);
    return 0;
}
static int process_bytes(const uint8_t *p, const es_process_t *expected) {
    CHECK((int32_t)read32(p) == audit_token_to_pid(expected->audit_token));
    CHECK((int32_t)read32(p+4) == audit_token_to_pidversion(expected->audit_token));
    CHECK(memcmp(p+8, &expected->audit_token, 32) == 0);
    CHECK(memcmp(p+40, &expected->parent_audit_token, 32) == 0);
    CHECK(read64(p+72) == (uint64_t)expected->start_time.tv_sec);
    CHECK(read32(p+80) == (uint32_t)expected->start_time.tv_usec);
    CHECK(read32(p+84) == (uint32_t)expected->ppid);
    CHECK(read32(p+88) == (uint32_t)expected->original_ppid);
    CHECK(read32(p+92) == (uint32_t)expected->group_id);
    CHECK(read32(p+96) == (uint32_t)expected->session_id);
    CHECK((int32_t)read32(p+100) == audit_token_to_pid(expected->parent_audit_token));
    CHECK((int32_t)read32(p+104) == audit_token_to_pidversion(expected->parent_audit_token));
    CHECK(read32(p+108) == audit_token_to_euid(expected->audit_token));
    CHECK(read32(p+112) == audit_token_to_egid(expected->audit_token));
    return 0;
}
static int fork_vector(void) {
    struct mf_origin o = origin(); struct mf_rejection r; uint8_t out[MF_FRAME_BYTES];
    es_process_t actor = process(2, token(1)), child = process(3, actor.audit_token);
    es_message_t m = message(&actor, ES_EVENT_TYPE_NOTIFY_FORK); m.event.fork.child = &child;
    CHECK(call(&m, &o, MF_COPIED, out, &r) == 0);
    CHECK(memcmp(out, "MDESF001", 8) == 0); CHECK(read32(out+8) == MF_ABI);
    CHECK(read32(out+12) == MF_FORK); CHECK(read32(out+16) == 5); CHECK(read32(out+20) == 0);
    CHECK(read64(out+24) == m.global_seq_num); CHECK(read64(out+32) == m.seq_num);
    CHECK(memcmp(out+40, o.operation, 32) == 0); CHECK(memcmp(out+72, o.backend, 32) == 0);
    CHECK(read64(out+104) == o.observer_epoch);
    es_process_t observer = process(1, token(0));
    CHECK(process_bytes(out+112, &observer) == 0);
    CHECK(process_bytes(out+228, &actor) == 0); CHECK(process_bytes(out+344, &child) == 0);
    CHECK(zero(out+460, 56));
    /* Missing/mismatched parent fields are copied as unresolved data, not
     * converted to an invented parent birth or admission result. */
    child.parent_audit_token = token(0); child.ppid = 0;
    CHECK(call(&m, &o, MF_COPIED, out, &r) == 0);
    CHECK(zero(out+344+40, 32)); CHECK(read32(out+344+100) == 0); CHECK(read32(out+20) == 0);
    return 0;
}
static int exec_vector(void) {
    struct mf_origin o = origin(); struct mf_rejection r; uint8_t out[MF_FRAME_BYTES];
    es_process_t actor = process(2, token(1)), target = actor; int found = 0;
    /* Construct opaque bytes by bounded mutation and ask public accessors to
     * classify them. No hard-coded token slot layout is parsed or assumed. */
    for (size_t i = 0; i < sizeof(audit_token_t); ++i) {
        audit_token_t candidate = actor.audit_token; ((uint8_t *)&candidate)[i] ^= 0x80;
        if (audit_token_to_pid(candidate) == audit_token_to_pid(actor.audit_token) &&
            audit_token_to_pidversion(candidate) < 0) { target.audit_token = candidate; found = 1; break; }
    }
    CHECK(found);
    es_message_t m = message(&actor, ES_EVENT_TYPE_NOTIFY_EXEC); m.event.exec.target = &target;
    CHECK(call(&m, &o, MF_COPIED, out, &r) == 0);
    CHECK(read32(out+12) == MF_EXEC); CHECK(process_bytes(out+228, &actor) == 0);
    CHECK(process_bytes(out+344, &target) == 0); CHECK((int32_t)read32(out+348) < 0);
    target = actor; CHECK(call(&m, &o, MF_BAD_EXEC_PAIR, out, &r) == 0);
    target = actor; target.start_time.tv_sec += 1;
    CHECK(call(&m, &o, MF_BAD_EXEC_PAIR, out, &r) == 0);
    target = process(3, actor.parent_audit_token);
    CHECK(call(&m, &o, MF_BAD_EXEC_PAIR, out, &r) == 0);
    m.event.exec.target = NULL; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0);
    return 0;
}
static int wait_vectors(void) {
    const int good[] = {0, 255 << 8, 9, 9 | 0x80};
    const int bad[] = {0x7f, 0x117f, 0x137f, 0xffff, 0x80, 0x109, 32, -1, INT32_MAX};
    struct mf_origin o = origin(); struct mf_rejection r; uint8_t out[MF_FRAME_BYTES];
    es_process_t p = process(2, token(1)); es_message_t m = message(&p, ES_EVENT_TYPE_NOTIFY_EXIT);
    for (size_t i = 0; i < sizeof(good)/sizeof(*good); ++i) {
        m.event.exit.stat = good[i]; CHECK(call(&m, &o, MF_COPIED, out, &r) == 0);
        CHECK(read32(out+12) == MF_EXIT); CHECK((int32_t)read32(out+508) == good[i]);
        CHECK(zero(out+344, 164)); CHECK(read32(out+512) == 0);
    }
    for (size_t i = 0; i < sizeof(bad)/sizeof(*bad); ++i) {
        m.event.exit.stat = bad[i]; CHECK(call(&m, &o, MF_BAD_WAIT_STATUS, out, &r) == 0);
        CHECK(r.wait_status_present == 1); CHECK(r.raw_wait_status == bad[i]);
    }
    return 0;
}
static int file_vectors(void) {
    struct mf_origin o = origin(); struct mf_rejection r; uint8_t out[MF_FRAME_BYTES];
    es_process_t p = process(2, token(1)); es_file_t file = {0};
    file.stat.st_dev = -2; file.stat.st_ino = UINT64_C(0x123456789abcdef);
    file.stat.st_ctimespec.tv_sec = 123; file.stat.st_ctimespec.tv_nsec = 456;
    file.stat.st_mode = S_IFREG | 0600; file.stat.st_nlink = 1;
    es_message_t m = message(&p, ES_EVENT_TYPE_NOTIFY_CLOSE); m.event.close.target = &file;
    for (int flag = 0; flag < 2; ++flag) {
        file.path_truncated = flag; m.event.close.modified = flag;
        CHECK(call(&m, &o, MF_COPIED, out, &r) == 0);
        CHECK(read64(out+460) == UINT32_MAX-1); CHECK(read64(out+468) == file.stat.st_ino);
        CHECK(read64(out+476) == 123); CHECK(read64(out+484) == 456);
        CHECK(read32(out+492) == (S_IFREG | 0600)); CHECK(read32(out+496) == 1);
        CHECK(read32(out+500) == (uint32_t)flag); CHECK(read32(out+504) == (uint32_t)flag);
        CHECK(zero(out+344, 116)); CHECK(zero(out+508, 8));
    }
    file.stat.st_ctimespec.tv_nsec = 1000000000;
    CHECK(call(&m, &o, MF_BAD_FILE, out, &r) == 0);
    file.stat.st_ctimespec.tv_nsec = -1; CHECK(call(&m, &o, MF_BAD_FILE, out, &r) == 0);
    file.stat.st_ctimespec.tv_nsec = 0; file.stat.st_ino = 0;
    CHECK(call(&m, &o, MF_BAD_FILE, out, &r) == 0);
    file.stat.st_ino = 1; file.stat.st_nlink = 0;
    CHECK(call(&m, &o, MF_BAD_FILE, out, &r) == 0);
    m.event.close.target = NULL; CHECK(call(&m, &o, MF_BAD_FILE, out, &r) == 0);
    return 0;
}
static int refusal_vectors(void) {
    struct mf_origin o = origin(), changed; struct mf_rejection r; uint8_t out[MF_FRAME_BYTES];
    es_process_t p = process(2, token(1)), child = process(3, p.audit_token);
    es_message_t m = message(&p, ES_EVENT_TYPE_NOTIFY_FORK); m.event.fork.child = &child;
    const uint32_t versions[] = {0, 4, 6, UINT32_MAX};
    for (size_t i = 0; i < sizeof(versions)/sizeof(*versions); ++i) {
        m.version = versions[i]; CHECK(call(&m, &o, MF_UNSUPPORTED_VERSION, out, &r) == 0);
        CHECK(r.message_version == versions[i]);
    }
    m.version = 5; m.action_type = ES_ACTION_TYPE_AUTH;
    CHECK(call(&m, &o, MF_UNSUPPORTED_EVENT, out, &r) == 0);
    m.action_type = ES_ACTION_TYPE_NOTIFY; m.event_type = ES_EVENT_TYPE_LAST;
    CHECK(call(&m, &o, MF_UNSUPPORTED_EVENT, out, &r) == 0);
    m.event_type = ES_EVENT_TYPE_NOTIFY_FORK;
    changed = o; memset(changed.operation, 0, 32); CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    changed = o; memset(changed.backend, 0, 32); CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    changed = o; changed.observer_epoch = 0; CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    changed = o; changed.observer.pid++; CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    changed = o; changed.observer.euid++; CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    changed = o; changed.observer.parent_pid++; CHECK(call(&m, &changed, MF_BAD_ARGUMENT, out, &r) == 0);
    es_process_t saved = p;
    p.start_time.tv_sec = 0; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    p.start_time.tv_usec = 1000000; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    p.original_ppid = -1; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    p.group_id = 0; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    p.session_id = 0; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    p.audit_token = token(0); CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); p = saved;
    m.process = NULL; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0); m.process = &p;
    m.event.fork.child = NULL; CHECK(call(&m, &o, MF_BAD_PROCESS, out, &r) == 0);
    CHECK(call(NULL, &o, MF_BAD_ARGUMENT, out, &r) == 0);
    CHECK(call(&m, NULL, MF_BAD_ARGUMENT, out, &r) == 0);
    memset(out, 0xa5, sizeof(out)); ++vectors;
    CHECK(mf_copy_message(&m, &o, out, MF_FRAME_BYTES-1, &r) == MF_BAD_ARGUMENT);
    for (size_t i = 0; i < sizeof(out); ++i) CHECK(out[i] == 0xa5);
    ++vectors; CHECK(mf_copy_message(&m, &o, out, MF_FRAME_BYTES, NULL) == MF_BAD_ARGUMENT);
    CHECK(zero(out, sizeof(out)));
    ++vectors; CHECK(mf_copy_message(&m, &o, NULL, MF_FRAME_BYTES, &r) == MF_BAD_ARGUMENT);
    return 0;
}
int main(void) {
    if (fork_vector() || exec_vector() || wait_vectors() || file_vectors() || refusal_vectors()) return 1;
    printf("{\"schema\":\"maildesk-es-fact-synthetic-c/v1\",\"vectors\":%u,"
           "\"checks\":%u,\"failures\":0,\"synthetic_only\":true}\n", vectors, checks);
    return 0;
}
