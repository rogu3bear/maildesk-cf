/* Compile-only SDK/interface fixture. No main, no constructor, no client. */
#include "native_es_fact_copy.h"
_Static_assert(MF_FRAME_BYTES == 516, "Wire profile size");
_Static_assert(MF_PROCESS_BYTES == 116, "Process wire size, not C struct size");
_Static_assert(sizeof(((es_process_t *)0)->audit_token) == 32, "Opaque token size");
_Static_assert(sizeof(((es_message_t *)0)->global_seq_num) == 8, "Global counter width");
_Static_assert(sizeof(((es_process_t *)0)->start_time.tv_sec) == 8, "Birth width");
/* Type-check actual SDK message injection without executing the emitter. */
uint32_t mf_compile_fixture(const es_process_t *actor, const es_process_t *target,
                            const struct mf_origin *origin, uint8_t *out) {
    es_message_t message = {.version = MF_MESSAGE_PROFILE,
        .process = (es_process_t *)actor, .action_type = ES_ACTION_TYPE_NOTIFY,
        .event_type = ES_EVENT_TYPE_NOTIFY_EXEC, .seq_num = 20, .global_seq_num = 100};
    message.event.exec.target = (es_process_t *)target;
    struct mf_rejection rejected;
    return mf_copy_message(&message, origin, out, MF_FRAME_BYTES, &rejected);
}
