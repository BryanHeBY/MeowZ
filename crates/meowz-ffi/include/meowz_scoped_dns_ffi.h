#ifndef MEOWZ_SCOPED_DNS_FFI_H
#define MEOWZ_SCOPED_DNS_FFI_H

#include "meowz_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional host bridge built with scoped-dns-ffi. Check the version and all
 * five exports before configuring an engine that requires private DNS. */
enum {
    MEOWZ_SCOPED_DNS_ABI_V1 = 1,
    MEOWZ_SCOPED_DNS_UNOWNED_V1 = 0,
    MEOWZ_SCOPED_DNS_REPLY_V1 = 1,
    MEOWZ_SCOPED_DNS_FAILED_V1 = 2,
    MEOWZ_SCOPED_DNS_UNAVAILABLE_V1 = 3,
    MEOWZ_SCOPED_DNS_MAX_PENDING_V1 = 16,
    MEOWZ_SCOPED_DNS_MAX_WIRE_V1 = 65535
};

/* Optional EngineConfig.flags value, exclusive of MEOWZ_ENGINE_CONTROLLER.
 * Requires a scoped DNS host and a live epoch before start. Use the existing
 * credential and controller_port fields and meowz_engine_get_controller_port.
 * The listener serves only GET /scoped-dns/status over IPv4 loopback and
 * requires Authorization: Bearer <credential>. The JSON body is
 * {"available":true} or {"available":false}. Treat MEOWZ_INVALID from
 * engine_create with otherwise valid inputs as an unsupported flag. */
enum { MEOWZ_ENGINE_SCOPED_DNS_STATUS = 2 };

typedef struct meowz_scoped_dns_request_v1 meowz_scoped_dns_request_v1;

/* The callback copies the question before returning. Return 1 to take
 * ownership of the token, or 0 to reject it without touching the token.
 * A start callback must enqueue quickly. Cancel uses the same query ID and
 * scope generation and must stop the SDK work. Workers may finish inline.
 * Neither callback may retain the supplied wire pointer or synchronously
 * wait for engine/attachment shutdown. Context is the original engine
 * context and follows its existing lifetime rules. */
typedef int32_t (*meowz_scoped_dns_start_v1)(void *context, uint64_t id,
    uint64_t scope_generation, meowz_bytes question, meowz_scoped_dns_request_v1 *token);
typedef void (*meowz_scoped_dns_cancel_v1)(void *context, uint64_t id,
    uint64_t scope_generation);

uint32_t meowz_scoped_dns_abi_version(void);

/* Call before engine_start only when the host requires scoped DNS. Both
 * callbacks are required. Missing callbacks return UNSUPPORTED and leave
 * the engine unable to start in that mode. The platform raw DNS override
 * and this authority cannot coexist in one engine. */
meowz_status meowz_engine_set_scoped_dns_v1(const meowz_engine *,
    meowz_scoped_dns_start_v1, meowz_scoped_dns_cancel_v1);

/* The app serializes owner transitions on its current runtime/route actor.
 * Use a strictly increasing scope generation, even when the physical
 * generation did not change. Publish available=1 only when the SDK can
 * prove ownership on the current protected route. Publish available=0 on
 * revocation, or advance the existing physical generation on a network
 * change; old completions become invalid. Start needs an available epoch. */
/* Each scoped attachment owns one epoch. Retiring it closes packet input
 * and stops its stack. A grant while the old attachment is still running
 * retires that attachment and returns REQUIRES_REATTACH without accepting
 * the new generation. Wait for Stopped, then retry the grant and attach.
 * Reused fds have pending input discarded before the new attachment is ready. */
meowz_status meowz_engine_scoped_dns_set_epoch_v1(const meowz_engine *,
    uint64_t scope_generation, uint64_t network_generation, uint32_t available);

/* Only an explicit, current SDK UNOWNED verdict permits ordinary DNS.
 * REPLY requires original wire bytes from the SDK after checking the exact
 * resolver/source, question and live route. NXDOMAIN and NODATA use REPLY.
 * Use FAILED/UNAVAILABLE for missing or unverified bytes, loss of route,
 * denied ownership or SDK failure. Those and UNOWNED use empty bytes.
 * Completion copies the bytes and consumes the result once. Release the
 * accepted token once even after EXPIRED. Completion and release must
 * be serialized by the token owner. */
meowz_status meowz_scoped_dns_complete_v1(const meowz_scoped_dns_request_v1 *,
    int32_t result, meowz_bytes response);
void meowz_scoped_dns_request_release_v1(meowz_scoped_dns_request_v1 *);

#ifdef __cplusplus
}
#endif
#endif
