#ifndef MEOWZ_ZEROTIER_H
#define MEOWZ_ZEROTIER_H

#include "meowz_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct meowz_zerotier_node meowz_zerotier_node;

/* Write all UTF-8 package names for the flow's UID, separated and terminated
 * by NUL. Return zero if unknown or if the entire list does not fit. */
typedef size_t (*meowz_owner_packages)(void *context, uint32_t protocol,
                                      const meowz_endpoint *source,
                                      const meowz_endpoint *destination,
                                      uint8_t *output, size_t capacity);
/* One IP packet for the host's protected direct path. Copy before returning.
 * Perform direct I/O asynchronously and enforce the platform VPN policy. */
typedef void (*meowz_direct_packet)(void *context, uint64_t epoch, meowz_bytes packet);

typedef struct {
    uint32_t struct_size;
    meowz_bytes json;
    meowz_bytes data_dir; /* Private node directory, with state/ and status.json. */
    void *context;
    meowz_protect_fd protect;
    meowz_owner_packages owner_packages;
} meowz_zerotier_config_v1;

enum {
    MEOWZ_ZEROTIER_AUTHORIZED = 1,
    MEOWZ_ZEROTIER_FORWARDING_ENABLED = 2,
    MEOWZ_ZEROTIER_ATTACHED = 4,
    MEOWZ_ZEROTIER_FORWARDING_ACTIVE = 8,
    MEOWZ_ZEROTIER_FAILED = 16,
    MEOWZ_ZEROTIER_PROXY_ENABLED = 32
};

typedef struct {
    uint64_t revision;
    uint64_t network_id;
    uint64_t network_generation;
    uint64_t applied_network_generation;
    uint32_t flags;
} meowz_zerotier_status_v1;

typedef struct {
    uint32_t struct_size;
    /* Waits for local SDK startup. The node stays joined across attachments.
     * Keep callbacks valid through destroy. Callbacks return promptly and must
     * not call back into this table. Serialize destroy with all node calls. */
    meowz_status (*create)(const meowz_zerotier_config_v1 *, meowz_zerotier_node **);
    /* Uses the generic attachment lifecycle. Stop and acknowledge the old
     * attachment before handing the host's fd to another TUN reader. */
    meowz_status (*attach_fd)(const meowz_zerotier_node *, const meowz_engine *,
                              int32_t fd, const meowz_attachment_config *, meowz_attachment **);
    meowz_status (*get_status)(const meowz_zerotier_node *, meowz_zerotier_status_v1 *);
    /* Atomically applies any supplied fields: forwarding, routes, app_mode
     * ("all", "allow", "exclude"), packages, allow_fallback, meow_forwarding,
     * clash_app_mode, clash_packages and allow_direct. A route list
     * replaces the effective overlay allowlist. [] withdraws all such routes.
     * Set route_mode to "managed" without routes to use the network's
     * current managed routes, or "explicit" with a route list.
     * allow_system_dns opts into the direct callback for Overlay DNS stub
     * traffic from known owners excluded by both filters. It also requires
     * allow_direct and leaves all other Overlay fallback rules in force.
     * On success, old packets and replies are retired. Proxy flows reopen
     * on the same TUN, and the engine and node retain their state.
     * An outdated expected_revision returns MEOWZ_EXPIRED. */
    meowz_status (*update)(const meowz_zerotier_node *, uint64_t expected_revision,
                           meowz_bytes json, uint64_t *applied_revision);
    /* Notify after the host selects a new network for protected sockets.
     * Delivery is asynchronous. get_status exposes the applied generation. */
    meowz_status (*network_changed)(const meowz_zerotier_node *, uint64_t generation);
    /* Returns MEOWZ_BUSY while attached. Waits for all node callbacks to end. */
    meowz_status (*destroy)(meowz_zerotier_node *);
    /* Check struct_size through the requested field before use. Supply the
     * current physical network's local IPv4 CIDRs as a JSON array. */
    meowz_status (*network_changed_with_routes)(const meowz_zerotier_node *, uint64_t generation,
                                                meowz_bytes local_cidrs_json);
    /* Configure while detached. The callback covers known apps explicitly
     * excluded from MeowZ proxying when allow_direct is true. The host
     * owns sockets, system DNS and VPN lockdown checks. */
    meowz_status (*set_direct_handler)(const meowz_zerotier_node *, meowz_direct_packet);
    /* Copy one IP reply into the TUN queue. A retired epoch returns EXPIRED.
     * Use a host worker and serialize calls against node destruction. */
    meowz_status (*direct_reply)(const meowz_zerotier_node *, uint64_t epoch, meowz_bytes packet);
    /* Check struct_size first. Validates a serialized Moon's structure and
     * public root identities and returns its World ID. The host decides
     * whether to trust and store the import. No node or network I/O needed. */
    meowz_status (*validate_moon)(meowz_bytes encoded, uint64_t *world);
} meowz_zerotier_api_v1_table;

const meowz_zerotier_api_v1_table *meowz_zerotier_api_v1(void);

#ifdef __cplusplus
}
#endif
#endif
