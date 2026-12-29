#ifndef MEOWZ_FFI_H
#define MEOWZ_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int32_t meowz_status;
enum {
    MEOWZ_OK = 0,
    MEOWZ_INVALID = 1,
    MEOWZ_BUSY = 2,
    MEOWZ_TIMEOUT = 3,
    MEOWZ_CLOSED = 4,
    MEOWZ_FAILED = 5,
    MEOWZ_UNSUPPORTED = 6,
    MEOWZ_WOULD_BLOCK = 7,
    MEOWZ_BUFFER_TOO_SMALL = 8,
    MEOWZ_EXPIRED = 9,
    MEOWZ_REQUIRES_REATTACH = 10,
    MEOWZ_DNS_GEOIP_UNAVAILABLE = 11,
    MEOWZ_DNS_PROXY_UNAVAILABLE = 12,
    MEOWZ_DNS_PROXY_UDP_UNSUPPORTED = 13
};

enum {
    MEOWZ_ENGINE_CONTROLLER = 1,
    MEOWZ_ATTACHMENT_DNS_HIJACK = 1,
    MEOWZ_ATTACHMENT_BLOCK_UDP_443 = 2,
    MEOWZ_CAP_FD = 1,
    MEOWZ_CAP_PACKETS = 4,
    MEOWZ_CAP_HOST_DNS = 8,
    MEOWZ_CAP_CONNECTION_OWNER = 16,
    MEOWZ_CAP_CONFIG_DIAGNOSTICS = 32,
    MEOWZ_CAP_ATTACHMENT_UDP_443 = 64,
    MEOWZ_CAP_HISTORY = 128,
    MEOWZ_CAP_DNS_UPDATE = 256,
    MEOWZ_CAP_RAW_DNS = 512,
    MEOWZ_CAP_RUNTIME_PROBES = 1024,
    MEOWZ_CAP_NETWORK_EVENTS = 2048,
    MEOWZ_CAP_DASHBOARD_CONTROLLER = 4096,
    MEOWZ_CAP_DNS_VALIDATION = 8192,
    MEOWZ_PACKETS_READABLE = 1,
    MEOWZ_PACKETS_WRITABLE = 2
};

enum {
    MEOWZ_DNS_REQUIRE_FALLBACK_GEOIP = 1,
    MEOWZ_DNS_REQUIRE_PROXY_CAPABILITIES = 2,
    MEOWZ_CONFIG_STRUCTURE_ONLY = 4,
    MEOWZ_DNS_REQUIRE_PRIMARY_PROXY_CAPABILITIES = 8
};

typedef struct meowz_engine meowz_engine;
typedef struct meowz_attachment meowz_attachment;
typedef struct meowz_dns_request meowz_dns_request;
typedef struct meowz_dns_candidate meowz_dns_candidate;
typedef struct meowz_fallback_geoip meowz_fallback_geoip;
typedef struct meowz_dns_wire_request meowz_dns_wire_request;
typedef struct meowz_probe meowz_probe;

typedef struct {
    const uint8_t *data;
    size_t len;
} meowz_bytes;

typedef struct {
    uint8_t address[16]; /* Network byte order; IPv4 occupies the first 4 bytes. */
    uint16_t port;      /* Host byte order. */
    uint8_t family;     /* 4 or 6. */
    uint8_t reserved;
} meowz_endpoint;

/* Return 1 after excluding this socket from the VPN, 0 on failure. */
typedef int32_t (*meowz_protect_fd)(void *context, int32_t fd);

/* Optional physical-network hostname lookup used when YAML DNS is disabled.
 * Copy hostname before returning. Return 1 to take ownership of request.
 * Cancellation reports request ID and generation. The host may still safely
 * complete and release an expired request after its engine stops. */
typedef int32_t (*meowz_dns_start)(void *context, uint64_t id, uint64_t generation,
                                   meowz_bytes hostname, meowz_dns_request *request);
typedef void (*meowz_dns_cancel)(void *context, uint64_t id, uint64_t generation);

typedef struct {
    uint32_t uid;      /* UINT32_MAX means unknown. UID 0 is valid. */
    uint32_t name_len;
    uint32_t path_len;
} meowz_connection_owner_v1;

/* Original TCP (6) or UDP (17) tuple, before DNS and address rewriting.
 * Return 1 and write optional UTF-8 process name then path in text, using the
 * byte lengths in result and no terminating NUL. All output fields start
 * empty/unknown. Return 0 for a miss. The buffer is valid for this call only. */
typedef int32_t (*meowz_connection_owner_lookup)(
    void *context, uint32_t protocol, const meowz_endpoint *source,
    const meowz_endpoint *destination, meowz_connection_owner_v1 *result,
    uint8_t *text, size_t capacity);

typedef struct {
    uint32_t struct_size;
    uint32_t flags;
    meowz_bytes yaml;
    meowz_bytes data_dir;
    meowz_bytes credential; /* 32–256 base64url characters when enabled. */
    uint16_t controller_port; /* 0 selects an ephemeral loopback port. */
    void *context;
    meowz_protect_fd protect;
    meowz_dns_start dns_start;
    meowz_dns_cancel dns_cancel;
} meowz_engine_config;

typedef void (*meowz_attachment_exit)(void *context, meowz_status status);
typedef void (*meowz_packet_ready)(void *context, uint32_t readiness);

/* These v1 array element layouts are fixed. */
typedef struct {
    const uint8_t *data;
    size_t len;
} meowz_packet_view_v1;

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t len;
} meowz_packet_buffer_v1;

typedef struct {
    uint32_t struct_size;
    uint32_t flags;
    meowz_bytes ipv4; /* IPv4 CIDR assigned by the host. */
    meowz_bytes ipv6; /* IPv6 CIDR, or empty. */
    uint16_t mtu;
    uint8_t dns_stub_ipv4[4]; /* Network byte order. All zero disables the stub. */
    void *context;
    meowz_attachment_exit on_exit;
    meowz_packet_ready on_packets_ready;
} meowz_attachment_config;

/* Use sizeof to initialize struct_size. Input byte slices are borrowed for
 * the call. Handles are owned by the caller. Callbacks may arrive from any
 * worker thread. They must return promptly and must not wait on or destroy
 * a MeowZ handle. Keep context valid until wait_stopped returns a terminal
 * result. Callers must serialize destroy with calls on the same handle. */

/* Optional Android TUN address-plan contract; zero means unavailable. */
uint32_t meowz_tun_address_plan_version(void);
uint32_t meowz_abi_version(void); /* Major in high 16 bits, minor in low 16. */
uint64_t meowz_capabilities(void);
const char *meowz_native_version(void); /* Library-owned and NUL-terminated. */
/* 1 when Android TUN attachments honor valid profile mixed-port settings; otherwise 0. */
uint32_t meowz_android_profile_mixed_version(void);
/* Optional Mixed runtime receipt, independent of attachment readiness.
 * JSON string with the same output contract as attachment_error. */
meowz_status meowz_attachment_mixed_status(const meowz_attachment *, char *buffer,
                                         size_t capacity, size_t *required);

/* Validate without starting an engine or fetching remote providers. Call on a
 * host control thread. The return value describes validation. The optional
 * message is copied only when the buffer fits, including its terminator;
 * required receives the necessary capacity even when no buffer is supplied.
 * Invalid DNS endpoints are reported by position and reason without the
 * endpoint contents. Other diagnostics may still refer to user input. */
meowz_status meowz_config_validate(meowz_bytes yaml, meowz_bytes data_dir,
                                  char *error, size_t capacity, size_t *required);
/* STRUCTURE_ONLY checks YAML and field types without opening data_dir.
 * Otherwise use zero or the same DNS flags as engine_set_dns_validation. */
meowz_status meowz_config_validate_ex(meowz_bytes yaml, meowz_bytes data_dir, uint32_t flags,
                                     const meowz_fallback_geoip *snapshot,
                                     char *error, size_t capacity, size_t *required);
/* Copy and verify a Country MMDB (up to 128 MiB) on a host control thread.
 * The result may be shared across validations and engine restarts. Serialize
 * release against any call borrowing the snapshot. */
meowz_status meowz_fallback_geoip_create(meowz_bytes mmdb, meowz_fallback_geoip **,
                                       char *error, size_t capacity, size_t *required);
void meowz_fallback_geoip_release(meowz_fallback_geoip *);
/* A live handle returns its terminal diagnostic or an empty message. */
meowz_status meowz_engine_error(const meowz_engine *, char *buffer,
                                size_t capacity, size_t *required);
meowz_status meowz_attachment_error(const meowz_attachment *, char *buffer,
                                    size_t capacity, size_t *required);

/* The data directory is process-scoped. One engine can run at a time. */
meowz_status meowz_engine_create(const meowz_engine_config *, meowz_engine **);
/* Set before start. The flags apply to startup and hot DNS candidates.
 * REQUIRE_FALLBACK_GEOIP requires verified local Country data for explicitly
 * enabled GeoIP fallback and retains the verified snapshot for this engine.
 * REQUIRE_PROXY_CAPABILITIES checks all tagged upstreams against real proxy
 * nodes, including UDP support when required. Use REQUIRE_PRIMARY_PROXY_CAPABILITIES
 * instead to check only the primary pool and preserve inherited DNS policy.
 * Null snapshot discovers
 * Country.mmdb in the data directory, or uses the configured MMDB path
 * inside that directory. The engine keeps its own reference to a supplied
 * snapshot. A startup admission failure is reported by wait_ready and
 * wait_stopped as the corresponding MEOWZ_DNS_* status. Zero flags and a
 * null snapshot preserve v1 defaults. */
meowz_status meowz_engine_set_dns_validation(const meowz_engine *, uint32_t flags,
                                             const meowz_fallback_geoip *snapshot);
/* Register after create and before start when MEOWZ_CAP_CONNECTION_OWNER
 * is available. The callback uses the engine's context. NULL clears it
 * before start. It can run on
 * parallel blocking workers. Keep callback state alive through engine stop,
 * including across TUN reattachment. Only new TUN flows use this lookup. */
meowz_status meowz_engine_set_connection_owner_lookup(const meowz_engine *,
                                                     meowz_connection_owner_lookup);
meowz_status meowz_engine_start(const meowz_engine *);
meowz_status meowz_engine_wait_ready(const meowz_engine *, uint32_t timeout_ms);
meowz_status meowz_engine_get_controller_port(const meowz_engine *, uint16_t *port);
/* Configure before start. A second loopback endpoint shares the engine's
 * runtime with the primary controller and has independent authentication.
 * Port 0 selects an ephemeral port. The nonempty dashboard credential
 * accepts up to 256 visible ASCII characters and must differ from the
 * primary controller's credential. Both endpoints retire on engine stop. */
meowz_status meowz_engine_set_dashboard_controller(const meowz_engine *, uint16_t port,
                                                   meowz_bytes credential);
meowz_status meowz_engine_get_dashboard_controller_port(const meowz_engine *, uint16_t *port);
meowz_status meowz_engine_request_stop(const meowz_engine *);
meowz_status meowz_engine_wait_stopped(const meowz_engine *, uint32_t timeout_ms);
meowz_status meowz_engine_destroy(meowz_engine *);
/* Legacy generation-only update for hostname callbacks. A physical network
 * switch uses network_changed after the host selects the new socket binding. */
meowz_status meowz_engine_set_network_generation(const meowz_engine *, uint64_t generation);
meowz_status meowz_engine_network_changed(const meowz_engine *, uint64_t generation);
meowz_status meowz_engine_get_network_generation(const meowz_engine *, uint64_t *applied);
/* Optional accounting context. Set generation 0 before start, or pass the
 * last applied network generation while running. Offsets are seconds east
 * of UTC, next_change is a Unix second or 0 when no change is known. */
meowz_status meowz_engine_set_traffic_context(const meowz_engine *, uint64_t generation,
                                             meowz_bytes network_label, int32_t utc_offset,
                                             int64_t next_change, int32_t next_utc_offset);
/* Queue a network.change history entry for the last applied generation.
 * Pass warning=0 (info) or 1 (warning), a single-line message up to 1024 UTF-8
 * bytes, and empty bytes or a JSON object up to 16 KiB. Supply displayable
 * data. Returns BUSY before ready, CLOSED after stop, EXPIRED for a stale
 * generation, and UNSUPPORTED when the logbook is unavailable or disabled. */
meowz_status meowz_engine_record_network_change(const meowz_engine *, uint64_t generation,
                                               uint32_t warning, meowz_bytes message,
                                               meowz_bytes fields_json);
/* Read the installed history format from an absolute data directory, even
 * after stopping the engine. Use empty query bytes for defaults or a JSON
 * object with the same keys as GET /traffic/ledger and GET /logbook.
 * Traffic query options include sort (bytes, requests, name, lastSeen),
 * order (desc, asc), limit and offset (unsigned 32-bit JSON numbers).
 * Defaults return all groups by descending bytes. The traffic report
 * echoes sort, order, offset and totalRows (before pagination). Row
 * lastSeen is UTC Unix milliseconds or null. Older libraries may reject
 * new keys and omit these fields. Retry with legacy keys in that case.
 * BUFFER_TOO_SMALL reports required NUL-terminated JSON capacity. Reads see
 * the last flushed state. Use the controller for live queries and clearing. */
meowz_status meowz_history_read_traffic(meowz_bytes data_dir, meowz_bytes query_json,
                                       char *buffer, size_t capacity, size_t *required);
meowz_status meowz_history_read_events(meowz_bytes data_dir, meowz_bytes query_json,
                                      char *buffer, size_t capacity, size_t *required);
meowz_status meowz_history_clear_traffic(meowz_bytes data_dir);
/* Revision starts at 1. Call replace_dns on a host control thread. Supply
 * the YAML contents of the dns section, including unchanged pool settings. */
meowz_status meowz_engine_get_dns_revision(const meowz_engine *, uint64_t *revision);
meowz_status meowz_engine_replace_dns(const meowz_engine *, uint64_t expected_revision,
                                     meowz_bytes dns_yaml, uint64_t *applied_revision);
/* Prepare without changing the live resolver. Reattach after a pool-envelope
 * change by stopping the attachment, preparing and committing again, then
 * installing the new capture routes. DNS listener rebinding is unsupported. */
meowz_status meowz_engine_prepare_dns(const meowz_engine *, uint64_t expected_revision,
                                     meowz_bytes dns_yaml, meowz_dns_candidate **,
                                     char *error, size_t capacity, size_t *required);
/* Override only proxy admission for this candidate. Pass 0, REQUIRE_PROXY_CAPABILITIES
 * or REQUIRE_PRIMARY_PROXY_CAPABILITIES. Engine GeoIP requirements remain active. */
meowz_status meowz_engine_prepare_dns_ex(const meowz_engine *, uint64_t expected_revision,
                                        meowz_bytes dns_yaml, uint32_t proxy_flags,
                                        meowz_dns_candidate **, char *error,
                                        size_t capacity, size_t *required);
/* Optional atomic persistence step, called on this thread after validating
 * the candidate's engine, DNS revision and network generation. Return 1
 * to commit. Any other value returns FAILED with the previous DNS intact.
 * The callback must not call MeowZ. Keep the candidate until it is released. */
typedef int32_t (*meowz_dns_persist)(void *context);
meowz_status meowz_engine_commit_dns(const meowz_engine *, const meowz_dns_candidate *,
                                    meowz_dns_persist, void *context, uint64_t *applied_revision);
void meowz_dns_candidate_release(meowz_dns_candidate *);
/* Redacted effective state, with the same buffer contract as history. */
meowz_status meowz_engine_get_dns_state(const meowz_engine *, char *buffer,
                                       size_t capacity, size_t *required);
/* Detailed redacted JSON adds configured/effective primary, fallback, direct,
 * node and bootstrap pools, with endpoint and egress for each entry. Omits
 * request paths, parameters, SNI and proxy names. The candidate's revision is
 * its base revision. A candidate snapshot does not change after prepare. */
meowz_status meowz_engine_get_dns_details(const meowz_engine *, char *buffer,
                                         size_t capacity, size_t *required);
meowz_status meowz_dns_candidate_get_details(const meowz_dns_candidate *, char *buffer,
                                            size_t capacity, size_t *required);
/* Configured provider names and load states (pending, ready, failed). A
 * provider serving its last good payload reports ready during a retry. */
meowz_status meowz_engine_get_provider_states(const meowz_engine *, char *buffer,
                                              size_t capacity, size_t *required);

/* Run one probe with JSON fields kind, timeout_ms (1–30000), optional proxy
 * and provider, and url for http-get. Kinds: http-get, udp-latency, nat,
 * download, upload. Omit proxy to use the current route. wait uses the
 * history buffer contract and returns stable JSON, including code/error
 * on probe failure. A wait timeout leaves the probe running. */
meowz_status meowz_engine_probe_start(const meowz_engine *, meowz_bytes request_json, meowz_probe **);
meowz_status meowz_probe_wait(const meowz_probe *, uint32_t timeout_ms,
                              char *buffer, size_t capacity, size_t *required);
meowz_status meowz_probe_cancel(const meowz_probe *);
void meowz_probe_release(meowz_probe *);

/* A success has result 0 and one or more addresses; report a DNS failure
 * with no address records. Release each accepted token exactly once. */
meowz_status meowz_dns_complete(const meowz_dns_request *, int32_t result,
                                const meowz_endpoint *addresses, size_t count);
void meowz_dns_request_release(meowz_dns_request *);
/* Optional platform DNS for captured packets while core DNS is disabled.
 * Register before engine start. Each callback borrows one unframed DNS
 * query, copies it before returning and takes the request by returning 1.
 * Complete with a matching full response or a failure and no bytes. The
 * token remains safe to complete after TUN stop or network change and
 * reports EXPIRED. Release each accepted token exactly once. Without a
 * raw resolver the configured stub replies SERVFAIL. */
typedef int32_t (*meowz_dns_wire_start)(void *context, uint64_t id, uint64_t generation,
                                        meowz_bytes query, meowz_dns_wire_request *);
meowz_status meowz_engine_set_raw_dns(const meowz_engine *, meowz_dns_wire_start, meowz_dns_cancel);
meowz_status meowz_dns_wire_complete(const meowz_dns_wire_request *, int32_t result, meowz_bytes response);
void meowz_dns_wire_request_release(meowz_dns_wire_request *);

/* The host retains its original TUN fd. MeowZ duplicates it and sets the
 * shared open-file description nonblocking. The fd carries plain IP packets.
 * Only one attachment can forward at a time. Stop and acknowledge the old
 * attachment before attaching a replacement to the same running engine. */
meowz_status meowz_attachment_from_fd(const meowz_engine *, int32_t fd,
                                     const meowz_attachment_config *, meowz_attachment **);
meowz_status meowz_attachment_from_packets(const meowz_engine *, const meowz_attachment_config *,
                                          meowz_attachment **);
meowz_status meowz_attachment_wait_ready(const meowz_attachment *, uint32_t timeout_ms);
meowz_status meowz_attachment_request_stop(const meowz_attachment *);
meowz_status meowz_attachment_wait_stopped(const meowz_attachment *, uint32_t timeout_ms);
meowz_status meowz_attachment_destroy(meowz_attachment *);
/* Revision starts at 1. DNS hijack applies to new TCP flows and UDP DNS
 * queries. BLOCK_UDP_443 drops incoming app datagrams before route matching.
 * A changed address, prefix, MTU or DNS stub returns REQUIRES_REATTACH.
 * Existing callback references stay associated with this attachment. */
meowz_status meowz_attachment_get_policy_revision(const meowz_attachment *, uint64_t *revision);
meowz_status meowz_attachment_apply_policy(const meowz_attachment *, uint64_t expected_revision,
                                          const meowz_attachment_config *, uint64_t *applied_revision);

/* Check and arm atomically. Ready bits are returned immediately. Other
 * requested bits fire one callback when ready; process them and rearm.
 * Submissions copy an ordered prefix, reporting the accepted count even on
 * WOULD_BLOCK. A short output buffer leaves the next packet in the queue
 * and sets its required size in len. Each batch has at most 64 entries. */
meowz_status meowz_packets_arm(const meowz_attachment *, uint32_t interests, uint32_t *ready);
meowz_status meowz_packets_submit(const meowz_attachment *, const meowz_packet_view_v1 *,
                                 size_t count, size_t *accepted);
meowz_status meowz_packets_drain(const meowz_attachment *, meowz_packet_buffer_v1 *,
                                size_t capacity, size_t *written);

#ifdef __cplusplus
}
#endif
#endif
