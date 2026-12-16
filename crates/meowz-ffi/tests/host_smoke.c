#define _POSIX_C_SOURCE 200809L
#include "meowz_ffi.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static meowz_bytes bytes(const char *text) {
    return (meowz_bytes){(const uint8_t *)text, strlen(text)};
}

static int delayed_provider(uint16_t *port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);
    struct timeval timeout = {10, 0};
    assert(setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    struct sockaddr_in endpoint = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    assert(bind(sock, (struct sockaddr *)&endpoint, sizeof(endpoint)) == 0);
    socklen_t size = sizeof(endpoint);
    assert(getsockname(sock, (struct sockaddr *)&endpoint, &size) == 0);
    *port = ntohs(endpoint.sin_port);
    assert(listen(sock, 4) == 0);
    return sock;
}

static void finish_provider(int listener) {
    int sock = accept(listener, NULL, NULL);
    assert(sock >= 0);
    char request[4096];
    assert(read(sock, request, sizeof(request)) > 0);
    static const char content[] = "proxies: [{name: late-provider-node, type: direct}]\n";
    char response[512];
    int length = snprintf(response, sizeof(response),
        "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        sizeof(content) - 1, content);
    assert(length > 0 && (size_t)length < sizeof(response));
    assert(write(sock, response, (size_t)length) == length);
    close(sock);
    close(listener);
}

static int controller_socket(uint16_t port) {
    struct sockaddr_in address = {0};
    struct timeval timeout = {5, 0};
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);
    assert(setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(sock, (struct sockaddr *)&address, sizeof(address)) == 0);
    return sock;
}

static void check_response_code(int sock, unsigned expected_code) {
    char response[512];
    ssize_t size = read(sock, response, sizeof(response) - 1);
    assert(size > 0);
    response[size] = '\0';
    unsigned code = 0;
    assert(sscanf(response, "HTTP/1.1 %u", &code) == 1);
    assert(code == expected_code);
}

static void controller_request(int sock, const char *token, unsigned expected_code, int websocket) {
    char request[512];
    const char *headers = websocket ?
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" : "";
    int n = snprintf(request, sizeof(request), "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n%s\r\n",
                     websocket ? "/logs" : "/version", token, headers);
    assert(n > 0 && n < (int)sizeof(request));
    assert(write(sock, request, (size_t)n) == n);
    check_response_code(sock, expected_code);
}

static void check_controller(uint16_t port, const char *token, unsigned expected_code) {
    int sock = controller_socket(port);
    controller_request(sock, token, expected_code, 0);
    close(sock);
}

static void controller_append_rule(uint16_t port, const char *token, const char *domain) {
    char body[128];
    int body_len = snprintf(body, sizeof(body), "{\"rule\":\"DOMAIN,%s,DIRECT\"}", domain);
    assert(body_len > 0 && body_len < (int)sizeof(body));
    char request[512];
    int length = snprintf(request, sizeof(request),
        "POST /rules/append HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
        "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
        token, body_len, body);
    assert(length > 0 && length < (int)sizeof(request));
    int sock = controller_socket(port);
    assert(write(sock, request, (size_t)length) == length);
    check_response_code(sock, 204);
    close(sock);
}

static void check_controller_closed(int sock) {
    char response[512];
    ssize_t size;
    do {
        size = read(sock, response, sizeof(response));
    } while (size > 0);
    assert(size == 0 || (size < 0 && errno == ECONNRESET));
    close(sock);
}

static int32_t connection_owner(
    void *context, uint32_t protocol, const meowz_endpoint *source,
    const meowz_endpoint *destination, meowz_connection_owner_v1 *result,
    uint8_t *text, size_t capacity) {
    static const char package[] = "dev.meowz.owner";
    assert(protocol == 17);
    assert(source->family == 4 && source->port == 53000);
    assert(memcmp(source->address, (uint8_t[]){172, 19, 0, 1}, 4) == 0);
    assert(destination->family == 4 && destination->port == 53);
    assert(memcmp(destination->address, (uint8_t[]){203, 0, 113, 53}, 4) == 0);
    assert(result->uid == UINT32_MAX && result->name_len == 0 && result->path_len == 0);
    assert(capacity >= sizeof(package) - 1);
    result->uid = 10042;
    result->name_len = sizeof(package) - 1;
    memcpy(text, package, result->name_len);
    atomic_fetch_add((atomic_uint *)context, 1);
    return 1;
}

#define DNS_QUERY_LENGTH 55

static void dns_query(uint8_t request[DNS_QUERY_LENGTH], uint8_t last_octet, int route_through_owner) {
    static const uint8_t question[] = {
        0xc0, 0xde, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        4, 'm', 'e', 'o', 'w', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
    };
    static const uint8_t header[] = {
        0x45, 0, 0, DNS_QUERY_LENGTH, 0, 0, 0, 0, 64, 17, 0, 0,
        172, 19, 0, 1, 172, 19, 0, 2,
        0xcf, 0x08, 0, 53, 0, 8 + sizeof(question), 0, 0,
    };
    memcpy(request, header, sizeof(header));
    request[19] = last_octet;
    if (route_through_owner) {
        memcpy(request + 16, (uint8_t[]){203, 0, 113, 53}, 4);
    }
    uint32_t checksum = 0;
    for (size_t i = 0; i < 20; i += 2) {
        checksum += (uint32_t)request[i] << 8 | request[i + 1];
    }
    while (checksum >> 16) {
        checksum = (checksum & 0xffffu) + (checksum >> 16);
    }
    checksum = ~checksum & 0xffffu;
    request[10] = (uint8_t)(checksum >> 8);
    request[11] = (uint8_t)checksum;
    memcpy(request + 28, question, sizeof(question));
    assert(28 + sizeof(question) == DNS_QUERY_LENGTH);
}

static void check_dns(int fd, uint8_t last_octet, int route_through_owner) {
    uint8_t request[DNS_QUERY_LENGTH];
    dns_query(request, last_octet, route_through_owner);
    struct timeval timeout = {5, 0};
    assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    assert(send(fd, request, sizeof(request), 0) == (ssize_t)sizeof(request));
    uint8_t reply[512];
    ssize_t length = recv(fd, reply, sizeof(reply), 0);
    assert(length > 40 && (reply[0] >> 4) == 4 && reply[9] == 17);
    size_t dns = (size_t)(reply[0] & 15) * 4u + 8u;
    assert(dns + 12u <= (size_t)length);
    assert(reply[dns] == 0xc0 && reply[dns + 1] == 0xde);
    assert((reply[dns + 2] & 0x80u) != 0 && reply[dns + 7] >= 1);
}

static void queue_dns(meowz_attachment *attachment, uint8_t qtype) {
    uint8_t packet[DNS_QUERY_LENGTH];
    dns_query(packet, 2, 0);
    packet[DNS_QUERY_LENGTH - 3] = qtype;
    meowz_packet_view_v1 view = {packet, sizeof(packet)};
    size_t accepted = 0;
    assert(meowz_packets_submit(attachment, &view, 1, &accepted) == MEOWZ_OK && accepted == 1);
    for (int i = 0; i < 500; i++) {
        uint32_t ready = 0;
        assert(meowz_packets_arm(attachment, MEOWZ_PACKETS_READABLE, &ready) == MEOWZ_OK);
        if (ready) {
            return;
        }
        const struct timespec tick = {0, 10000000};
        assert(nanosleep(&tick, NULL) == 0);
    }
    assert(!"DNS reply was not queued");
}

static void check_queued_dns_isolation(meowz_engine *engine, const meowz_attachment_config *tun) {
    meowz_attachment *attachment = NULL;
    assert(meowz_attachment_from_packets(engine, tun, &attachment) == MEOWZ_OK);
    assert(meowz_attachment_wait_ready(attachment, 15000) == MEOWZ_OK);
    uint8_t packet[512];
    meowz_packet_buffer_v1 buffer = {packet, sizeof(packet), 0};
    size_t written = 0;
    queue_dns(attachment, 1);
    assert(meowz_engine_network_changed(engine, 3) == MEOWZ_OK);
    assert(meowz_packets_drain(attachment, &buffer, 1, &written) == MEOWZ_OK && written == 0);
    queue_dns(attachment, 1);
    uint64_t revision = 0;
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK);
    assert(meowz_engine_replace_dns(engine, revision, bytes("enable: false"), &revision) == MEOWZ_OK);
    assert(meowz_packets_drain(attachment, &buffer, 1, &written) == MEOWZ_OK && written == 0);
    queue_dns(attachment, 1);
    assert(meowz_packets_drain(attachment, &buffer, 1, &written) == MEOWZ_OK && written == 1);
    assert(buffer.len > 40 && (packet[31] & 15) == 2 && packet[35] == 0);
    queue_dns(attachment, 16);
    assert(meowz_packets_drain(attachment, &buffer, 1, &written) == MEOWZ_OK && written == 1);
    assert(buffer.len > 60 && (packet[31] & 15) == 0 && packet[35] == 1);
    assert(memcmp(packet + buffer.len - 10, "system-dns", 10) == 0);
    assert(meowz_engine_replace_dns(engine, revision,
        bytes("enable: true\nenhanced-mode: redir-host\nnameserver: [127.0.0.1:9]"), &revision) == MEOWZ_OK);
    assert(meowz_attachment_request_stop(attachment) == MEOWZ_OK);
    assert(meowz_attachment_wait_stopped(attachment, 15000) == MEOWZ_OK);
    assert(meowz_attachment_destroy(attachment) == MEOWZ_OK);
}

static int32_t raw_dns(void *context, uint64_t id, uint64_t generation,
                       meowz_bytes query, meowz_dns_wire_request *request) {
    (void)context;
    assert(id >= 1 && generation == 3 && query.len == 27);
    if (query.data[24] != 16) {
        return 0;
    }
    uint8_t answer[50];
    memcpy(answer, query.data, query.len);
    answer[2] |= 0x80;
    answer[7] = 1;
    static const uint8_t record[] = {
        0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 11,
        10, 's', 'y', 's', 't', 'e', 'm', '-', 'd', 'n', 's',
    };
    memcpy(answer + query.len, record, sizeof(record));
    assert(meowz_dns_wire_complete(request, 0, (meowz_bytes){answer, sizeof(answer)}) == MEOWZ_OK);
    meowz_dns_wire_request_release(request);
    return 1;
}

static int32_t persist_dns(void *context) {
    int *attempts = context;
    return ++*attempts > 1;
}

struct persistence_overlap {
    meowz_engine *engine;
    meowz_attachment *attachment;
    meowz_dns_candidate *candidate;
    atomic_bool in_callback;
    atomic_bool release;
    atomic_bool stop_returned;
    atomic_bool waits_returned;
};

static int wait_flag(const atomic_bool *flag) {
    const struct timespec interval = {0, 1000000};
    for (int i = 0; i < 3000; i++) {
        if (atomic_load(flag)) return 1;
        nanosleep(&interval, NULL);
    }
    return 0;
}

static int32_t hold_persistence(void *context) {
    struct persistence_overlap *overlap = context;
    atomic_store(&overlap->in_callback, 1);
    while (!atomic_load(&overlap->release)) {
        const struct timespec interval = {0, 1000000};
        nanosleep(&interval, NULL);
    }
    return 0;
}

static void *commit_with_held_persistence(void *context) {
    struct persistence_overlap *overlap = context;
    uint64_t revision = 0;
    assert(meowz_engine_commit_dns(overlap->engine, overlap->candidate, hold_persistence,
        overlap, &revision) == MEOWZ_FAILED);
    return NULL;
}

static void *stop_while_persisting(void *context) {
    struct persistence_overlap *overlap = context;
    uint64_t policy = 0;
    assert(meowz_attachment_get_policy_revision(overlap->attachment, &policy) == MEOWZ_OK);
    assert(policy == 2);
    assert(meowz_attachment_request_stop(overlap->attachment) == MEOWZ_OK);
    atomic_store(&overlap->stop_returned, 1);
    return NULL;
}

static void *wait_while_persisting(void *context) {
    struct persistence_overlap *overlap = context;
    for (uint32_t budget = 0; budget <= 1; ++budget) {
        assert(meowz_attachment_wait_stopped(overlap->attachment, budget) == MEOWZ_TIMEOUT);
        assert(meowz_engine_wait_stopped(overlap->engine, budget) == MEOWZ_TIMEOUT);
        assert(meowz_engine_wait_ready(overlap->engine, budget) == MEOWZ_TIMEOUT);
    }
    atomic_store(&overlap->waits_returned, 1);
    return NULL;
}

static void request_stop_during_persistence(meowz_engine *engine, meowz_attachment *attachment) {
    struct persistence_overlap overlap = {.engine = engine, .attachment = attachment};
    uint64_t revision = 0;
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK);
    assert(meowz_engine_prepare_dns(engine, revision,
        bytes("enable: true\nenhanced-mode: redir-host\nnameserver: [127.0.0.1:9]"),
        &overlap.candidate, NULL, 0, NULL) == MEOWZ_OK);
    pthread_t writer, stopper, waiter;
    assert(pthread_create(&writer, NULL, commit_with_held_persistence, &overlap) == 0);
    assert(wait_flag(&overlap.in_callback));
    assert(pthread_create(&stopper, NULL, stop_while_persisting, &overlap) == 0);
    int returned_before_persistence = wait_flag(&overlap.stop_returned);
    assert(pthread_create(&waiter, NULL, wait_while_persisting, &overlap) == 0);
    int waits_before_persistence = wait_flag(&overlap.waits_returned);
    atomic_store(&overlap.release, 1);
    assert(pthread_join(writer, NULL) == 0);
    assert(pthread_join(stopper, NULL) == 0);
    assert(pthread_join(waiter, NULL) == 0);
    assert(returned_before_persistence);
    assert(waits_before_persistence);
    meowz_dns_candidate_release(overlap.candidate);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    assert(meowz_abi_version() == (1u << 16));
    assert(meowz_capabilities() & MEOWZ_CAP_CONNECTION_OWNER);
    assert(meowz_capabilities() & MEOWZ_CAP_CONFIG_DIAGNOSTICS);
    assert(meowz_capabilities() & MEOWZ_CAP_DASHBOARD_CONTROLLER);
    assert(meowz_capabilities() & MEOWZ_CAP_DNS_VALIDATION);
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s/rules.yaml", argv[1]);
    assert(length > 0 && (size_t)length < sizeof(path));
    FILE *file = fopen(path, "w");
    assert(file);
    assert(fputs("payload: ['DOMAIN,fixture.test']\n", file) >= 0);
    assert(fclose(file) == 0);
    atomic_uint owner_calls = 0;
    const char *token = "safe_contract_test_token_aaaaa999999";
    const char *dashboard_token = "old-secret";
    const uint32_t strict_dns = MEOWZ_DNS_REQUIRE_FALLBACK_GEOIP | MEOWZ_DNS_REQUIRE_PROXY_CAPABILITIES;
    const char *strict_geoip =
        "enable: true\nnameserver: [127.0.0.1:9]\nfallback: [127.0.0.1:9]\nfallback-filter: {geoip: true}";
    const char *missing_country =
        "dns: {enable: true, nameserver: ['127.0.0.1:9'], fallback: ['127.0.0.1:9'], fallback-filter: {geoip: true}}\n";
    char diagnostic[2048];
    size_t required = 0;
    uint16_t provider_port = 0;
    int provider = delayed_provider(&provider_port);
    char yaml[2048];
    int yaml_length = snprintf(yaml, sizeof(yaml),
        "mode: rule\ntcp-concurrent: false\nunified-delay: true\n"
        "proxies:\n  - {name: owner-dns, type: dns}\n"
        "  - {name: tcp-only, type: http, server: 127.0.0.1, port: 9}\n"
        "rules:\n  - AND,((UID,10042),(PROCESS-NAME,dev.meowz.owner)),owner-dns\n"
        "  - MATCH,REJECT\nhosts:\n  meow.test: 192.0.2.5\ndns:\n  enable: true\n  nameserver:\n    - 127.0.0.1:9\n"
        "logbook: {enable: true}\ntraffic-ledger: {enable: true}\n"
        "rule-providers:\n  local: {type: file, path: rules.yaml, behavior: classical}\n"
        "proxy-providers:\n  late: {type: http, url: 'http://127.0.0.1:%u/provider', path: late.yaml}\n",
        provider_port);
    assert(yaml_length > 0 && (size_t)yaml_length < sizeof(yaml));
    meowz_engine_config config = {
        .struct_size = sizeof(config),
        .flags = MEOWZ_ENGINE_CONTROLLER,
        .yaml = bytes(yaml),
        .data_dir = bytes(argv[1]),
        .credential = bytes(token),
        .context = &owner_calls,
    };
    meowz_engine *engine = NULL;
    assert(meowz_config_validate_ex(bytes(missing_country), bytes(""), MEOWZ_CONFIG_STRUCTURE_ONLY,
        NULL, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(meowz_config_validate_ex(bytes(missing_country), config.data_dir, strict_dns,
        NULL, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_GEOIP_UNAVAILABLE);
    assert(strstr(diagnostic, "verified GeoIP database required") != NULL);
    const char *inherited_proxy =
        "dns: {enable: true, nameserver: ['127.0.0.1:9'], "
        "fallback: ['tcp://127.0.0.1:9#DIRECT'], fallback-filter: {geoip: false}}";
    assert(meowz_config_validate_ex(bytes(inherited_proxy), config.data_dir, strict_dns,
        NULL, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_PROXY_UNAVAILABLE);
    assert(meowz_config_validate_ex(bytes(inherited_proxy), config.data_dir,
        MEOWZ_DNS_REQUIRE_PRIMARY_PROXY_CAPABILITIES, NULL,
        diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    meowz_fallback_geoip *snapshot = NULL;
    assert(meowz_fallback_geoip_create(bytes("invalid MMDB"), &snapshot, NULL, 0, NULL)
        == MEOWZ_DNS_GEOIP_UNAVAILABLE && snapshot == NULL);
    meowz_engine_config strict_config = config;
    strict_config.yaml = bytes(missing_country);
    assert(meowz_engine_create(&strict_config, &engine) == MEOWZ_OK);
    assert(meowz_engine_set_dns_validation(engine, strict_dns, NULL) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 15000) == MEOWZ_DNS_GEOIP_UNAVAILABLE);
    assert(meowz_engine_error(engine, diagnostic, sizeof(diagnostic), NULL) == MEOWZ_OK);
    assert(strstr(diagnostic, "verified GeoIP database required") != NULL);
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);
    engine = NULL;
    assert(meowz_engine_create(&config, &engine) == MEOWZ_OK);
    assert(meowz_engine_set_dns_validation(engine, strict_dns, NULL) == MEOWZ_OK);
    assert(meowz_engine_set_dashboard_controller(engine, 0, bytes(token)) == MEOWZ_INVALID);
    assert(meowz_engine_set_dashboard_controller(engine, 0, bytes("")) == MEOWZ_INVALID);
    assert(meowz_engine_set_dashboard_controller(engine, 0, bytes(dashboard_token)) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 0) == MEOWZ_TIMEOUT);
    assert(meowz_capabilities() & MEOWZ_CAP_HISTORY);
    assert(meowz_capabilities() & MEOWZ_CAP_NETWORK_EVENTS);
    assert(meowz_engine_record_network_change(engine, 0, 0, bytes("Too early"), bytes("")) == MEOWZ_BUSY);
    assert(meowz_engine_set_traffic_context(engine, 0, bytes("Wi-Fi"), 28800, 0, 0) == MEOWZ_OK);
    assert(meowz_engine_set_connection_owner_lookup(engine, connection_owner) == MEOWZ_OK);
    assert(meowz_engine_set_raw_dns(engine, raw_dns, NULL) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_OK);
    assert(meowz_engine_set_connection_owner_lookup(engine, NULL) == MEOWZ_BUSY);
    meowz_status readiness = meowz_engine_wait_ready(engine, 15000);
    if (readiness != MEOWZ_OK) {
        char diagnostic[1024];
        assert(meowz_engine_error(engine, diagnostic, sizeof(diagnostic), NULL) == MEOWZ_OK);
        fprintf(stderr, "engine readiness failed (%d): %s\n", readiness, diagnostic);
    }
    assert(readiness == MEOWZ_OK);
    uint16_t port = 0;
    uint16_t dashboard_port = 0;
    assert(meowz_engine_get_controller_port(engine, &port) == MEOWZ_OK && port != 0);
    assert(meowz_engine_get_dashboard_controller_port(engine, &dashboard_port) == MEOWZ_OK);
    assert(dashboard_port != 0 && dashboard_port != port);
    check_controller(port, token, 200);
    check_controller(port, dashboard_token, 401);
    check_controller(dashboard_port, dashboard_token, 200);
    check_controller(dashboard_port, token, 401);
    int internal_http = controller_socket(port);
    int dashboard_logs = controller_socket(dashboard_port);
    controller_request(internal_http, token, 200, 0);
    controller_request(dashboard_logs, dashboard_token, 101, 1);
    assert(meowz_engine_get_provider_states(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "\"local\":\"ready\"") != NULL);
    assert(strstr(diagnostic, "\"late\":\"pending\"") != NULL);
    finish_provider(provider);
    for (int i = 0; i < 500; i++) {
        assert(meowz_engine_get_provider_states(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
        if (strstr(diagnostic, "\"late\":\"ready\"") != NULL) {
            break;
        }
        const struct timespec tick = {0, 10000000};
        assert(nanosleep(&tick, NULL) == 0);
    }
    assert(strstr(diagnostic, "\"late\":\"ready\"") != NULL);
    char probe_request[512];
    int request_length = snprintf(probe_request, sizeof(probe_request),
        "{\"kind\":\"http-get\",\"proxy\":\"DIRECT\",\"timeout_ms\":5000,"
        "\"url\":\"http://127.0.0.1:%u/version\"}", port);
    assert(request_length > 0 && (size_t)request_length < sizeof(probe_request));
    meowz_probe *probe = NULL;
    assert(meowz_engine_probe_start(engine, bytes(probe_request), &probe) == MEOWZ_OK);
    assert(meowz_probe_wait(probe, 6000, NULL, 0, &required) == MEOWZ_BUFFER_TOO_SMALL);
    assert(required <= sizeof(diagnostic));
    assert(meowz_probe_wait(probe, 0, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "\"status\":401") != NULL);
    meowz_probe_release(probe);
    assert(meowz_config_validate(config.yaml, config.data_dir, diagnostic,
                                 sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(required == 1 && diagnostic[0] == '\0');
    assert(meowz_config_validate(bytes("mode: ["), config.data_dir, diagnostic,
                                 sizeof(diagnostic), &required) == MEOWZ_INVALID);
    assert(required > 1 && diagnostic[0] != '\0');
    const char *invalid_dns =
        "dns:\n  enable: true\n  nameserver: ['https://192.0.2.1/dns-query?h3=secret-query-value']\n";
    assert(meowz_config_validate(bytes(invalid_dns), config.data_dir, diagnostic,
                                 sizeof(diagnostic), &required) == MEOWZ_INVALID);
    assert(strstr(diagnostic, "nameserver entry 1") != NULL);
    assert(strstr(diagnostic, "secret-query-value") == NULL && strstr(diagnostic, "dns-query") == NULL);
    assert(meowz_engine_error(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(required == 1);
    check_controller(port, token, 200);
    uint64_t revision = 0;
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    assert(meowz_engine_replace_dns(engine, revision, bytes("enhanced-mode: invalid"), &revision) == MEOWZ_INVALID);
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    meowz_dns_candidate *candidate = NULL;
    assert(meowz_engine_prepare_dns(engine, revision, bytes(strict_geoip),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_GEOIP_UNAVAILABLE);
    assert(candidate == NULL && strstr(diagnostic, "verified GeoIP database required") != NULL);
    assert(meowz_engine_prepare_dns_ex(engine, revision, bytes(strict_geoip), 0,
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_GEOIP_UNAVAILABLE);
    assert(candidate == NULL);
    const char *inherited_dns =
        "enable: true\nnameserver: ['127.0.0.1:9']\n"
        "fallback: ['tcp://127.0.0.1:9#DIRECT']\nfallback-filter: {geoip: false}";
    assert(meowz_engine_prepare_dns(engine, revision, bytes(inherited_dns),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_PROXY_UNAVAILABLE);
    assert(meowz_engine_prepare_dns_ex(engine, revision, bytes(inherited_dns),
        MEOWZ_DNS_REQUIRE_PRIMARY_PROXY_CAPABILITIES,
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    meowz_dns_candidate_release(candidate);
    candidate = NULL;
    assert(meowz_engine_prepare_dns(engine, revision, bytes("enable: true\nnameserver: ['tcp://127.0.0.1:9#missing']"),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_PROXY_UNAVAILABLE);
    assert(candidate == NULL);
    assert(meowz_engine_prepare_dns(engine, revision, bytes("enable: true\nnameserver: ['udp://127.0.0.1:9#tcp-only']"),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_DNS_PROXY_UDP_UNSUPPORTED);
    assert(candidate == NULL);
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    assert(meowz_engine_prepare_dns(engine, revision,
        bytes("enable: true\nnameserver: ['https://192.0.2.1/private-path?token=raw-token']\n"
              "fallback: ['192.0.2.2']\nfallback-filter: {geoip: false}\n"
              "direct-nameserver: ['192.0.2.3']\nproxy-server-nameserver: ['192.0.2.4']\n"
              "default-nameserver: ['192.0.2.5']"),
        &candidate, NULL, 0, NULL) == MEOWZ_OK);
    assert(meowz_dns_candidate_get_details(candidate, NULL, 0, &required) == MEOWZ_BUFFER_TOO_SMALL);
    assert(meowz_dns_candidate_get_details(candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "https://192.0.2.1:443") && strstr(diagnostic, "192.0.2.5:53"));
    assert(!strstr(diagnostic, "raw-token") && !strstr(diagnostic, "private-path"));
    meowz_dns_candidate_release(candidate);
    assert(meowz_engine_prepare_dns(engine, revision, bytes("enhanced-mode: foo"),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_INVALID);
    assert(candidate == NULL && strstr(diagnostic, "enhanced-mode") != NULL);
    assert(meowz_engine_prepare_dns(engine, revision,
        bytes("enable: true\nnameserver: ['https://192.0.2.1/dns-query?h3=secret-query-value']"),
        &candidate, diagnostic, sizeof(diagnostic), &required) == MEOWZ_INVALID);
    assert(candidate == NULL && strstr(diagnostic, "invalid nameserver parameters") != NULL);
    assert(strstr(diagnostic, "secret-query-value") == NULL);
    assert(meowz_engine_prepare_dns(engine, revision,
        bytes("enable: true\nenhanced-mode: redir-host\nnameserver: [127.0.0.1:9]"),
        &candidate, NULL, 0, NULL) == MEOWZ_OK);
    int persist_attempts = 0;
    assert(meowz_engine_commit_dns(engine, candidate, persist_dns, &persist_attempts, &revision) == MEOWZ_FAILED);
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    assert(meowz_engine_commit_dns(engine, candidate, persist_dns, &persist_attempts, &revision) == MEOWZ_OK);
    assert(revision == 2);
    assert(meowz_engine_commit_dns(engine, candidate, persist_dns, &persist_attempts, &revision) == MEOWZ_EXPIRED);
    assert(persist_attempts == 2);
    meowz_dns_candidate_release(candidate);
    assert(meowz_engine_get_dns_state(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "\"mode\":\"redir-host\"") != NULL);
    assert(strstr(diagnostic, "127.0.0.1") == NULL);
    assert(meowz_engine_get_dns_details(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "udp://127.0.0.1:9") != NULL);
    assert(meowz_engine_replace_dns(engine, 1, bytes("enable: false"), &revision) == MEOWZ_EXPIRED);
    assert(meowz_engine_prepare_dns_ex(engine, revision, bytes(inherited_dns),
        MEOWZ_DNS_REQUIRE_PRIMARY_PROXY_CAPABILITIES, &candidate, NULL, 0, NULL) == MEOWZ_OK);
    assert(meowz_engine_commit_dns(engine, candidate, NULL, NULL, &revision) == MEOWZ_OK && revision == 3);
    meowz_dns_candidate_release(candidate);
    controller_append_rule(port, token, "app.example.test");
    controller_append_rule(dashboard_port, dashboard_token, "dashboard.example.test");
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 3);
    assert(meowz_engine_get_dns_details(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(strstr(diagnostic, "\"fallback\":[{") != NULL);
    assert(strstr(diagnostic, "\"egress\":\"namedProxy\"") != NULL);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert(meowz_engine_network_changed(engine, 1) == MEOWZ_EXPIRED);
    uint64_t generation = 0;
    assert(meowz_engine_get_network_generation(engine, &generation) == MEOWZ_OK && generation == 2);
    assert(meowz_engine_set_traffic_context(engine, 1, bytes("Cellular"), 28800, 0, 0) == MEOWZ_EXPIRED);
    assert(meowz_engine_set_traffic_context(engine, 2, bytes("Cellular"), 28800, 0, 0) == MEOWZ_OK);
    assert(meowz_engine_record_network_change(engine, 1, 0, bytes("Stale change"), bytes("")) == MEOWZ_EXPIRED);
    assert(meowz_engine_record_network_change(engine, 2, 0, bytes("Invalid fields"), bytes("[]")) == MEOWZ_INVALID);
    assert(meowz_engine_record_network_change(engine, 2, 1, bytes("Switched to cellular"),
        bytes("{\"active_network_info\":\"MOBILE CONNECTED\",\"device_idle\":false}")) == MEOWZ_OK);

    meowz_attachment_config tun = {
        .struct_size = sizeof(tun),
        .ipv4 = bytes("172.19.0.1/30"),
        .mtu = 1500,
        .dns_stub_ipv4 = {172, 19, 0, 2},
    };
    meowz_attachment *attachment = NULL;
    check_queued_dns_isolation(engine, &tun);
    for (int i = 0; i < 2; i++) {
        int pair[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
        assert(meowz_attachment_from_fd(engine, pair[0], &tun, &attachment) == MEOWZ_OK);
        assert(meowz_attachment_wait_ready(attachment, 15000) == MEOWZ_OK);
        check_dns(pair[1], 2, 0);
        check_dns(pair[1], 53, 1);
        check_dns(pair[1], 53, 1);
        assert(atomic_load(&owner_calls) == (unsigned)(i + 1));
        assert(meowz_attachment_get_policy_revision(attachment, &revision) == MEOWZ_OK && revision == 1);
        meowz_attachment_config patch = tun;
        patch.mtu = 1400;
        assert(meowz_attachment_apply_policy(attachment, revision, &patch, &revision) == MEOWZ_REQUIRES_REATTACH);
        patch = tun;
        patch.flags = MEOWZ_ATTACHMENT_DNS_HIJACK;
        assert(meowz_attachment_apply_policy(attachment, revision, &patch, &revision) == MEOWZ_OK);
        assert(revision == 2);
        assert(meowz_attachment_apply_policy(attachment, 1, &tun, &revision) == MEOWZ_EXPIRED);
        check_dns(pair[1], 53, 0);
        assert(meowz_attachment_destroy(attachment) == MEOWZ_BUSY);
        if (i == 0) {
            request_stop_during_persistence(engine, attachment);
        } else {
            assert(meowz_engine_request_stop(engine) == MEOWZ_OK);
        }
        assert(meowz_attachment_wait_stopped(attachment, 15000) == MEOWZ_OK);
        assert(fcntl(pair[0], F_GETFD) >= 0);
        if (i == 0) {
            check_controller(port, token, 200);
        } else {
            assert(meowz_engine_wait_stopped(engine, 15000) == MEOWZ_OK);
            assert(meowz_engine_destroy(engine) == MEOWZ_BUSY);
        }
        assert(meowz_attachment_destroy(attachment) == MEOWZ_OK);
        close(pair[0]);
        close(pair[1]);
    }
    assert(meowz_engine_record_network_change(engine, 2, 0, bytes("Stopped"), bytes("")) == MEOWZ_CLOSED);
    check_controller_closed(internal_http);
    check_controller_closed(dashboard_logs);
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);
    char history[8192];
    assert(meowz_history_read_events(config.data_dir, bytes(""), NULL, 0, &required) == MEOWZ_BUFFER_TOO_SMALL);
    assert(required > 32 && required <= sizeof(history));
    assert(meowz_history_read_events(config.data_dir, bytes(""), history, sizeof(history), &required) == MEOWZ_OK);
    assert(strstr(history, "embedded configuration") != NULL);
    assert(meowz_history_read_events(config.data_dir, bytes("{\"kind\":\"network.change\"}"),
                                    history, sizeof(history), &required) == MEOWZ_OK);
    assert(strstr(history, "Switched to cellular") != NULL && strstr(history, "MOBILE CONNECTED") != NULL);
    assert(strstr(history, "Stale change") == NULL);
    assert(meowz_history_read_traffic(config.data_dir, bytes("{\"by\":\"interface\"}"),
                                      history, sizeof(history), &required) == MEOWZ_OK);
    assert(strstr(history, "\"by\":\"interface\"") != NULL);
    return 0;
}
