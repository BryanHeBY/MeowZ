#define _POSIX_C_SOURCE 200809L
#include "meowz_ffi.h"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static meowz_bytes bytes(const char *text) {
    return (meowz_bytes){(const uint8_t *)text, strlen(text)};
}

static void check_controller(uint16_t port, const char *token, unsigned expected_code) {
    char request[256];
    char response[256];
    struct sockaddr_in address = {0};
    struct timeval timeout = {5, 0};
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);
    assert(setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(sock, (struct sockaddr *)&address, sizeof(address)) == 0);
    int n = snprintf(request, sizeof(request), "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", token);
    assert(n > 0 && n < (int)sizeof(request));
    assert(write(sock, request, (size_t)n) == n);
    ssize_t size = read(sock, response, sizeof(response) - 1);
    assert(size > 0);
    response[size] = '\0';
    unsigned code = 0;
    assert(sscanf(response, "HTTP/1.1 %u", &code) == 1);
    assert(code == expected_code);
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

static void check_dns(int fd, uint8_t last_octet, int route_through_owner) {
    static const uint8_t question[] = {
        0xc0, 0xde, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        4, 'm', 'e', 'o', 'w', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
    };
    uint8_t request[28 + sizeof(question)] = {
        0x45, 0, 0, sizeof(request), 0, 0, 0, 0, 64, 17, 0, 0,
        172, 19, 0, 1, 172, 19, 0, 2,
        0xcf, 0x08, 0, 53, 0, 8 + sizeof(question), 0, 0,
    };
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

int main(int argc, char **argv) {
    assert(argc == 2);
    assert(meowz_abi_version() == (1u << 16));
    assert(meowz_capabilities() & MEOWZ_CAP_CONNECTION_OWNER);
    assert(meowz_capabilities() & MEOWZ_CAP_CONFIG_DIAGNOSTICS);
    char path[4096];
    int length = snprintf(path, sizeof(path), "%s/rules.yaml", argv[1]);
    assert(length > 0 && (size_t)length < sizeof(path));
    FILE *file = fopen(path, "w");
    assert(file);
    assert(fputs("payload: ['DOMAIN,fixture.test']\n", file) >= 0);
    assert(fclose(file) == 0);
    atomic_uint owner_calls = 0;
    const char *token = "safe_contract_test_token_aaaaa999999";
    meowz_engine_config config = {
        .struct_size = sizeof(config),
        .flags = MEOWZ_ENGINE_CONTROLLER,
        .yaml = bytes("mode: rule\nproxies:\n  - {name: owner-dns, type: dns}\n"
                      "rules:\n  - AND,((UID,10042),(PROCESS-NAME,dev.meowz.owner)),owner-dns\n"
                      "  - MATCH,REJECT\nhosts:\n  meow.test: 192.0.2.5\ndns:\n  enable: true\n  nameserver:\n    - 127.0.0.1:9\n"
                      "rule-providers:\n  local: {type: file, path: rules.yaml, behavior: classical}\n"),
        .data_dir = bytes(argv[1]),
        .credential = bytes(token),
        .context = &owner_calls,
    };
    meowz_engine *engine = NULL;
    assert(meowz_engine_create(&config, &engine) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 0) == MEOWZ_TIMEOUT);
    assert(meowz_engine_set_connection_owner_lookup(engine, connection_owner) == MEOWZ_OK);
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
    assert(meowz_engine_get_controller_port(engine, &port) == MEOWZ_OK && port != 0);
    check_controller(port, token, 200);
    check_controller(port, "wrong", 401);
    char diagnostic[1024];
    size_t required = 0;
    assert(meowz_config_validate(config.yaml, config.data_dir, diagnostic,
                                 sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(required == 1 && diagnostic[0] == '\0');
    assert(meowz_config_validate(bytes("mode: ["), config.data_dir, diagnostic,
                                 sizeof(diagnostic), &required) == MEOWZ_INVALID);
    assert(required > 1 && diagnostic[0] != '\0');
    assert(meowz_engine_error(engine, diagnostic, sizeof(diagnostic), &required) == MEOWZ_OK);
    assert(required == 1);
    check_controller(port, token, 200);
    uint64_t revision = 0;
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    assert(meowz_engine_replace_dns(engine, revision, bytes("enhanced-mode: invalid"), &revision) == MEOWZ_INVALID);
    assert(meowz_engine_get_dns_revision(engine, &revision) == MEOWZ_OK && revision == 1);
    assert(meowz_engine_replace_dns(engine, revision,
        bytes("enable: true\nenhanced-mode: redir-host\nnameserver: [127.0.0.1:9]"), &revision) == MEOWZ_OK);
    assert(revision == 2);
    assert(meowz_engine_replace_dns(engine, 1, bytes("enable: false"), &revision) == MEOWZ_EXPIRED);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert(meowz_engine_network_changed(engine, 1) == MEOWZ_EXPIRED);
    uint64_t generation = 0;
    assert(meowz_engine_get_network_generation(engine, &generation) == MEOWZ_OK && generation == 2);

    meowz_attachment_config tun = {
        .struct_size = sizeof(tun),
        .ipv4 = bytes("172.19.0.1/30"),
        .mtu = 1500,
        .dns_stub_ipv4 = {172, 19, 0, 2},
    };
    meowz_attachment *attachment = NULL;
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
            assert(meowz_attachment_request_stop(attachment) == MEOWZ_OK);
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
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);
    return 0;
}
