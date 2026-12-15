#define _POSIX_C_SOURCE 200809L
#include "meowz_scoped_dns_ffi.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Local synthetic DNS replies. A Unix datagram pair drives the actual
 * embedded TUN handler, and the only ordinary upstream is loopback. */
struct fixture {
    atomic_uint starts, cancels;
    _Atomic(meowz_scoped_dns_request_v1 *) held;
};

static const uint8_t private_ip[] = {10, 9, 0, 7};
static const uint8_t ordinary_ip[] = {192, 0, 2, 8};
static const uint8_t local_ip[] = {192, 0, 2, 7};
static const char status_token[] = "scoped_status_local_fixture_token_123";

static meowz_bytes bytes(const char *s) {
    return (meowz_bytes){(const uint8_t *)s, strlen(s)};
}

static meowz_bytes response(uint8_t wire[512], meowz_bytes query, const uint8_t ip[4]) {
    assert(query.len >= 12 && query.len <= 496);
    memcpy(wire, query.data, query.len);
    wire[2] = 0x81;
    wire[3] = 0x80;
    wire[7] = 1;
    const uint8_t rr[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 15, 0, 4};
    memcpy(wire + query.len, rr, sizeof(rr));
    memcpy(wire + query.len + sizeof(rr), ip, 4);
    return (meowz_bytes){wire, query.len + sizeof(rr) + 4};
}

static int32_t start(void *context, uint64_t id, uint64_t generation,
                     meowz_bytes query, meowz_scoped_dns_request_v1 *token) {
    struct fixture *fixture = context;
    assert(id != 0 && generation != 0 && query.len >= 17 && query.data[12] == 4);
    atomic_fetch_add(&fixture->starts, 1);
    const uint8_t *label = query.data + 13;
    if (memcmp(label, "hold", 4) == 0) {
        assert(atomic_exchange(&fixture->held, token) == NULL);
        return 1;
    }
    if (memcmp(label, "priv", 4) == 0) {
        uint8_t wire[512];
        assert(meowz_scoped_dns_complete_v1(token, MEOWZ_SCOPED_DNS_REPLY_V1,
            response(wire, query, private_ip)) == MEOWZ_OK);
    } else {
        int32_t result = memcmp(label, "free", 4) == 0
            ? MEOWZ_SCOPED_DNS_UNOWNED_V1 : MEOWZ_SCOPED_DNS_FAILED_V1;
        assert(meowz_scoped_dns_complete_v1(token, result, (meowz_bytes){0}) == MEOWZ_OK);
    }
    meowz_scoped_dns_request_release_v1(token);
    return 1;
}

static void cancel(void *context, uint64_t id, uint64_t generation) {
    struct fixture *fixture = context;
    assert(id != 0 && generation != 0);
    atomic_fetch_add(&fixture->cancels, 1);
}

static size_t make_packet(uint8_t wire[55], const char label[4]) {
    const uint8_t query[] = {
        0xc0, 0xde, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
    };
    const uint8_t header[] = {
        0x45, 0, 0, 55, 0, 0, 0, 0, 64, 17, 0, 0,
        172, 19, 0, 1, 172, 19, 0, 2,
        0xcf, 0x08, 0, 53, 0, 8 + sizeof(query), 0, 0,
    };
    memcpy(wire, header, sizeof(header));
    unsigned sum = 0;
    for (size_t i = 0; i < 20; i += 2)
        sum += (unsigned)wire[i] << 8 | wire[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    sum = ~sum & 0xffffu;
    wire[10] = (uint8_t)(sum >> 8);
    wire[11] = (uint8_t)sum;
    memcpy(wire + sizeof(header), query, sizeof(query));
    memcpy(wire + sizeof(header) + 13, label, 4);
    return sizeof(header) + sizeof(query);
}

static void send_question(int fd, const char label[4]) {
    uint8_t packet[55];
    const size_t size = make_packet(packet, label);
    assert(send(fd, packet, size, 0) == (ssize_t)size);
}

static int readable(int fd, int ms) {
    struct pollfd item = {.fd = fd, .events = POLLIN};
    return poll(&item, 1, ms);
}

static void check_reply(int fd, unsigned rcode, const uint8_t *address) {
    uint8_t reply[512];
    assert(readable(fd, 5000) == 1);
    ssize_t got = recv(fd, reply, sizeof(reply), 0);
    assert(got >= 40 && reply[9] == 17);
    size_t dns = (size_t)(reply[0] & 15u) * 4u + 8u;
    assert((size_t)got >= dns + 12);
    assert(reply[dns] == 0xc0 && reply[dns + 1] == 0xde);
    assert((reply[dns + 2] & 0x80u) && (reply[dns + 3] & 15u) == rcode);
    if (address != NULL) {
        assert(reply[dns + 7] == 1 && got >= 4);
        assert(memcmp(reply + got - 4, address, 4) == 0);
    } else {
        assert(reply[dns + 7] == 0);
    }
}

static void read_exact(int fd, uint8_t *buf, size_t len) {
    while (len > 0) {
        assert(readable(fd, 5000) == 1);
        ssize_t got = recv(fd, buf, len, 0);
        assert(got > 0);
        buf += got;
        len -= (size_t)got;
    }
}

static void ordinary_answer(int fd) {
    assert(readable(fd, 5000) == 1);
    int peer = accept(fd, NULL, NULL);
    assert(peer >= 0);
    uint8_t framing[2], query[512], reply[514];
    read_exact(peer, framing, sizeof(framing));
    size_t len = (size_t)framing[0] << 8 | framing[1];
    assert(len >= 17 && len <= sizeof(query));
    read_exact(peer, query, len);
    assert(memcmp(query + 13, "free", 4) == 0);
    meowz_bytes answer = response(reply + 2, (meowz_bytes){query, len}, ordinary_ip);
    reply[0] = (uint8_t)(answer.len >> 8);
    reply[1] = (uint8_t)answer.len;
    assert(send(peer, reply, answer.len + 2, 0) == (ssize_t)(answer.len + 2));
    assert(close(peer) == 0);
}

static int connect_status(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in address = {
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    assert(connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0);
    return fd;
}

static void check_status(uint16_t port, const char *method, const char *path,
                         const char *authorization, unsigned code, const char *body) {
    int fd = connect_status(port);
    char wire[1024];
    int len = snprintf(wire, sizeof(wire),
        "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n%s\r\n",
        method, path, authorization);
    assert(len > 0 && (size_t)len < sizeof(wire));
    assert(send(fd, wire, (size_t)len, 0) == len);
    size_t used = 0;
    for (;;) {
        assert(readable(fd, 5000) == 1 && used < sizeof(wire) - 1);
        ssize_t got = recv(fd, wire + used, sizeof(wire) - used - 1, 0);
        assert(got >= 0);
        if (got == 0)
            break;
        used += (size_t)got;
    }
    assert(close(fd) == 0);
    wire[used] = '\0';
    unsigned actual = 0;
    assert(sscanf(wire, "HTTP/1.1 %u", &actual) == 1 && actual == code);
    if (body != NULL) {
        assert(strstr(wire, "\r\ncache-control: no-store\r\n") != NULL);
        const char *payload = strstr(wire, "\r\n\r\n");
        assert(payload != NULL && strcmp(payload + 4, body) == 0);
    } else {
        assert(strstr(wire, "\"available\"") == NULL);
    }
}

static void assert_retired_policy(meowz_attachment *attachment,
                                  const meowz_attachment_config *tun) {
    meowz_attachment_config next = *tun;
    next.flags |= MEOWZ_ATTACHMENT_BLOCK_UDP_443;
    uint64_t unchanged = UINT64_MAX;
    assert(meowz_attachment_wait_ready(attachment, 0) == MEOWZ_CLOSED);
    assert(meowz_attachment_get_policy_revision(attachment, &unchanged) == MEOWZ_CLOSED);
    assert(meowz_attachment_apply_policy(attachment, 1, &next, &unchanged) == MEOWZ_CLOSED);
    assert(unchanged == UINT64_MAX);
}

int main(int argc, char **argv) {
    assert(argc == 2 && meowz_abi_version() == 1u << 16);
    assert(meowz_scoped_dns_abi_version() == MEOWZ_SCOPED_DNS_ABI_V1);
    struct fixture fixture = {0};
    int upstream = socket(AF_INET, SOCK_STREAM, 0);
    assert(upstream >= 0);
    struct sockaddr_in loopback = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(upstream, (struct sockaddr *)&loopback, sizeof(loopback)) == 0);
    assert(listen(upstream, 4) == 0);
    socklen_t size = sizeof(loopback);
    assert(getsockname(upstream, (struct sockaddr *)&loopback, &size) == 0);
    char yaml[512];
    int len = snprintf(yaml, sizeof(yaml),
        "ipv6: false\nhosts: {home.test: 192.0.2.7}\n"
        "dns: {enable: true, listen: '', nameserver: ['tcp://127.0.0.1:%u']}\n",
        ntohs(loopback.sin_port));
    assert(len > 0 && (size_t)len < sizeof(yaml));
    meowz_engine_config config = {
        .struct_size = sizeof(config), .flags = MEOWZ_ENGINE_SCOPED_DNS_STATUS,
        .yaml = bytes(yaml), .data_dir = bytes(argv[1]), .context = &fixture,
        .credential = bytes(status_token),
    };
    meowz_engine *engine = NULL;
    meowz_engine_config invalid = config;
    invalid.flags |= MEOWZ_ENGINE_CONTROLLER;
    assert(meowz_engine_create(&invalid, &engine) == MEOWZ_INVALID && engine == NULL);
    invalid = config;
    invalid.credential = bytes("short");
    assert(meowz_engine_create(&invalid, &engine) == MEOWZ_INVALID && engine == NULL);

    /* A hostname is rejected while the profile is still raw, before
     * the resolver or optional status listener can start. */
    invalid = config;
    invalid.yaml = bytes("dns: {enable: true, nameserver: ['tcp://resolver.test:53']}");
    assert(meowz_engine_create(&invalid, &engine) == MEOWZ_OK);
    assert(meowz_engine_set_scoped_dns_v1(engine, start, cancel) == MEOWZ_OK);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 1, 0, 1) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 15000) == MEOWZ_FAILED);
    assert(meowz_engine_wait_stopped(engine, 0) == MEOWZ_FAILED);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 2, 0, 1) == MEOWZ_CLOSED);
    char diagnostic[256];
    assert(meowz_engine_error(engine, diagnostic, sizeof(diagnostic), NULL) == MEOWZ_OK);
    assert(strstr(diagnostic, "requires literal, untagged UDP or TCP") != NULL);
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);

    assert(meowz_engine_create(&config, &engine) == MEOWZ_OK);
    assert(meowz_engine_set_dashboard_controller(engine, 0, bytes("dashboard")) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_start(engine) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_set_scoped_dns_v1(engine, NULL, NULL) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_start(engine) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_set_scoped_dns_v1(engine, start, cancel) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 1, 0, 1) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 15000) == MEOWZ_OK);
    uint16_t port = 0;
    assert(meowz_engine_get_controller_port(engine, &port) == MEOWZ_OK && port != 0);
    char authorization[128];
    len = snprintf(authorization, sizeof(authorization), "Authorization: Bearer %s\r\n", status_token);
    assert(len > 0 && (size_t)len < sizeof(authorization));
    check_status(port, "GET", "/scoped-dns/status", "", 401, NULL);
    check_status(port, "GET", "/scoped-dns/status", "Authorization: Bearer wrong\r\n", 401, NULL);
    char query_auth[128];
    len = snprintf(query_auth, sizeof(query_auth), "/scoped-dns/status?token=%s", status_token);
    assert(len > 0 && (size_t)len < sizeof(query_auth));
    check_status(port, "GET", query_auth, "", 401, NULL);
    char duplicate_auth[256];
    len = snprintf(duplicate_auth, sizeof(duplicate_auth), "%s%s", authorization, authorization);
    assert(len > 0 && (size_t)len < sizeof(duplicate_auth));
    check_status(port, "GET", "/scoped-dns/status", duplicate_auth, 401, NULL);
    check_status(port, "GET", "/scoped-dns/status", authorization, 200, "{\"available\":true}");
    check_status(port, "GET", "/version", authorization, 404, NULL);
    check_status(port, "GET", "/dns/query", authorization, 404, NULL);
    check_status(port, "PATCH", "/configs", authorization, 404, NULL);
    check_status(port, "POST", "/scoped-dns/status", authorization, 405, NULL);
    check_status(port, "HEAD", "/scoped-dns/status", authorization, 405, NULL);

    meowz_attachment_config tun = {
        .struct_size = sizeof(tun), .ipv4 = bytes("172.19.0.1/30"),
        .mtu = 1500, .dns_stub_ipv4 = {172, 19, 0, 2},
    };
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    meowz_attachment *attached = NULL;
    assert(meowz_attachment_from_fd(engine, pair[0], &tun, &attached) == MEOWZ_UNSUPPORTED);
    tun.flags = MEOWZ_ATTACHMENT_DNS_HIJACK;
    assert(meowz_attachment_from_fd(engine, pair[0], &tun, &attached) == MEOWZ_OK);
    assert(meowz_attachment_wait_ready(attached, 15000) == MEOWZ_OK);

    send_question(pair[1], "home");
    check_reply(pair[1], 0, local_ip);
    assert(atomic_load(&fixture.starts) == 0);
    send_question(pair[1], "priv");
    check_reply(pair[1], 0, private_ip);
    send_question(pair[1], "deny");
    check_reply(pair[1], 2, NULL);
    assert(readable(upstream, 0) == 0);
    send_question(pair[1], "free");
    ordinary_answer(upstream);
    check_reply(pair[1], 0, ordinary_ip);

    send_question(pair[1], "hold");
    struct timespec pause = {.tv_nsec = 10000000};
    for (int i = 0; i < 200 && atomic_load(&fixture.held) == NULL; i++)
        nanosleep(&pause, NULL);
    meowz_scoped_dns_request_v1 *old = atomic_exchange(&fixture.held, NULL);
    assert(old != NULL);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert_retired_policy(attached, &tun);
    check_status(port, "GET", "/scoped-dns/status", authorization, 200, "{\"available\":false}");
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 1, 2, 1) == MEOWZ_EXPIRED);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 2, 0, 1) == MEOWZ_EXPIRED);
    assert(meowz_scoped_dns_complete_v1(old, MEOWZ_SCOPED_DNS_UNOWNED_V1, (meowz_bytes){0}) == MEOWZ_EXPIRED);
    for (int i = 0; i < 200 && atomic_load(&fixture.cancels) == 0; i++)
        nanosleep(&pause, NULL);
    assert(atomic_load(&fixture.cancels) == 1);
    meowz_scoped_dns_request_release_v1(old);
    assert(readable(pair[1], 100) == 0 && readable(upstream, 0) == 0);
    assert(meowz_attachment_wait_stopped(attached, 15000) == MEOWZ_OK);
    assert(meowz_attachment_destroy(attached) == MEOWZ_OK);
    unsigned starts = atomic_load(&fixture.starts);
    /* A repeated attach does not inherit data already waiting on its FD. */
    send_question(pair[1], "free");
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 2, 2, 1) == MEOWZ_OK);
    check_status(port, "GET", "/scoped-dns/status", authorization, 200, "{\"available\":true}");
    assert(meowz_attachment_from_fd(engine, pair[0], &tun, &attached) == MEOWZ_OK);
    assert(meowz_attachment_wait_ready(attached, 15000) == MEOWZ_OK);
    assert(readable(pair[1], 100) == 0 && readable(upstream, 0) == 0);
    assert(atomic_load(&fixture.starts) == starts);
    send_question(pair[1], "priv");
    check_reply(pair[1], 0, private_ip);

    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 3, 2, 0) == MEOWZ_OK);
    assert_retired_policy(attached, &tun);
    assert(meowz_attachment_wait_stopped(attached, 15000) == MEOWZ_OK);
    assert(meowz_attachment_destroy(attached) == MEOWZ_OK);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 4, 2, 1) == MEOWZ_OK);
    assert(meowz_attachment_from_packets(engine, &tun, &attached) == MEOWZ_OK);
    assert(meowz_attachment_wait_ready(attached, 15000) == MEOWZ_OK);
    uint8_t packet[55], reply[512];
    const size_t packet_size = make_packet(packet, "priv");
    const meowz_packet_view_v1 view = {.data = packet, .len = packet_size};
    size_t accepted = 0, written = 0;
    assert(meowz_packets_submit(attached, &view, 1, &accepted) == MEOWZ_OK && accepted == 1);
    meowz_packet_buffer_v1 buffer = {.data = reply, .capacity = sizeof(reply)};
    for (int i = 0; i < 200 && written == 0; i++) {
        assert(meowz_packets_drain(attached, &buffer, 1, &written) == MEOWZ_OK);
        if (written == 0) nanosleep(&pause, NULL);
    }
    assert(written == 1 && buffer.len >= 44);
    assert(reply[28] == 0xc0 && reply[29] == 0xde);
    assert(memcmp(reply + buffer.len - 4, private_ip, 4) == 0);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 5, 2, 0) == MEOWZ_OK);
    assert(meowz_packets_submit(attached, &view, 1, &accepted) == MEOWZ_CLOSED && accepted == 0);
    assert(readable(upstream, 0) == 0);
    puts("scoped ingress passed (FD backlog discarded, new packet queue answers, revoked queue rejects)");

    int incomplete = connect_status(port);
    static const char partial_request[] = "GET /scoped-dns/status HTTP/1.1\r\n";
    assert(send(incomplete, partial_request, sizeof(partial_request) - 1, 0) == sizeof(partial_request) - 1);
    assert(meowz_engine_request_stop(engine) == MEOWZ_OK);
    assert(meowz_attachment_wait_stopped(attached, 15000) == MEOWZ_OK);
    assert(meowz_attachment_destroy(attached) == MEOWZ_OK);
    assert(meowz_engine_wait_stopped(engine, 15000) == MEOWZ_OK);
    assert(readable(incomplete, 1000) == 1);
    char discarded;
    ssize_t got = recv(incomplete, &discarded, 1, 0);
    assert(got == 0 || (got < 0 && errno == ECONNRESET));
    assert(close(incomplete) == 0);
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);
    assert(readable(upstream, 0) == 0);
    close(upstream);
    close(pair[0]);
    close(pair[1]);
    puts("scoped DNS host bridge passed (synthetic replies, literal TCP loopback DNS, Unix datagram TUN)");
    puts("scoped status probe passed (auth, route bounds, lease availability, shutdown)");
}
