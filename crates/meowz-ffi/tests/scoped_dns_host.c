#define _POSIX_C_SOURCE 200809L
#include "meowz_scoped_dns_ffi.h"

#include <arpa/inet.h>
#include <assert.h>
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

static void public_answer(int fd) {
    assert(readable(fd, 5000) == 1);
    struct sockaddr_in peer;
    socklen_t size = sizeof(peer);
    uint8_t query[512], reply[512];
    ssize_t len = recvfrom(fd, query, sizeof(query), 0, (struct sockaddr *)&peer, &size);
    assert(len >= 17 && memcmp(query + 13, "free", 4) == 0);
    meowz_bytes answer = response(reply, (meowz_bytes){query, (size_t)len}, ordinary_ip);
    assert(sendto(fd, answer.data, answer.len, 0, (struct sockaddr *)&peer, size) == (ssize_t)answer.len);
}

int main(int argc, char **argv) {
    assert(argc == 2 && meowz_abi_version() == 1u << 16);
    assert(meowz_scoped_dns_abi_version() == MEOWZ_SCOPED_DNS_ABI_V1);
    struct fixture fixture = {0};
    int upstream = socket(AF_INET, SOCK_DGRAM, 0);
    assert(upstream >= 0);
    struct sockaddr_in loopback = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(upstream, (struct sockaddr *)&loopback, sizeof(loopback)) == 0);
    socklen_t size = sizeof(loopback);
    assert(getsockname(upstream, (struct sockaddr *)&loopback, &size) == 0);
    char yaml[512];
    int len = snprintf(yaml, sizeof(yaml),
        "ipv6: false\nhosts: {home.test: 192.0.2.7}\ndns: {enable: true, nameserver: ['127.0.0.1:%u']}\n",
        ntohs(loopback.sin_port));
    assert(len > 0 && (size_t)len < sizeof(yaml));
    meowz_engine_config config = {
        .struct_size = sizeof(config), .yaml = bytes(yaml), .data_dir = bytes(argv[1]), .context = &fixture,
    };
    meowz_engine *engine = NULL;
    assert(meowz_engine_create(&config, &engine) == MEOWZ_OK);
    assert(meowz_engine_set_scoped_dns_v1(engine, NULL, NULL) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_start(engine) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_set_scoped_dns_v1(engine, start, cancel) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_UNSUPPORTED);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 1, 0, 1) == MEOWZ_OK);
    assert(meowz_engine_start(engine) == MEOWZ_OK);
    assert(meowz_engine_wait_ready(engine, 15000) == MEOWZ_OK);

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
    public_answer(upstream);
    check_reply(pair[1], 0, ordinary_ip);

    send_question(pair[1], "hold");
    struct timespec pause = {.tv_nsec = 10000000};
    for (int i = 0; i < 200 && atomic_load(&fixture.held) == NULL; i++)
        nanosleep(&pause, NULL);
    meowz_scoped_dns_request_v1 *old = atomic_exchange(&fixture.held, NULL);
    assert(old != NULL);
    assert(meowz_engine_network_changed(engine, 2) == MEOWZ_OK);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 1, 2, 1) == MEOWZ_EXPIRED);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 2, 0, 1) == MEOWZ_EXPIRED);
    assert(meowz_scoped_dns_complete_v1(old, MEOWZ_SCOPED_DNS_UNOWNED_V1, (meowz_bytes){0}) == MEOWZ_EXPIRED);
    for (int i = 0; i < 200 && atomic_load(&fixture.cancels) == 0; i++)
        nanosleep(&pause, NULL);
    assert(atomic_load(&fixture.cancels) == 1);
    meowz_scoped_dns_request_release_v1(old);
    assert(readable(pair[1], 100) == 0 && readable(upstream, 0) == 0);
    send_question(pair[1], "priv");
    check_reply(pair[1], 2, NULL);
    assert(meowz_engine_scoped_dns_set_epoch_v1(engine, 2, 2, 1) == MEOWZ_OK);
    send_question(pair[1], "priv");
    check_reply(pair[1], 0, private_ip);

    assert(meowz_engine_request_stop(engine) == MEOWZ_OK);
    assert(meowz_attachment_wait_stopped(attached, 15000) == MEOWZ_OK);
    assert(meowz_attachment_destroy(attached) == MEOWZ_OK);
    assert(meowz_engine_wait_stopped(engine, 15000) == MEOWZ_OK);
    assert(meowz_engine_destroy(engine) == MEOWZ_OK);
    assert(readable(upstream, 0) == 0);
    close(upstream);
    close(pair[0]);
    close(pair[1]);
    puts("scoped DNS host bridge passed (synthetic replies, loopback ordinary DNS, Unix datagram TUN)");
}
