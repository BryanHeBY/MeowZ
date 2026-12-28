//! Warning-only key inventories for free-form proxy nodes.

/// Keys every `proxies:` leaf honors regardless of `type:` — the entry's
/// own identity plus the shared per-node dialer surface (issue #977) and
/// `dialer-proxy`, which the build consumes before leaf parse.
pub(super) const COMMON_NODE_KEYS: &[&str] = &[
    "type",
    "name",
    "dialer-proxy",
    "routing-mark",
    "interface-name",
    "ip-version",
    "tfo",
    "mptcp",
];

const SS_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "password",
    "cipher",
    "udp",
    "plugin",
    "plugin-opts",
    "client-fingerprint",
    "smux",
    "mux",
];

const TROJAN_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "password",
    "sni",
    "skip-cert-verify",
    "network",
    "ws-opts",
    "udp",
    "smux",
    "mux",
    "ech-opts",
];

const VLESS_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "uuid",
    "udp",
    "tls",
    "skip-cert-verify",
    "servername",
    "alpn",
    "network",
    "client-fingerprint",
    "reality-opts",
    "encryption",
    "flow",
    "ech-opts",
    "ws-opts",
    "grpc-opts",
    "h2-opts",
    "http-upgrade-opts",
    "xhttp-opts",
    "smux",
    "mux",
];

const HTTP_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "tls",
    "skip-cert-verify",
    "username",
    "password",
    "headers",
    "ech-opts",
];

const SOCKS5_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "tls",
    "skip-cert-verify",
    "username",
    "password",
    "udp",
    "ech-opts",
];

const DIRECT_NODE_KEYS: &[&str] = &["connect-timeout", "dns"];

/// `type: rematch` (issue #974) — a control outbound: no `server`/`port`,
/// no `udp` (the transition preempts the capability check, so `udp: false`
/// reads as an ignored unknown key), just the two re-entry targets.
const REMATCH_NODE_KEYS: &[&str] = &["target-rematch-name", "target-sub-rule"];

/// `type: dns` (issue #974) — an in-process resolver leaf with no
/// endpoint keys of its own: `server`/`port`/`udp` and the transport
/// family all read as ignored unknown keys.
const DNS_NODE_KEYS: &[&str] = &[];

const TRUSTTUNNEL_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "username",
    "password",
    "sni",
    "skip-cert-verify",
    "name-cert-verify",
    "client-fingerprint",
    "alpn",
    "udp",
    "quic",
    "max-connections",
    "min-streams",
    "max-streams",
    "platform",
    "app-name",
    "headers",
    "health-check",
    // Present keys get a named parse error, not a warn — listed so they
    // are not also flagged unrecognized on top of that error.
    "certificate",
    "private-key",
    "fingerprint",
    "cert-fingerprint",
    "reality-opts",
    "ech-opts",
    "curve-preferences",
    "ca",
    "ca-str",
    "bbr-profile",
    "bbr-opts",
    "congestion-controller",
    "cwnd",
];

const ANYTLS_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "password",
    "sni",
    "skip-cert-verify",
    "udp",
    "alpn",
    "fingerprint",
    "name-cert-verify",
    "client-fingerprint",
    "idle-session-check-interval",
    "idle-session-timeout",
    "min-idle-session",
    "disable-reuse",
    // Rejected or warn-ignored by the adapter's own checks — consumed
    // keys, not unknown ones.
    "ech-opts",
    "certificate",
    "private-key",
    "shadow-tls-opts",
    "restls-opts",
    "jls-opts",
    "client-metadata",
];

const HYSTERIA2_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "ports",
    "password",
    "sni",
    "skip-cert-verify",
    "udp",
    "up",
    "down",
    "obfs",
    "obfs-password",
    "obfs-min-packet-size",
    "obfs-max-packet-size",
    "hop-interval",
    "hop-race",
    "fingerprint",
    "fast-open",
    "alpn",
    "initial-stream-receive-window",
    "max-stream-receive-window",
    "initial-connection-receive-window",
    "max-connection-receive-window",
    "quic-connections",
    // Rejected by the adapter's own checks — see TRUSTTUNNEL_NODE_KEYS.
    "certificate",
    "private-key",
    "ech-opts",
    "realm-opts",
    "cwnd",
    "udp-mtu",
    "bbr-profile",
];

const WIREGUARD_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "private-key",
    "public-key",
    "pre-shared-key",
    "ip",
    "ipv6",
    "allowed-ips",
    "reserved",
    "mtu",
    "udp",
    "remote-dns-resolve",
    "persistent-keepalive",
    "dns",
    "ip-stack",
    // Hard parse error when present — see TRUSTTUNNEL_NODE_KEYS.
    "amnezia-wg-option",
];

const SNELL_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "psk",
    "udp",
    "reuse",
    "version",
    "obfs-opts",
    "mode",
];

const TUIC_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "uuid",
    "password",
    "token",
    "sni",
    "disable-sni",
    "skip-cert-verify",
    "alpn",
    "udp",
    "udp-relay-mode",
    "congestion-controller",
    "heartbeat-interval",
    "reduce-rtt",
    "udp-over-stream",
    "udp-over-stream-version",
    // Accepted for mihomo parity; rejected or warn-ignored by the parser.
    "ip",
    "bbr-profile",
    "request-timeout",
    "fast-open",
    "max-open-streams",
    "cwnd",
    "max-udp-relay-packet-size",
    "name-cert-verify",
    "fingerprint",
    "cert-fingerprint",
    "ca",
    "ca-str",
    "certificate",
    "private-key",
    "recv-window-conn",
    "recv-window",
    "disable-mtu-discovery",
    "max-datagram-frame-size",
    "ech-opts",
];

const MASQUE_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "private-key",
    "public-key",
    "ip",
    "ipv6",
    "mtu",
    "udp",
    "network",
    "sni",
    "ip-stack",
    "congestion-controller",
    "bbr-profile",
    "handshake-timeout",
    "remote-dns-resolve",
    "dns",
    "uri",
    "skip-cert-verify",
    "name-cert-verify",
    "cwnd",
];

const VMESS_NODE_KEYS: &[&str] = &[
    "server",
    "port",
    "uuid",
    "alterId",
    "cipher",
    "udp",
    "tls",
    "skip-cert-verify",
    "servername",
    "alpn",
    "network",
    "client-fingerprint",
    "ws-opts",
    "smux",
    "mux",
    "ech-opts",
];

/// The known-key inventory for a `proxies:` entry's `type`, or `None`
/// when the type is unrecognized (the leaf parse reports that separately;
/// warning on every key would bury it).
pub(super) fn known_node_keys(proxy_type: &str) -> Option<&'static [&'static str]> {
    let per_type: &[&str] = match proxy_type {
        "ss" => SS_NODE_KEYS,
        "trojan" => TROJAN_NODE_KEYS,
        "vless" => VLESS_NODE_KEYS,
        "http" => HTTP_NODE_KEYS,
        "socks5" => SOCKS5_NODE_KEYS,
        "direct" => DIRECT_NODE_KEYS,
        "rematch" => REMATCH_NODE_KEYS,
        "dns" => DNS_NODE_KEYS,
        "trusttunnel" => TRUSTTUNNEL_NODE_KEYS,
        "anytls" => ANYTLS_NODE_KEYS,
        "hysteria2" => HYSTERIA2_NODE_KEYS,
        "vmess" => VMESS_NODE_KEYS,
        "tuic" => TUIC_NODE_KEYS,
        "masque" => MASQUE_NODE_KEYS,
        "snell" => SNELL_NODE_KEYS,
        "wireguard" | "WireGuard" => WIREGUARD_NODE_KEYS,
        _ => return None,
    };
    Some(per_type)
}
