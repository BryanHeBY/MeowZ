//! Salamander / Gecko UDP obfuscation and port-hopping for the hysteria2
//! quiche transport.
//!
//! With quinn the socket was an `AsyncUdpSocket` that rewrote datagrams; the
//! quiche driver owns its UDP socket directly, so these are plain per-datagram
//! transforms it applies on send/recv (see `driver.rs`).

use super::{Error, ObfsConfig, Result};
use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use rand::{Rng, RngCore};
use smallvec::SmallVec;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub(super) const SALAMANDER_SALT_LEN: usize = 8;
const HY2_MIN_HOP_INTERVAL_SECS: u64 = 5;
const HY2_DEFAULT_HOP_INTERVAL_SECS: u64 = 30;
const HY2_MIN_RECOVERY_HOP_INTERVAL: Duration = Duration::from_millis(250);
const HY2_PORT_QUARANTINE_TTL: Duration = Duration::from_secs(120);
const HY2_MAX_QUARANTINED_PORTS: usize = 8;

/// First-byte bit of a Gecko fragment frame. It is also the QUIC long-header
/// bit, so the sender fragments exactly the long-header (handshake) packets.
const GECKO_FRAGMENT: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: u8 = 2;
const GECKO_MAX_CHUNKS: u8 = 8;
const GECKO_DEFAULT_MIN_PACKET: u16 = 512;
const GECKO_DEFAULT_MAX_PACKET: u16 = 1200;
const GECKO_MAX_PACKET: u16 = 2048;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
/// Messages one connection reassembles at once. Only handshake packets are
/// fragmented, so a handshake has a few in flight at most.
const GECKO_MAX_PARTIALS: usize = 8;

/// Resolves `obfs-min-packet-size` / `obfs-max-packet-size` to Gecko's
/// wire-datagram size range; `0` selects the default, as in the official
/// client and mihomo.
pub(crate) fn gecko_packet_sizes(min: u16, max: u16) -> std::result::Result<(u16, u16), String> {
    let min = if min == 0 {
        GECKO_DEFAULT_MIN_PACKET
    } else {
        min
    };
    let max = if max == 0 {
        GECKO_DEFAULT_MAX_PACKET
    } else {
        max
    };
    if min > max || max > GECKO_MAX_PACKET {
        return Err(format!(
            "gecko packet sizes must satisfy min <= max <= {GECKO_MAX_PACKET}, got min {min}, max {max}"
        ));
    }
    Ok((min, max))
}

/// The `obfs:` layer of one connection.
#[derive(Debug)]
pub(crate) enum Obfs {
    Salamander(Salamander),
    Gecko(Gecko),
}

impl Obfs {
    pub(crate) fn new(cfg: &ObfsConfig) -> Self {
        match cfg {
            ObfsConfig::Salamander { password } => {
                Self::Salamander(Salamander::new(password.as_bytes()))
            }
            ObfsConfig::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => Self::Gecko(Gecko::new(
                password.as_bytes(),
                *min_packet_size,
                *max_packet_size,
            )),
        }
    }

    /// The wire datagrams carrying one QUIC datagram.
    pub(crate) fn encode(&mut self, packet: &[u8]) -> Wire {
        match self {
            Self::Salamander(obfs) => Wire::One(obfs.encode(packet)),
            Self::Gecko(obfs) => obfs.encode(packet),
        }
    }

    /// The QUIC datagram a wire datagram from `from` carries. `None` drops it,
    /// or (Gecko) holds it until the rest of its message arrives.
    pub(crate) fn decode(&mut self, datagram: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
        match self {
            Self::Salamander(obfs) => obfs.decode(datagram),
            Self::Gecko(obfs) => obfs.decode(datagram, from, Instant::now()),
        }
    }
}

/// Output of [`Obfs::encode`]: one datagram, except for a fragmented Gecko
/// handshake packet.
pub(crate) enum Wire {
    One(Vec<u8>),
    Fragments(Vec<Vec<u8>>),
}

impl Wire {
    pub(crate) fn datagrams(&self) -> &[Vec<u8>] {
        match self {
            Self::One(datagram) => std::slice::from_ref(datagram),
            Self::Fragments(datagrams) => datagrams,
        }
    }
}

/// Salamander XOR obfuscation (hysteria2 `obfs: salamander`). Each datagram is
/// prefixed with a random 8-byte salt; the key is `BLAKE2b-256(password||salt)`
/// and the payload is XORed with the repeating key.
pub(crate) struct Salamander {
    password: Vec<u8>,
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Salamander")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Salamander {
    pub(crate) fn new(password: &[u8]) -> Self {
        Self {
            password: password.to_vec(),
        }
    }

    pub(crate) fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let salt: [u8; SALAMANDER_SALT_LEN] = rand::random();
        let key = self.key(&salt);
        let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        out.extend(
            payload
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % key.len()]),
        );
        out
    }

    pub(crate) fn decode(&self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() <= SALAMANDER_SALT_LEN {
            return None;
        }
        let (salt, ciphertext) = payload.split_at(SALAMANDER_SALT_LEN);
        let key = self.key(salt);
        Some(
            ciphertext
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % key.len()])
                .collect(),
        )
    }

    fn key(&self, salt: &[u8]) -> [u8; 32] {
        let mut hasher = Blake2bVar::new(32).expect("valid BLAKE2b output length");
        hasher.update(&self.password);
        hasher.update(salt);
        let mut key = [0u8; 32];
        hasher
            .finalize_variable(&mut key)
            .expect("BLAKE2b output buffer has requested length");
        key
    }
}

/// Gecko obfuscation (hysteria2 `obfs: gecko`): Salamander, plus hiding the
/// handshake's packet sizes. Each QUIC long-header packet is split into 2–8
/// chunks sent as separate datagrams, each randomly padded so the datagram
/// lands in `[min_packet, max_packet]` bytes; short-header packets go out as
/// plain Salamander.
///
/// A chunk's frame, before Salamander: the header bytes
/// `[0x80, msg_id, index << 4 | total, pad_len (u16 BE)]`, `pad_len` random
/// bytes, then the chunk.
#[derive(Debug)]
pub(crate) struct Gecko {
    salamander: Salamander,
    min_packet: usize,
    max_packet: usize,
    next_msg_id: u8,
    /// Oldest first.
    partials: Vec<Partial>,
}

/// A fragmented message still missing chunks.
#[derive(Debug)]
struct Partial {
    from: SocketAddr,
    msg_id: u8,
    chunks: Vec<Option<Vec<u8>>>,
    missing: usize,
    expires: Instant,
}

impl Gecko {
    /// `min_packet` / `max_packet` come from [`gecko_packet_sizes`].
    pub(crate) fn new(password: &[u8], min_packet: u16, max_packet: u16) -> Self {
        Self {
            salamander: Salamander::new(password),
            min_packet: usize::from(min_packet),
            max_packet: usize::from(max_packet),
            next_msg_id: 0,
            partials: Vec::new(),
        }
    }

    fn encode(&mut self, packet: &[u8]) -> Wire {
        if packet.first().is_none_or(|b| b & GECKO_FRAGMENT == 0) {
            return Wire::One(self.salamander.encode(packet));
        }
        let mut rng = rand::rng();
        let total = rng.random_range(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS);
        let msg_id = self.next_msg_id;
        self.next_msg_id = msg_id.wrapping_add(1);
        let chunk_len = packet.len() / usize::from(total);
        let datagrams = (0..total)
            .map(|index| {
                let start = usize::from(index) * chunk_len;
                let end = if index + 1 == total {
                    packet.len()
                } else {
                    start + chunk_len
                };
                let chunk = &packet[start..end];
                let pad_len = self.pad_len(&mut rng, chunk.len());
                let mut frame = Vec::with_capacity(GECKO_HEADER_LEN + pad_len + chunk.len());
                frame.extend_from_slice(&[GECKO_FRAGMENT, msg_id, (index << 4) | total]);
                frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
                frame.resize(GECKO_HEADER_LEN + pad_len, 0);
                // Padding must be random: Salamander XORs it with a repeating
                // key, so constant padding would show that key on the wire.
                rng.fill_bytes(&mut frame[GECKO_HEADER_LEN..]);
                frame.extend_from_slice(chunk);
                self.salamander.encode(&frame)
            })
            .collect();
        Wire::Fragments(datagrams)
    }

    /// Padding that puts the datagram (salt + header + padding + chunk) at a
    /// random size in `[min_packet, max_packet]`; none when the chunk alone
    /// already exceeds `max_packet`.
    fn pad_len(&self, rng: &mut impl Rng, chunk_len: usize) -> usize {
        let base = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + chunk_len;
        let low = self.min_packet.max(base);
        if low > self.max_packet {
            return 0;
        }
        rng.random_range(low..=self.max_packet) - base
    }

    fn decode(&mut self, datagram: &[u8], from: SocketAddr, now: Instant) -> Option<Vec<u8>> {
        let mut frame = self.salamander.decode(datagram)?;
        if frame.first()? & GECKO_FRAGMENT == 0 {
            return Some(frame);
        }
        let header = frame.get(..GECKO_HEADER_LEN)?;
        let msg_id = header[1];
        let (index, total) = (header[2] >> 4, header[2] & 0x0f);
        let start = GECKO_HEADER_LEN + usize::from(u16::from_be_bytes([header[3], header[4]]));
        // The official peer reads fragments into a 2048-byte buffer, so none
        // is larger; the cap bounds what junk datagrams can park here.
        if datagram.len() > usize::from(GECKO_MAX_PACKET)
            || !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&total)
            || index >= total
            || start > frame.len()
        {
            return None;
        }
        frame.drain(..start);
        self.reassemble(
            from,
            msg_id,
            usize::from(index),
            usize::from(total),
            frame,
            now,
        )
    }

    fn reassemble(
        &mut self,
        from: SocketAddr,
        msg_id: u8,
        index: usize,
        total: usize,
        chunk: Vec<u8>,
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.partials.retain(|p| p.expires > now);
        let slot = if let Some(slot) = self
            .partials
            .iter()
            .position(|p| p.from == from && p.msg_id == msg_id)
        {
            slot
        } else {
            if self.partials.len() == GECKO_MAX_PARTIALS {
                // Evict rather than refuse: a message this old has lost a
                // chunk, and QUIC resends its frames in new packets.
                self.partials.remove(0);
            }
            self.partials.push(Partial {
                from,
                msg_id,
                chunks: vec![None; total],
                missing: total,
                expires: now + GECKO_REASSEMBLY_TTL,
            });
            self.partials.len() - 1
        };
        let partial = &mut self.partials[slot];
        if partial.chunks.len() != total || partial.chunks[index].is_some() {
            return None;
        }
        partial.chunks[index] = Some(chunk);
        partial.missing -= 1;
        if partial.missing > 0 {
            return None;
        }
        let chunks = self.partials.remove(slot).chunks;
        let mut packet = Vec::with_capacity(chunks.iter().flatten().map(Vec::len).sum());
        for chunk in chunks.into_iter().flatten() {
            packet.extend_from_slice(&chunk);
        }
        Some(packet)
    }
}

/// Bounded set of ports that recently stalled during QUIC recovery.
/// Stored inline (no heap allocation) and pruned lazily on lookup/update.
#[derive(Debug, Default)]
struct PortQuarantine {
    entries: SmallVec<[(u16, Instant); HY2_MAX_QUARANTINED_PORTS]>,
}

impl PortQuarantine {
    fn insert(&mut self, port: u16, now: Instant) {
        if port == 0 {
            return;
        }
        self.entries.retain(|(p, until)| *p != port && *until > now);
        if self.entries.len() >= HY2_MAX_QUARANTINED_PORTS {
            self.entries.remove(0);
        }
        self.entries.push((port, now + HY2_PORT_QUARANTINE_TTL));
    }

    fn clear(&mut self, port: u16) {
        self.entries.retain(|(p, _)| *p != port);
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|(_, until)| *until > now);
    }

    fn contains(&self, port: u16) -> bool {
        self.entries.iter().any(|(p, _)| *p == port)
    }

    #[cfg(test)]
    fn clear_all(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Port-hopping state (hysteria2 `ports`/`hop-interval`). The server listens on
/// a set of ports and expects the client to rotate the destination port
/// periodically; replies may arrive from any of them, so the incoming source is
/// normalised back to the canonical server address for quiche.
#[derive(Debug)]
pub(crate) struct HopState {
    server_addr: SocketAddr,
    ports: HopPorts,
    min: Duration,
    max: Duration,
    current: u16,
    next: Instant,
    last_hop: Instant,
    acknowledged_bytes: u64,
    stalled_recovery_timeouts: u8,
    /// True after a recovery hop until `current` (or a race winner) advances
    /// `acked_bytes`. While unconfirmed, a subsequent PTO switches immediately
    /// (subject to `HY2_MIN_RECOVERY_HOP_INTERVAL`) instead of waiting two PTOs.
    recovery_unconfirmed: bool,
    quarantine: PortQuarantine,
    race: Option<PortRace>,
}

#[derive(Debug)]
struct PortRace {
    backup: u16,
    needs_probe: bool,
}

impl HopState {
    /// Returns `Ok(None)` when no `ports` are configured (hopping disabled).
    pub(crate) fn new(
        server_addr: SocketAddr,
        raw_ports: &str,
        min_secs: u64,
        max_secs: u64,
    ) -> Result<Option<Self>> {
        let Some(ports) = HopPorts::parse(raw_ports)? else {
            return Ok(None);
        };
        let min_secs = if min_secs == 0 {
            HY2_DEFAULT_HOP_INTERVAL_SECS
        } else {
            min_secs.max(HY2_MIN_HOP_INTERVAL_SECS)
        };
        let max_secs = max_secs.max(min_secs);
        // Backstop for programmatic callers: `Instant + Duration` overflows
        // on absurd intervals and panics (config parse already rejects these
        // — issue #648).
        let min_secs = min_secs.min(meowz_common::MAX_DURATION_SECS);
        let max_secs = max_secs.min(meowz_common::MAX_DURATION_SECS);
        let now = Instant::now();
        let mut state = Self {
            server_addr,
            ports,
            min: Duration::from_secs(min_secs),
            max: Duration::from_secs(max_secs),
            current: 0,
            next: now,
            last_hop: now,
            acknowledged_bytes: 0,
            stalled_recovery_timeouts: 0,
            recovery_unconfirmed: false,
            quarantine: PortQuarantine::default(),
            race: None,
        };
        state.rotate(now);
        Ok(Some(state))
    }

    /// Send normally to one port. A recovery race may copy one QUIC packet
    /// to its backup port before settling on the first usable reply.
    pub(crate) fn outgoing(&mut self) -> (SocketAddr, Option<SocketAddr>) {
        let now = Instant::now();
        if now >= self.next {
            self.rotate(now);
        }
        let ip = self.server_addr.ip();
        let backup = self.race.as_mut().and_then(|race| {
            std::mem::take(&mut race.needs_probe).then(|| SocketAddr::new(ip, race.backup))
        });
        (SocketAddr::new(ip, self.current), backup)
    }

    /// Normalise an incoming source back to the canonical server address if it
    /// came from one of the hop ports on the server IP.
    pub(crate) fn normalize_source(&self, source: SocketAddr) -> SocketAddr {
        if source.ip() == self.server_addr.ip() && self.ports.contains(source.port()) {
            self.server_addr
        } else {
            source
        }
    }

    pub(crate) fn can_change_port(&self) -> bool {
        self.ports.has_alternative()
    }

    pub(crate) fn is_racing_source(&self, source: SocketAddr) -> bool {
        self.race.as_ref().is_some_and(|race| {
            source.ip() == self.server_addr.ip()
                && (source.port() == self.current || source.port() == race.backup)
        })
    }

    /// True only while the hot receive path needs `conn.stats().acked_bytes`
    /// to settle an active race, clear PTO/recovery state, or un-quarantine a
    /// port. Steady-state receives skip `conn.stats()` completely.
    pub(crate) fn wants_ack_progress(&self) -> bool {
        self.race.is_some()
            || self.stalled_recovery_timeouts > 0
            || self.recovery_unconfirmed
            || self.quarantine.contains(self.current)
    }

    pub(crate) fn confirm_race(&mut self, source: SocketAddr, now: Instant, acknowledged: u64) {
        self.current = source.port();
        self.acknowledged_bytes = acknowledged;
        self.quarantine.clear(self.current);
        self.set_hop(now);
    }

    /// Record forward ACK progress outside a race.
    ///
    /// Always advances `acknowledged_bytes` and un-quarantines `source.port()`
    /// if it belongs to the server, but only settles `recovery_unconfirmed` /
    /// `stalled_recovery_timeouts` when no race is active and the reply came
    /// from `self.current` — preventing a delayed in-flight ACK from an old
    /// port from falsely confirming a dead newly rotated port.
    pub(crate) fn on_ack_progress(&mut self, source: SocketAddr, acknowledged: u64) {
        if acknowledged <= self.acknowledged_bytes {
            return;
        }
        self.acknowledged_bytes = acknowledged;
        if source.ip() == self.server_addr.ip() {
            self.quarantine.clear(source.port());
            if self.race.is_none() && source.port() == self.current {
                self.stalled_recovery_timeouts = 0;
                self.recovery_unconfirmed = false;
            }
        }
    }

    /// Reuse the QUIC recovery flight for reachability recovery. The peer
    /// can still send packets when the outbound leg is blackholed, so count
    /// newly acknowledged bytes as progress. Once the peer has acknowledged
    /// data, tolerate an isolated loss or delayed ACK before moving ports,
    /// but switch on every PTO if a recovery hop itself receives no ACK.
    pub(crate) fn on_recovery_timeout(&mut self, now: Instant, acknowledged: u64, race: bool) {
        if acknowledged > self.acknowledged_bytes {
            self.acknowledged_bytes = acknowledged;
            self.stalled_recovery_timeouts = 0;
            self.recovery_unconfirmed = false;
            self.quarantine.clear(self.current);
        }
        self.stalled_recovery_timeouts = self.stalled_recovery_timeouts.saturating_add(1);
        let threshold = if acknowledged == 0 || self.recovery_unconfirmed {
            1
        } else {
            2
        };
        if self.stalled_recovery_timeouts >= threshold
            && now.duration_since(self.last_hop) >= HY2_MIN_RECOVERY_HOP_INTERVAL
        {
            let previous = self.current;
            self.quarantine.insert(previous, now);
            self.rotate(now);
            self.recovery_unconfirmed = true;
            if race {
                let backup = self.pick_port(now, &[self.current, previous]);
                self.race = Some(PortRace {
                    backup,
                    needs_probe: true,
                });
            }
        }
    }

    fn rotate(&mut self, now: Instant) {
        self.current = self.pick_port(now, &[self.current]);
        self.set_hop(now);
    }

    fn pick_port(&mut self, now: Instant, excluded: &[u16]) -> u16 {
        self.quarantine.prune(now);
        // First try to avoid both `excluded` and any recently quarantined port.
        if let Some(port) = self
            .ports
            .random_port_avoiding(|p| excluded.contains(&p) || self.quarantine.contains(p))
        {
            return port;
        }
        // If quarantine leaves no candidate, still avoid all `excluded` ports.
        if let Some(port) = self.ports.random_port_avoiding(|p| excluded.contains(&p)) {
            return port;
        }
        // Final fallback (e.g. 2-port pool with both current and previous excluded):
        // exclude only the primary port.
        self.ports
            .random_port_except(excluded.first().copied().unwrap_or(0))
    }

    fn set_hop(&mut self, now: Instant) {
        self.last_hop = now;
        self.next = now + self.next_interval();
        self.stalled_recovery_timeouts = 0;
        self.recovery_unconfirmed = false;
        self.race = None;
    }

    fn next_interval(&self) -> Duration {
        if self.min >= self.max {
            return self.min;
        }
        let min = self.min.as_secs();
        let span = self.max.as_secs() - min + 1;
        Duration::from_secs(min + rand::random::<u64>() % span)
    }
}

#[derive(Clone)]
enum HopPorts {
    All,
    List(Vec<u16>),
}

impl fmt::Debug for HopPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("All"),
            Self::List(ports) => f.debug_tuple("List").field(ports).finish(),
        }
    }
}

/// Bound on the pre-dedup port expansion in [`HopPorts::parse`] — the u16
/// port space holds at most this many distinct values (issue #648).
const MAX_HOP_PORT_ENTRIES: usize = u16::MAX as usize;

impl HopPorts {
    fn parse(raw: &str) -> Result<Option<Self>> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        if raw == "*" || raw.eq_ignore_ascii_case("all") {
            return Ok(Some(Self::All));
        }

        let mut ports = Vec::new();
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(Error::config(format!("invalid hop ports '{raw}'")));
            }
            // Bound the pre-dedup expansion: the port space has only
            // u16::MAX values, so anything past that is necessarily a
            // duplicate — a provider-supplied string of repeated
            // "1-65535" ranges would otherwise amplify ~8 bytes of config
            // into 128 KiB of Vec per range (issue #648).
            if let Some((start, end)) = part.split_once('-') {
                let start = parse_port(start)?;
                let end = parse_port(end)?;
                if start > end {
                    return Err(Error::config(format!("invalid hop port range '{part}'")));
                }
                if ports.len() + (end as usize - start as usize + 1) > MAX_HOP_PORT_ENTRIES {
                    return Err(Error::config(format!(
                        "hop ports '{raw}' expand beyond {MAX_HOP_PORT_ENTRIES} entries"
                    )));
                }
                ports.extend(start..=end);
            } else {
                if ports.len() == MAX_HOP_PORT_ENTRIES {
                    return Err(Error::config(format!(
                        "hop ports '{raw}' expand beyond {MAX_HOP_PORT_ENTRIES} entries"
                    )));
                }
                ports.push(parse_port(part)?);
            }
        }
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            return Err(Error::config("empty hop port set"));
        }
        Ok(Some(Self::List(ports)))
    }

    fn contains(&self, port: u16) -> bool {
        match self {
            Self::All => port != 0,
            Self::List(ports) => ports.binary_search(&port).is_ok(),
        }
    }

    fn has_alternative(&self) -> bool {
        match self {
            Self::All => true,
            Self::List(ports) => ports.len() > 1,
        }
    }

    fn random_port_avoiding(&self, forbidden: impl Fn(u16) -> bool) -> Option<u16> {
        match self {
            Self::All => {
                // `All` has 65535 ports while forbidden sets hold at most ~10,
                // so rejection sampling succeeds on the first draw with >99.98% probability.
                for _ in 0..16 {
                    let port = rand::random_range(1..=u16::MAX);
                    if !forbidden(port) {
                        return Some(port);
                    }
                }
                None
            }
            Self::List(ports) => {
                // For large ranges use rejection sampling; for small lists use exact uniform selection.
                if ports.len() > 64 {
                    for _ in 0..16 {
                        let port = ports[rand::random_range(0..ports.len())];
                        if !forbidden(port) {
                            return Some(port);
                        }
                    }
                }
                let eligible_count = ports.iter().filter(|&&p| !forbidden(p)).count();
                if eligible_count == 0 {
                    return None;
                }
                let target = rand::random_range(0..eligible_count);
                ports.iter().copied().filter(|&p| !forbidden(p)).nth(target)
            }
        }
    }

    fn random_port_except(&self, current: u16) -> u16 {
        match self {
            Self::All if current == 0 => rand::random_range(1..=u16::MAX),
            Self::All => {
                let port = rand::random_range(1..u16::MAX);
                port + u16::from(port >= current)
            }
            Self::List(ports) if ports.len() == 1 => ports[0],
            Self::List(ports) => match ports.binary_search(&current) {
                Ok(previous) => {
                    let index = rand::random_range(0..ports.len() - 1);
                    ports[index + usize::from(index >= previous)]
                }
                Err(_) => ports[rand::random_range(0..ports.len())],
            },
        }
    }
}

fn parse_port(raw: &str) -> Result<u16> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|e| Error::config(format!("invalid hop port '{raw}': {e}")))?;
    if port == 0 {
        return Err(Error::config("hop port must be non-zero"));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_ports_expansion_bounded() {
        // Repeated full ranges would pre-dedup into a giant Vec — the port
        // space can't hold more than u16::MAX entries anyway (issue #648).
        assert!(HopPorts::parse("1-65535").unwrap().is_some());
        assert!(HopPorts::parse("1-65535,1-65535").is_err());
        assert!(HopPorts::parse("1-65535,80").is_err());
        assert!(HopPorts::parse("80,443,1-65535").is_err());
        // A full range plus duplicates *within* the bound stays fine.
        let p = HopPorts::parse("1-1024,80,443").unwrap().unwrap();
        assert!(p.contains(80));
        assert!(!p.contains(2000));
    }

    #[test]
    fn salamander_round_trip() {
        let obfs = Salamander::new(b"secret");
        let encoded = obfs.encode(b"payload");
        assert_ne!(&encoded[SALAMANDER_SALT_LEN..], b"payload");
        assert_eq!(obfs.decode(&encoded).unwrap(), b"payload");
    }

    const PEER: &str = "192.0.2.1:443";

    fn gecko(min: u16, max: u16) -> Gecko {
        Gecko::new(b"secret", min, max)
    }

    /// A QUIC long-header (handshake) packet: first bit set.
    fn handshake_packet(len: usize) -> Vec<u8> {
        let mut packet: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        packet[0] = 0xc3;
        packet
    }

    /// A fragment frame as the peer would send it, under Salamander.
    fn fragment(msg_id: u8, index: u8, total: u8, chunk: &[u8]) -> Vec<u8> {
        let mut frame = vec![GECKO_FRAGMENT, msg_id, (index << 4) | total, 0, 0];
        frame.extend_from_slice(chunk);
        Salamander::new(b"secret").encode(&frame)
    }

    fn fragments(wire: Wire) -> Vec<Vec<u8>> {
        match wire {
            Wire::Fragments(datagrams) => datagrams,
            Wire::One(_) => panic!("a handshake packet must be fragmented"),
        }
    }

    #[test]
    fn gecko_packet_sizes_default_and_bound() {
        assert_eq!(gecko_packet_sizes(0, 0), Ok((512, 1200)));
        assert_eq!(gecko_packet_sizes(600, 0), Ok((600, 1200)));
        assert_eq!(gecko_packet_sizes(2048, 2048), Ok((2048, 2048)));
        // A lone max below the default min is an inverted range.
        assert!(gecko_packet_sizes(0, 400).is_err());
        assert!(gecko_packet_sizes(900, 600).is_err());
        assert!(gecko_packet_sizes(0, 2049).is_err());
    }

    #[test]
    fn gecko_sends_short_header_packets_as_plain_salamander() {
        let mut sender = gecko(512, 1200);
        let packet = [0x40, 1, 2, 3];
        let Wire::One(datagram) = sender.encode(&packet) else {
            panic!("a short-header packet must not be fragmented");
        };
        assert_eq!(datagram.len(), SALAMANDER_SALT_LEN + packet.len());
        assert_eq!(
            Salamander::new(b"secret").decode(&datagram).unwrap(),
            packet
        );
        let peer = PEER.parse().unwrap();
        assert_eq!(
            gecko(512, 1200).decode(&datagram, peer, Instant::now()),
            Some(packet.to_vec())
        );
    }

    #[test]
    fn gecko_fragments_handshake_packets_into_padded_chunks() {
        let peer = PEER.parse().unwrap();
        let packet = handshake_packet(1200);
        let mut sender = gecko(600, 900);
        let mut receiver = gecko(512, 1200);
        let mut chunk_counts = std::collections::HashSet::new();
        for msg in 0..200u32 {
            let datagrams = fragments(sender.encode(&packet));
            chunk_counts.insert(datagrams.len());
            assert!((2..=8).contains(&datagrams.len()));
            for (index, datagram) in datagrams.iter().enumerate() {
                assert!(
                    (600..=900).contains(&datagram.len()),
                    "datagram of {} bytes",
                    datagram.len()
                );
                let frame = Salamander::new(b"secret").decode(datagram).unwrap();
                assert_eq!(frame[0], GECKO_FRAGMENT);
                assert_eq!(frame[1], msg as u8);
                assert_eq!(usize::from(frame[2] >> 4), index);
                assert_eq!(usize::from(frame[2] & 0x0f), datagrams.len());
            }
            // Reassembly does not depend on arrival order.
            let (last, rest) = datagrams.split_first().unwrap();
            for datagram in rest.iter().rev() {
                assert_eq!(receiver.decode(datagram, peer, Instant::now()), None);
            }
            assert_eq!(
                receiver.decode(last, peer, Instant::now()),
                Some(packet.clone())
            );
        }
        assert!(receiver.partials.is_empty());
        assert!(chunk_counts.len() > 1, "the chunk count must vary");
    }

    #[test]
    fn gecko_does_not_pad_chunks_above_the_max_size() {
        let mut sender = gecko(100, 100);
        for datagram in fragments(sender.encode(&handshake_packet(1200))) {
            let frame = Salamander::new(b"secret").decode(&datagram).unwrap();
            assert_eq!(&frame[3..5], &[0, 0]);
        }
    }

    #[test]
    fn gecko_drops_malformed_fragments() {
        let peer = PEER.parse().unwrap();
        let salamander = Salamander::new(b"secret");
        let mut receiver = gecko(512, 1200);
        let short = salamander.encode(&[GECKO_FRAGMENT, 0, 0x02]);
        let padding_past_end = salamander.encode(&[GECKO_FRAGMENT, 0, 0x02, 0, 9, 1]);
        for datagram in [
            short,
            padding_past_end,
            fragment(0, 0, 1, b"one chunk"),
            fragment(0, 0, 9, b"nine chunks"),
            fragment(0, 2, 2, b"index past total"),
            fragment(0, 0, 2, &[0; 2048]),
        ] {
            assert_eq!(receiver.decode(&datagram, peer, Instant::now()), None);
        }
        assert!(receiver.partials.is_empty());
    }

    #[test]
    fn gecko_ignores_repeated_and_inconsistent_chunks() {
        let peer = PEER.parse().unwrap();
        let now = Instant::now();
        let mut receiver = gecko(512, 1200);
        assert_eq!(receiver.decode(&fragment(7, 0, 2, b"ab"), peer, now), None);
        assert_eq!(receiver.decode(&fragment(7, 0, 2, b"xx"), peer, now), None);
        assert_eq!(receiver.decode(&fragment(7, 1, 3, b"xx"), peer, now), None);
        assert_eq!(
            receiver.decode(&fragment(7, 1, 2, b"cd"), peer, now),
            Some(b"abcd".to_vec())
        );
    }

    #[test]
    fn gecko_keeps_sources_apart() {
        let peer = PEER.parse().unwrap();
        let other = "198.51.100.1:443".parse().unwrap();
        let now = Instant::now();
        let mut receiver = gecko(512, 1200);
        assert_eq!(receiver.decode(&fragment(1, 0, 2, b"ab"), peer, now), None);
        assert_eq!(receiver.decode(&fragment(1, 1, 2, b"xx"), other, now), None);
        assert_eq!(
            receiver.decode(&fragment(1, 1, 2, b"cd"), peer, now),
            Some(b"abcd".to_vec())
        );
    }

    #[test]
    fn gecko_bounds_and_expires_partial_messages() {
        let peer = PEER.parse().unwrap();
        let now = Instant::now();
        let mut receiver = gecko(512, 1200);
        for msg_id in 0..=GECKO_MAX_PARTIALS as u8 {
            assert_eq!(
                receiver.decode(&fragment(msg_id, 0, 2, b"ab"), peer, now),
                None
            );
        }
        // Message 0 was evicted for the newest one: its second chunk starts
        // over instead of completing it.
        assert_eq!(receiver.partials.len(), GECKO_MAX_PARTIALS);
        assert_eq!(receiver.decode(&fragment(0, 1, 2, b"cd"), peer, now), None);
        assert_eq!(
            receiver.decode(&fragment(2, 1, 2, b"cd"), peer, now),
            Some(b"abcd".to_vec())
        );

        // Past the TTL every partial message is gone.
        let later = now + GECKO_REASSEMBLY_TTL;
        assert_eq!(
            receiver.decode(&fragment(3, 1, 2, b"cd"), peer, later),
            None
        );
        assert_eq!(receiver.partials.len(), 1);
    }

    #[test]
    fn hop_state_clamps_absurd_interval() {
        // Programmatic callers skip the config-parse bound — the backstop
        // keeps `Instant + Duration` from overflowing (issue #648).
        let state = HopState::new("127.0.0.1:443".parse().unwrap(), "80", u64::MAX, u64::MAX)
            .unwrap()
            .unwrap();
        assert_eq!(
            state.min,
            Duration::from_secs(meowz_common::MAX_DURATION_SECS)
        );
        assert_eq!(
            state.max,
            Duration::from_secs(meowz_common::MAX_DURATION_SECS)
        );
    }

    #[test]
    fn hop_ports_parse_ranges() {
        let ports = HopPorts::parse("443,8443-8445").unwrap().unwrap();
        assert!(ports.contains(443));
        assert!(ports.contains(8443));
        assert!(ports.contains(8445));
        assert!(!ports.contains(8446));
    }

    #[test]
    fn recovery_hops_require_consecutive_timeouts_without_a_reply() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443", 30, 30)
            .unwrap()
            .unwrap();
        let initial = hop.current;
        let first_timeout = hop.last_hop + Duration::from_secs(1);
        hop.on_recovery_timeout(first_timeout, 2, false);
        hop.on_recovery_timeout(first_timeout + Duration::from_secs(1), 3, false);
        assert_eq!(hop.current, initial);

        let outage = first_timeout + Duration::from_secs(2);
        hop.on_recovery_timeout(outage, 3, false);
        let recovered = hop.current;
        assert_ne!(recovered, initial);
        assert_eq!(hop.next, outage + Duration::from_secs(30));

        hop.on_recovery_timeout(outage + Duration::from_millis(10), 3, false);
        hop.on_recovery_timeout(outage + Duration::from_millis(20), 3, false);
        assert_eq!(hop.current, recovered);
        hop.on_recovery_timeout(outage + HY2_MIN_RECOVERY_HOP_INTERVAL, 3, false);
        assert_eq!(hop.current, initial);
    }

    #[test]
    fn recovery_race_probes_at_most_one_backup_and_keeps_the_winner() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443", 30, 30)
            .unwrap()
            .unwrap();
        let (initial, backup) = hop.outgoing();
        assert!(backup.is_none());

        let recovery = hop.last_hop + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(recovery, 0, true);
        let (primary, backup) = hop.outgoing();
        assert_ne!(primary, initial);
        assert_eq!(backup, Some(initial));
        assert_eq!(hop.outgoing(), (primary, None));

        assert!(hop.is_racing_source(initial));
        assert!(!hop.is_racing_source("127.0.0.2:443".parse().unwrap()));
        hop.confirm_race(initial, recovery, 1200);
        assert_eq!(hop.outgoing(), (initial, None));
        assert!(!hop.is_racing_source(primary));
    }

    #[test]
    fn configured_hops_exclude_the_current_port_when_there_is_an_alternative() {
        let only = HopPorts::parse("443,443").unwrap().unwrap();
        assert!(!only.has_alternative());
        assert_eq!(only.random_port_except(443), 443);

        let both = HopPorts::parse("443,8443").unwrap().unwrap();
        assert!(both.has_alternative());
        assert_eq!(both.random_port_except(443), 8443);
        assert_eq!(both.random_port_except(8443), 443);
        for previous in [1, 443, u16::MAX] {
            assert_ne!(HopPorts::All.random_port_except(previous), previous);
        }
    }

    #[test]
    fn recovery_race_avoids_stalled_port_when_three_or_more_ports_exist() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443,20000", 30, 30)
            .unwrap()
            .unwrap();
        for _ in 0..32 {
            let stalled = hop.current;
            let recovery = hop.last_hop + HY2_MIN_RECOVERY_HOP_INTERVAL;
            hop.on_recovery_timeout(recovery, 0, true);
            let (primary, backup) = hop.outgoing();
            assert_ne!(primary.port(), stalled);
            let backup = backup.expect("race should emit a backup port").port();
            assert_ne!(backup, primary.port());
            assert_ne!(
                backup, stalled,
                "3-port race should not waste its backup slot on the just-stalled port"
            );
            // Reset quarantine so the loop can repeat cleanly on the 3-port set.
            hop.quarantine.clear_all();
        }
    }

    #[test]
    fn consecutive_recovery_hops_use_single_pto_until_ack_progress_arrives() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443,20000", 30, 30)
            .unwrap()
            .unwrap();
        let initial = hop.current;
        // Established connection (`acked_bytes = 500`): first PTO tolerated.
        hop.on_ack_progress(SocketAddr::new(hop.server_addr.ip(), initial), 500);
        let t1 = hop.last_hop + Duration::from_secs(1);
        hop.on_recovery_timeout(t1, 500, false);
        assert_eq!(hop.current, initial);
        // Second consecutive PTO triggers recovery hop to a new port.
        let t2 = t1 + Duration::from_secs(1);
        hop.on_recovery_timeout(t2, 500, false);
        let second = hop.current;
        assert_ne!(second, initial);

        // New port is also blackholed (no ACK progress): a SINGLE PTO after
        // HY2_MIN_RECOVERY_HOP_INTERVAL must immediately move to the 3rd port,
        // avoiding the quarantined `initial` port.
        let t3 = t2 + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(t3, 500, false);
        let third = hop.current;
        assert_ne!(third, second);
        assert_ne!(third, initial);

        // Once ACK progress arrives from `third`, threshold returns to 2 PTOs.
        hop.on_ack_progress(SocketAddr::new(hop.server_addr.ip(), third), 900);
        assert!(!hop.wants_ack_progress());
        let t4 = t3 + Duration::from_secs(1);
        hop.on_recovery_timeout(t4, 900, false);
        assert_eq!(hop.current, third);
        let t5 = t4 + Duration::from_secs(1);
        hop.on_recovery_timeout(t5, 900, false);
        assert_ne!(hop.current, third);
    }

    #[test]
    fn delayed_ack_from_old_port_does_not_confirm_new_untested_port() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443,20000", 30, 30)
            .unwrap()
            .unwrap();
        let old = hop.current;
        let t1 = hop.last_hop + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(t1, 0, true);
        let new_primary = hop.current;
        assert_ne!(new_primary, old);
        assert!(hop.recovery_unconfirmed);
        assert!(hop.quarantine.contains(old));

        // A delayed ACK arrives from `old` (outside the active race): it must
        // un-quarantine `old` and advance `acknowledged_bytes`, but MUST NOT
        // clear `recovery_unconfirmed` on the untested `new_primary`.
        hop.on_ack_progress(SocketAddr::new(hop.server_addr.ip(), old), 1200);
        assert!(!hop.quarantine.contains(old));
        assert!(hop.recovery_unconfirmed);
        assert!(hop.race.is_some());

        // Next PTO with no new progress still switches on a single PTO.
        let t2 = t1 + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(t2, 1200, false);
        assert_ne!(hop.current, new_primary);
    }

    #[test]
    fn scheduled_rotation_clears_unconfirmed_recovery_flag() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443,20000", 5, 5)
            .unwrap()
            .unwrap();
        let t1 = hop.last_hop + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(t1, 0, false);
        assert!(hop.recovery_unconfirmed);

        // Scheduled rotation resets `recovery_unconfirmed` so the fresh port
        // gets normal 2-PTO tolerance once traffic resumes.
        hop.rotate(t1 + Duration::from_secs(6));
        assert!(!hop.recovery_unconfirmed);
    }

    #[test]
    fn quarantined_ports_are_avoided_until_ttl_expires_or_ack_clears_them() {
        let mut hop = HopState::new("127.0.0.1:443".parse().unwrap(), "443,8443,20000", 30, 30)
            .unwrap()
            .unwrap();
        let bad = hop.current;
        let t1 = hop.last_hop + HY2_MIN_RECOVERY_HOP_INTERVAL;
        hop.on_recovery_timeout(t1, 0, false);
        assert_ne!(hop.current, bad);

        // Scheduled rotations during quarantine must keep bouncing between the
        // two healthy ports instead of returning to `bad`.
        for step in 1..=6 {
            hop.rotate(t1 + Duration::from_secs(step));
            assert_ne!(hop.current, bad);
        }

        // After TTL expires, `bad` becomes eligible again.
        let expired = t1 + HY2_PORT_QUARANTINE_TTL + Duration::from_secs(1);
        hop.quarantine.prune(expired);
        assert!(hop.quarantine.is_empty());
    }
}
