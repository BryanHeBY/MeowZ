use std::future::Future;
use std::io;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use meowz_common::packet_epoch::PacketEpoch;

tokio::task_local! {
    static INGRESS_EPOCH: PacketEpoch;
}

/// Carry the receiving attachment's authorization through resolver subcalls,
/// including hosts aliases which issue a fresh DNS message internally.
#[doc(hidden)]
pub async fn with_scoped_ingress<T>(
    epoch: Option<PacketEpoch>,
    query: impl Future<Output = T>,
) -> T {
    match epoch {
        Some(epoch) => INGRESS_EPOCH.scope(epoch, query).await,
        None => query.await,
    }
}

#[doc(hidden)]
pub fn scoped_ingress_matches(current: &PacketEpoch) -> bool {
    INGRESS_EPOCH
        .try_with(|expected| expected.same_generation(current) && expected.is_current())
        .unwrap_or(true)
}

/// A decision from the current host's scoped DNS authority.
pub enum ScopedDnsAnswer {
    /// The authority successfully checked ownership and does not own the name.
    Unowned,
    /// Original DNS wire response from the host's verified private resolver.
    Wire(Vec<u8>),
}

#[async_trait::async_trait]
pub trait ScopedDns: Send + Sync {
    /// The host verifies resolver identity, source endpoint and current route
    /// before returning wire bytes. An unavailable or inconclusive authority
    /// must return an error, even if it did not start a transport exchange.
    async fn query(&self, wire: &[u8]) -> io::Result<ScopedDnsAnswer>;
}

pub(crate) struct ScopedReply {
    pub(crate) wire: Vec<u8>,
    pub(crate) message: Message,
}

pub(crate) async fn query(
    scope: &dyn ScopedDns,
    request: &Message,
    wire: &[u8],
) -> io::Result<Option<ScopedReply>> {
    let [question] = request.queries.as_slice() else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if request.metadata.message_type != MessageType::Query
        || request.metadata.op_code != OpCode::Query
        || question.query_class != DNSClass::IN
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // The attachment may retire independently of the resolver. A host
    // implementation need not use the FFI bridge, so fence dispatch and
    // the verdict here too, before Unowned can reach ordinary resolution.
    let answer = if let Ok(epoch) = INGRESS_EPOCH.try_with(Clone::clone) {
        let answer = tokio::select! {
            biased;
            () = epoch.retired() => return Err(io::ErrorKind::Interrupted.into()),
            answer = scope.query(wire) => answer?,
        };
        // A callback may have retired the ingress during its final poll.
        if !epoch.is_current() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        answer
    } else {
        scope.query(wire).await?
    };
    let ScopedDnsAnswer::Wire(wire) = answer else {
        return Ok(None);
    };
    let mut decoder = BinDecoder::new(&wire);
    let message = Message::read(&mut decoder).map_err(io::Error::other)?;
    if decoder.index() != wire.len()
        || message.metadata.message_type != MessageType::Response
        || message.metadata.op_code != OpCode::Query
        || message.metadata.id != request.metadata.id
        || message.queries != request.queries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "scoped DNS response does not match the request",
        ));
    }
    Ok(Some(ScopedReply { wire, message }))
}

pub(crate) async fn query_type(
    scope: &dyn ScopedDns,
    mut name: Name,
    ty: RecordType,
) -> io::Result<Option<ScopedReply>> {
    let mut request = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    // DNS wire names include the root; keep the in-memory question identical.
    name.set_fqdn(true);
    request.add_query(Query::query(name, ty));
    let wire = request.to_vec().map_err(io::Error::other)?;
    query(scope, &request, &wire).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::{HostEntry, NameserverPolicy, PolicyEntry};
    use crate::response_policy::{ResponseAction, ResponseRule};
    use crate::server::{new_resolver_slot, serve_embedded_tcp};
    use crate::{DnsClient, DnsServer, LocalAnswer, MemoryStore, Pool, Resolver};
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::{rdata::A, RData, Record};
    use meowz_common::DnsMode;
    use meowz_trie::DomainTrie;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    const PRIVATE_IP: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 3);
    const ORDINARY_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);

    #[derive(Clone, Copy)]
    enum Decision {
        Unowned,
        RetireUnowned,
        RetireReply,
        Answer(ResponseCode),
        NoData,
        InvalidId,
        TrailingBytes,
        WrongSource,
        MissingWire,
    }

    struct HostAuthority {
        below: Vec<(Name, Decision)>,
        requests: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ScopedDns for HostAuthority {
        async fn query(&self, wire: &[u8]) -> io::Result<ScopedDnsAnswer> {
            self.requests.fetch_add(1, Ordering::Relaxed);
            let req = Message::from_vec(wire).unwrap();
            let decision = self
                .below
                .iter()
                .find_map(|(name, decision)| {
                    name.zone_of(&req.queries[0].name).then_some(*decision)
                })
                .unwrap_or(Decision::Unowned);
            match decision {
                Decision::Unowned => Ok(ScopedDnsAnswer::Unowned),
                Decision::RetireUnowned => {
                    INGRESS_EPOCH.with(PacketEpoch::retire);
                    Ok(ScopedDnsAnswer::Unowned)
                }
                Decision::RetireReply => {
                    INGRESS_EPOCH.with(PacketEpoch::retire);
                    Ok(ScopedDnsAnswer::Wire(
                        response(&req, ResponseCode::NoError, Some(PRIVATE_IP))
                            .to_vec()
                            .unwrap(),
                    ))
                }
                Decision::WrongSource => Err(io::ErrorKind::PermissionDenied.into()),
                Decision::MissingWire => Ok(ScopedDnsAnswer::Wire(Vec::new())),
                Decision::NoData => Ok(ScopedDnsAnswer::Wire(
                    response(&req, ResponseCode::NoError, None)
                        .to_vec()
                        .unwrap(),
                )),
                Decision::Answer(rcode) => Ok(ScopedDnsAnswer::Wire(
                    response(&req, rcode, Some(PRIVATE_IP)).to_vec().unwrap(),
                )),
                Decision::InvalidId => {
                    let mut reply = response(&req, ResponseCode::NoError, Some(PRIVATE_IP));
                    reply.metadata.id ^= 1;
                    Ok(ScopedDnsAnswer::Wire(reply.to_vec().unwrap()))
                }
                Decision::TrailingBytes => {
                    let mut reply = response(&req, ResponseCode::NoError, Some(PRIVATE_IP))
                        .to_vec()
                        .unwrap();
                    reply.push(0);
                    Ok(ScopedDnsAnswer::Wire(reply))
                }
            }
        }
    }

    fn response(req: &Message, rcode: ResponseCode, address: Option<Ipv4Addr>) -> Message {
        let mut reply = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
        let question = &req.queries[0];
        reply.add_query(question.clone());
        reply.metadata.response_code = rcode;
        if let Some(ip) = address
            .filter(|_| rcode == ResponseCode::NoError && question.query_type == RecordType::A)
        {
            reply.add_answer(Record::from_rdata(
                question.name.clone(),
                45,
                RData::A(A(ip)),
            ));
        }
        reply
    }

    fn question(name: &str, ty: RecordType) -> Vec<u8> {
        let mut message = Message::new(123, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), ty));
        message.to_vec().unwrap()
    }

    async fn ask(resolver: &Resolver, name: &str, ty: RecordType) -> Message {
        let reply = DnsServer::handle_query(&question(name, ty), resolver)
            .await
            .unwrap();
        Message::from_vec(&reply).unwrap()
    }

    fn assert_address(message: &Message, address: Ipv4Addr) {
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(
            matches!(message.answers.as_slice(), [answer] if answer.data == RData::A(A(address)))
        );
    }

    async fn ordinary_socket() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let current = Arc::clone(&calls);
        let worker = tokio::spawn(async move {
            let mut buffer = [0; 2048];
            loop {
                let (count, peer) = socket.recv_from(&mut buffer).await.unwrap();
                current.fetch_add(1, Ordering::Relaxed);
                let req = Message::from_vec(&buffer[..count]).unwrap();
                let reply = response(&req, ResponseCode::NoError, Some(ORDINARY_IP))
                    .to_vec()
                    .unwrap();
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        (address, calls, worker)
    }

    fn authority(resolver: &Resolver, decisions: &[(&str, Decision)]) -> Arc<HostAuthority> {
        let host = Arc::new(HostAuthority {
            below: decisions
                .iter()
                .map(|(name, decision)| (Name::from_ascii(name).unwrap(), *decision))
                .collect(),
            requests: AtomicUsize::new(0),
        });
        let scope = Arc::clone(&host);
        resolver.set_scoped_dns(scope).unwrap();
        host
    }

    // Run the real ordinary DnsClient against an in-memory packet endpoint.
    // Count writes, not just tasks started or verdicts returned.
    #[derive(Default)]
    struct Ordinary {
        health: meowz_common::ProxyHealth,
        received: Arc<AtomicUsize>,
    }

    struct Reply {
        received: Arc<AtomicUsize>,
        response: parking_lot::Mutex<Option<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait::async_trait]
    impl meowz_common::ProxyPacketConn for Reply {
        async fn write_packet(
            &self,
            data: &[u8],
            addr: &SocketAddr,
        ) -> meowz_common::Result<usize> {
            let req = Message::from_vec(data).unwrap();
            self.received.fetch_add(1, Ordering::Relaxed);
            let reply = response(&req, ResponseCode::NoError, Some(ORDINARY_IP));
            *self.response.lock() = Some((reply.to_vec().unwrap(), *addr));
            Ok(data.len())
        }
        async fn read_packet(&self, data: &mut [u8]) -> meowz_common::Result<(usize, SocketAddr)> {
            let (wire, addr) = self.response.lock().take().unwrap();
            data[..wire.len()].copy_from_slice(&wire);
            Ok((wire.len(), addr))
        }
        fn local_addr(&self) -> meowz_common::Result<SocketAddr> {
            Ok(SocketAddr::from(([0; 4], 0)))
        }
        fn close(&self) -> meowz_common::Result<()> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl meowz_common::ProxyAdapter for Ordinary {
        fn name(&self) -> &str {
            "in-memory"
        }
        fn addr(&self) -> &str {
            ""
        }
        fn health(&self) -> &meowz_common::ProxyHealth {
            &self.health
        }
        fn adapter_type(&self) -> meowz_common::AdapterType {
            meowz_common::AdapterType::Direct
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_udp(
            &self,
            _: &meowz_common::Metadata,
        ) -> meowz_common::Result<Box<dyn meowz_common::ProxyPacketConn>> {
            Ok(Box::new(Reply {
                received: Arc::clone(&self.received),
                response: Default::default(),
            }))
        }
        async fn dial_tcp(
            &self,
            _: &meowz_common::Metadata,
        ) -> meowz_common::Result<Box<dyn meowz_common::ProxyConn>> {
            unreachable!("unexpected TCP retry")
        }
    }

    impl meowz_common::Proxy for Ordinary {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meowz_common::DelayHistory> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn in_memory_ingress_retirement_fences_dispatch_and_unowned() {
        let ordinary = Arc::new(Ordinary::default());
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        let client =
            DnsClient::udp(SocketAddr::from(([192, 0, 2, 53], 53)))
                .with_proxy(Arc::<Ordinary>::clone(&ordinary));
        resolver.replace_main_for_test(vec![Arc::new(client)]);
        let authority = authority(
            &resolver,
            &[
                ("private.test.", Decision::Answer(ResponseCode::NoError)),
                ("denied.test.", Decision::WrongSource),
                ("stale.test.", Decision::RetireUnowned),
                ("late.test.", Decision::RetireReply),
            ],
        );
        for (name, retired, requests) in [
            ("denied.test.", false, 1),
            ("old.test.", true, 1),
            ("stale.test.", false, 2),
            ("late.test.", false, 3),
        ] {
            let ingress = PacketEpoch::default();
            if retired {
                ingress.retire();
            }
            let answer =
                with_scoped_ingress(Some(ingress), ask(&resolver, name, RecordType::A)).await;
            assert_eq!(
                answer.metadata.response_code,
                ResponseCode::ServFail,
                "{name}"
            );
            assert!(answer.answers.is_empty());
            assert_eq!(
                authority.requests.load(Ordering::Relaxed),
                requests,
                "{name}"
            );
            assert_eq!(ordinary.received.load(Ordering::Relaxed), 0, "{name}");
        }
        let current = PacketEpoch::default();
        let private = with_scoped_ingress(
            Some(current.clone()),
            ask(&resolver, "private.test.", RecordType::A),
        )
        .await;
        assert_address(&private, PRIVATE_IP);
        assert_eq!(ordinary.received.load(Ordering::Relaxed), 0);
        let unowned = with_scoped_ingress(
            Some(current),
            ask(&resolver, "ordinary.test.", RecordType::A),
        )
        .await;
        assert_address(&unowned, ORDINARY_IP);
        assert_eq!(authority.requests.load(Ordering::Relaxed), 5);
        assert_eq!(ordinary.received.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn local_rules_and_hosts_precede_ownership_on_inline_and_full_wire() {
        let (ordinary, ordinary_calls, worker) = ordinary_socket().await;
        let mut hosts = DomainTrie::new();
        assert!(hosts.insert(
            "local.private.test",
            HostEntry::Addresses(vec![IpAddr::V4(PRIVATE_IP)])
        ));
        let mut resolver = Resolver::new(
            vec![ordinary],
            Vec::new(),
            DnsMode::Normal,
            hosts,
            true,
            false,
        );
        resolver
            .set_response_rules(vec![ResponseRule {
                matcher: Arc::new(|host| host == "rules.private.test"),
                query_types: Vec::new(),
                action: ResponseAction::Refused,
            }])
            .unwrap();
        let host = authority(&resolver, &[("private.test.", Decision::WrongSource)]);
        assert!(matches!(
            DnsServer::try_answer_local(&question("local.private.test.", RecordType::A), &resolver),
            LocalAnswer::Answer(_)
        ));
        assert_address(
            &ask(&resolver, "local.private.test.", RecordType::A).await,
            PRIVATE_IP,
        );
        assert_eq!(
            ask(&resolver, "rules.private.test.", RecordType::TXT)
                .await
                .metadata
                .response_code,
            ResponseCode::Refused
        );
        assert_eq!(
            resolver.resolve_ips("local.private.test").await.unwrap(),
            Some(vec![PRIVATE_IP.into()])
        );
        assert_eq!(host.requests.load(Ordering::Relaxed), 0);
        assert_eq!(ordinary_calls.load(Ordering::Relaxed), 0);
        worker.abort();
    }

    #[tokio::test]
    async fn only_unowned_reaches_ordinary_dns_and_only_after_checking_ownership() {
        let (ordinary, ordinary_calls, worker) = ordinary_socket().await;
        let resolver = Resolver::new(
            vec![ordinary],
            Vec::new(),
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        let host = authority(
            &resolver,
            &[
                (
                    "answer.private.test.",
                    Decision::Answer(ResponseCode::NoError),
                ),
                (
                    "negative.private.test.",
                    Decision::Answer(ResponseCode::NXDomain),
                ),
                ("nodata.private.test.", Decision::NoData),
                ("mismatch.private.test.", Decision::InvalidId),
                ("trailing.private.test.", Decision::TrailingBytes),
                ("source.private.test.", Decision::WrongSource),
                ("missing.private.test.", Decision::MissingWire),
            ],
        );
        resolver.preload_cache(
            "source.private.test",
            &[IpAddr::V4(ORDINARY_IP)],
            Duration::from_secs(60),
        );
        assert!(matches!(
            DnsServer::try_answer_local(
                &question("source.private.test.", RecordType::A),
                &resolver
            ),
            LocalAnswer::Upstream
        ));
        assert_address(
            &ask(&resolver, "answer.private.test.", RecordType::A).await,
            PRIVATE_IP,
        );
        for (name, ty, code) in [
            (
                "negative.private.test.",
                RecordType::A,
                ResponseCode::NXDomain,
            ),
            (
                "nodata.private.test.",
                RecordType::TXT,
                ResponseCode::NoError,
            ),
            (
                "mismatch.private.test.",
                RecordType::TXT,
                ResponseCode::ServFail,
            ),
            (
                "source.private.test.",
                RecordType::A,
                ResponseCode::ServFail,
            ),
            (
                "trailing.private.test.",
                RecordType::A,
                ResponseCode::ServFail,
            ),
            (
                "missing.private.test.",
                RecordType::TXT,
                ResponseCode::ServFail,
            ),
        ] {
            let answer = ask(&resolver, name, ty).await;
            assert_eq!(answer.metadata.response_code, code, "{name}");
            assert!(answer.answers.is_empty());
        }
        assert!(resolver.resolve_ips("source.private.test").await.is_err());
        assert_eq!(
            resolver.resolve_ips("negative.private.test").await.unwrap(),
            None
        );
        assert_eq!(
            resolver.resolve_ips("answer.private.test").await.unwrap(),
            Some(vec![PRIVATE_IP.into()])
        );
        assert_eq!(ordinary_calls.load(Ordering::Relaxed), 0);
        assert_address(
            &ask(&resolver, "ordinary.test.", RecordType::A).await,
            ORDINARY_IP,
        );
        assert_eq!(ordinary_calls.load(Ordering::Relaxed), 1);
        assert_eq!(host.requests.load(Ordering::Relaxed), 11);
        worker.abort();
    }

    #[tokio::test]
    async fn explicit_nameserver_route_is_terminal_in_scoped_mode() {
        let (ordinary, ordinary_calls, ordinary_worker) = ordinary_socket().await;
        let (named, named_calls, named_worker) = ordinary_socket().await;
        let mut policy = NameserverPolicy::new();
        policy.insert_exact(
            "override.private.test".into(),
            PolicyEntry {
                nameservers: vec![Arc::new(DnsClient::udp(named))],
            },
        );
        policy.insert_exact(
            "no-route.private.test".into(),
            PolicyEntry {
                nameservers: Vec::new(),
            },
        );
        let mut resolver = Resolver::new_with_bootstrap(
            vec![crate::upstream::NameServerUrl::parse(&ordinary.to_string()).unwrap()],
            Vec::new(),
            Vec::new(),
            DnsMode::FakeIp,
            DomainTrie::new(),
            true,
            false,
            Some(policy),
            None,
        )
        .await
        .unwrap();
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(16)),
            )
            .unwrap(),
        ));
        let host = authority(&resolver, &[("private.test.", Decision::WrongSource)]);
        assert_address(
            &ask(&resolver, "override.private.test.", RecordType::A).await,
            ORDINARY_IP,
        );
        assert_eq!(
            ask(&resolver, "no-route.private.test.", RecordType::TXT)
                .await
                .metadata
                .response_code,
            ResponseCode::ServFail
        );
        assert_eq!(host.requests.load(Ordering::Relaxed), 0);
        assert_eq!(ordinary_calls.load(Ordering::Relaxed), 0);
        assert_eq!(named_calls.load(Ordering::Relaxed), 1);
        ordinary_worker.abort();
        named_worker.abort();
    }

    #[tokio::test]
    async fn aliases_and_fake_ip_cannot_bypass_private_ownership() {
        let (ordinary, ordinary_calls, worker) = ordinary_socket().await;
        let mut hosts = DomainTrie::new();
        assert!(hosts.insert("alias.test", HostEntry::Alias("target.private.test".into())));
        let mut resolver = Resolver::new(
            vec![ordinary],
            Vec::new(),
            DnsMode::FakeIp,
            hosts,
            true,
            false,
        );
        resolver.set_fakeip_v4(Arc::new(
            Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(MemoryStore::new(16)),
            )
            .unwrap(),
        ));
        authority(
            &resolver,
            &[("private.test.", Decision::Answer(ResponseCode::NoError))],
        );
        for domain in ["target.private.test.", "alias.test."] {
            assert!(matches!(
                DnsServer::try_answer_local(&question(domain, RecordType::A), &resolver),
                LocalAnswer::Upstream
            ));
            assert_address(&ask(&resolver, domain, RecordType::A).await, PRIVATE_IP);
        }
        assert_eq!(ordinary_calls.load(Ordering::Relaxed), 0);
        worker.abort();
    }

    #[tokio::test]
    async fn embedded_tcp_returns_the_private_wire_message() {
        let resolver = Arc::new(Resolver::new(
            Vec::new(),
            Vec::new(),
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        ));
        let host = authority(
            &resolver,
            &[("private.test.", Decision::Answer(ResponseCode::NXDomain))],
        );
        let slot = new_resolver_slot(Arc::clone(&resolver));
        let query = slot.read().snapshot_query();
        let (mut client, server) = tokio::io::duplex(4096);
        let serving = tokio::spawn(serve_embedded_tcp(
            server,
            query,
            true,
            resolver.reply_epoch(),
            Arc::new(tokio::sync::Semaphore::new(1)),
            None,
        ));
        let request = question("node.private.test.", RecordType::TXT);
        client.write_u16(request.len() as u16).await.unwrap();
        client.write_all(&request).await.unwrap();
        let len = client.read_u16().await.unwrap();
        let mut wire = vec![0; usize::from(len)];
        client.read_exact(&mut wire).await.unwrap();
        let req = Message::from_vec(&request).unwrap();
        assert_eq!(
            wire,
            response(&req, ResponseCode::NXDomain, None)
                .to_vec()
                .unwrap()
        );
        client.shutdown().await.unwrap();
        serving.await.unwrap().unwrap();
        assert_eq!(host.requests.load(Ordering::Relaxed), 1);
    }
}
