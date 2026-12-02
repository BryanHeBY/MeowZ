//! Windows TUN's loopback DNS listeners. Pair UDP and TCP on each address
//! so a response marked TC by the shared UDP listener has a real fallback.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use meowz_dns::server::{BoundDnsServer, DnsServer, ResolverSlot};

pub(super) struct Sockets {
    v4: BoundDnsServer,
    v6: BoundDnsServer,
}

async fn bind_endpoint(addr: SocketAddr, resolver: ResolverSlot) -> io::Result<BoundDnsServer> {
    DnsServer::from_resolver_slot(resolver, addr)
        .bind()
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("bind UDP/TCP DNS {addr}: {error}")))
}

async fn complete_pair(
    v4: BoundDnsServer,
    v6_addr: SocketAddr,
    resolver: ResolverSlot,
) -> io::Result<Sockets> {
    // On error, this future owns and drops the first pair as well. Neither is
    // handed to the listener or its system-DNS guard before both are bound.
    let v6 = bind_endpoint(v6_addr, resolver).await?;
    Ok(Sockets { v4, v6 })
}

async fn bind_pair(addresses: [SocketAddr; 2], resolver: ResolverSlot) -> io::Result<Sockets> {
    let [v4_addr, v6_addr] = addresses;
    let v4 = bind_endpoint(v4_addr, Arc::clone(&resolver)).await?;
    complete_pair(v4, v6_addr, resolver).await
}

/// Reserve all four sockets before Windows can repoint the OS to loopback.
#[cfg(target_os = "windows")]
pub(super) async fn bind(resolver: ResolverSlot) -> io::Result<Sockets> {
    bind_pair(
        [
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 53)),
        ],
        resolver,
    )
    .await
}

/// Both families read the same live tunnel resolver slot on each query.
pub(super) async fn run(sockets: Sockets) {
    let Sockets { v4, v6 } = sockets;
    tracing::info!("tun local-dns: serving UDP/TCP on 127.0.0.1:53 and [::1]:53");
    let _ = tokio::join!(v4.run(), v6.run());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    fn loopback() -> SocketAddr {
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
    }

    fn fixture_slot(upstreams: Vec<SocketAddr>) -> ResolverSlot {
        let resolver = Arc::new(meowz_dns::Resolver::new(
            upstreams,
            vec![],
            meowz_common::DnsMode::Normal,
            meowz_trie::DomainTrie::new(),
            false,
            true,
        ));
        meowz_dns::server::new_resolver_slot(resolver)
    }

    #[tokio::test]
    async fn second_endpoint_tcp_conflict_releases_both_ports() {
        let resolver = fixture_slot(vec![]);
        let first = bind_endpoint(loopback(), Arc::clone(&resolver))
            .await
            .unwrap();
        let first_addr = first.local_addr().unwrap();

        // Prove the second port works over UDP despite Windows' separate
        // protocol port exclusions; hold only TCP when testing the conflict.
        let mut blocker = None;
        for attempt in 0..16 {
            if attempt % 2 == 0 {
                let tcp = TcpListener::bind(loopback()).await.unwrap();
                if std::net::UdpSocket::bind(tcp.local_addr().unwrap()).is_ok() {
                    blocker = Some(tcp);
                    break;
                }
            } else {
                let udp = std::net::UdpSocket::bind(loopback()).unwrap();
                if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
                    blocker = Some(tcp);
                    break;
                }
            }
        }
        let blocker = blocker.expect("neither allocator found a shared ephemeral port");
        let second_addr = blocker.local_addr().unwrap();
        assert_ne!(first_addr, second_addr);
        let error = complete_pair(first, second_addr, resolver)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(error.to_string().contains(&second_addr.to_string()));

        // Reactor-registered Windows sockets may close on the next poll.
        // Poll both UDP ports and the first TCP port; the second TCP owner
        // must still be the fixture's original blocker.
        let reopened = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(sockets) = tokio::try_join!(
                    TcpListener::bind(first_addr),
                    UdpSocket::bind(first_addr),
                    UdpSocket::bind(second_addr),
                ) {
                    break sockets;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("failed startup did not release both UDP ports and first TCP port");
        assert!(TcpListener::bind(second_addr).await.is_err());
        drop((reopened, blocker));
    }

    // Ordinary RFC DNS query/answer for a synthetic local name. One valid
    // 600-byte TXT answer exceeds the classic (no-EDNS) 512-byte UDP limit.
    const QUESTION: &[u8] = b"\x05proof\x04test\x00\x00\x10\x00\x01";

    fn txt_query(id: u16) -> Vec<u8> {
        let id = id.to_be_bytes();
        let mut query = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(QUESTION);
        query
    }

    fn txt_response(id: u16) -> Vec<u8> {
        let mut reply = txt_query(id);
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
        reply.extend_from_slice(&603u16.to_be_bytes());
        for &value in b"abc" {
            reply.push(200);
            reply.extend_from_slice(&[value; 200]);
        }
        reply
    }

    #[tokio::test]
    async fn both_loopback_families_retry_truncated_udp_over_same_port_tcp() {
        let upstream = UdpSocket::bind(loopback()).await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let resolver = fixture_slot(vec![upstream_addr]);
        let sockets = bind_pair(
            [
                loopback(),
                SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
            ],
            Arc::clone(&resolver),
        )
        .await
        .unwrap();
        let endpoints = [
            sockets.v4.local_addr().unwrap(),
            sockets.v6.local_addr().unwrap(),
        ];
        assert!(endpoints[0].is_ipv4() && endpoints[1].is_ipv6());
        assert!(Arc::ptr_eq(&resolver, &sockets.v4.resolver_slot()));
        assert!(Arc::ptr_eq(&resolver, &sockets.v6.resolver_slot()));

        let mock: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let mut query = [0; 4096];
            loop {
                let (len, from) = upstream.recv_from(&mut query).await.unwrap();
                assert!(len >= 12 + QUESTION.len());
                assert_eq!(&query[12..12 + QUESTION.len()], QUESTION);
                let reply = txt_response(u16::from_be_bytes([query[0], query[1]]));
                upstream.send_to(&reply, from).await.unwrap();
            }
        });
        let server = tokio::spawn(run(sockets));
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            for (id, addr) in [10, 11].into_iter().zip(endpoints) {
                let query = txt_query(id);
                let udp = UdpSocket::bind(SocketAddr::new(addr.ip(), 0))
                    .await
                    .unwrap();
                udp.send_to(&query, addr).await.unwrap();
                let mut response = [0; 512];
                let (len, from) = udp.recv_from(&mut response).await.unwrap();
                assert_eq!(from, addr);
                assert!((12..=512).contains(&len));
                assert_eq!(&response[..2], &query[..2]);
                assert_ne!(response[2] & 0x02, 0, "UDP must advertise truncation");

                let mut tcp = TcpStream::connect(addr).await.unwrap();
                assert_eq!(tcp.peer_addr().unwrap(), addr);
                tcp.write_u16(query.len() as u16).await.unwrap();
                tcp.write_all(&query).await.unwrap();
                let len = usize::from(tcp.read_u16().await.unwrap());
                assert!(len > 512);
                let mut response = vec![0; len];
                tcp.read_exact(&mut response).await.unwrap();
                assert_eq!(&response[..2], &query[..2]);
                assert_eq!(response[2] & 0x02, 0, "TCP must carry the full answer");
                assert_eq!(&response[6..8], &[0, 1]);
                let expected_payload = txt_response(id).split_off(12 + QUESTION.len() + 12);
                assert!(response.ends_with(&expected_payload));
            }
        })
        .await;
        server.abort();
        mock.abort();
        let _ = server.await;
        let mock_error = mock
            .await
            .expect_err("synthetic DNS mock exited unexpectedly");
        assert!(
            mock_error.is_cancelled(),
            "synthetic DNS mock failed: {mock_error}"
        );
        result.expect("same-port UDP and TCP fixture did not complete");
    }
}
