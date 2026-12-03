use super::tests::{sample_query, tcp_frame, tcp_reply};
use super::{
    Arc, DnsServer, Edns, Message, MessageType, RData, Record, RecordType, Resolver, ResponseCode,
    TcpStream, UdpSocket,
};
use hickory_proto::op::OpCode;
use meowz_common::DnsMode;

#[tokio::test]
async fn bound_udp_truncation_negotiates_payload_and_tcp_retries_full_answer() {
    use hickory_proto::rr::rdata::TXT;
    use std::time::Duration;

    // Same public bound DNS address for both protocols; the only
    // configured resolver is our local, deterministic test upstream.
    for (id, advertised, strings, truncated) in [
        (40, None, 3, true),
        (41, Some(256), 3, true),
        (42, Some(1200), 3, false),
        (43, Some(4096), 9, true),
    ] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let expected =
                RData::TXT(TXT::try_new(std::iter::repeat_n(vec![b't'; 250], strings)).unwrap());
            let data = expected.clone();
            let fixture = tokio::spawn(async move {
                let mut packet = [0; 1024];
                // A truncated client request is retried over TCP to
                // MeowZ, not necessarily over TCP to its upstream.
                for _ in 0..if truncated { 2 } else { 1 } {
                    let (len, source) = upstream.recv_from(&mut packet).await.unwrap();
                    let request = Message::from_vec(&packet[..len]).unwrap();
                    let mut response =
                        Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                    response.add_queries(request.queries.iter().cloned());
                    response.add_answer(Record::from_rdata(
                        request.queries[0].name.clone(),
                        60,
                        data.clone(),
                    ));
                    upstream
                        .send_to(&response.to_vec().unwrap(), source)
                        .await
                        .unwrap();
                }
            });
            let resolver = Resolver::new(
                vec![upstream_addr],
                Vec::new(),
                DnsMode::Normal,
                meowz_trie::DomainTrie::new(),
                false,
                true,
            );
            let bound = DnsServer::new(Arc::new(resolver), "127.0.0.1:0".parse().unwrap())
                .bind()
                .await
                .unwrap();
            let addr = bound.local_addr().unwrap();
            let listener = tokio::spawn(bound.run());

            let mut query =
                Message::from_vec(&sample_query(id, u16::from(RecordType::TXT))).unwrap();
            if let Some(size) = advertised {
                let mut edns = Edns::new();
                edns.set_dnssec_ok(true);
                edns.set_max_payload(size);
                query.set_edns(edns);
            }
            let mut wire = query.to_vec().unwrap();
            // Hickory's setter floors first; to test the listener's actual
            // interpretation, write the sub-512 value into OPT's wire CLASS.
            if let Some(size) = advertised.filter(|size| *size < 512) {
                let opt_class = wire.len() - 8;
                wire[opt_class..opt_class + 2].copy_from_slice(&size.to_be_bytes());
            }
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.send_to(&wire, addr).await.unwrap();
            let mut packet = [0; 4096];
            let (len, source) = udp.recv_from(&mut packet).await.unwrap();
            assert_eq!(source, addr);
            let bound = usize::from(advertised.unwrap_or(512).clamp(512, 2048));
            assert!(
                len <= bound,
                "UDP sent {len} bytes for a {bound}-byte budget"
            );
            let response = Message::from_vec(&packet[..len]).unwrap();
            assert_eq!(response.metadata.id, id);
            assert_eq!(response.metadata.message_type, MessageType::Response);
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert_eq!(response.queries, query.queries);
            assert_eq!(response.metadata.truncation, truncated);
            assert_eq!(response.edns.is_some(), advertised.is_some());
            if let Some(edns) = response.edns.as_ref() {
                assert!(edns.flags().dnssec_ok);
                assert_eq!(edns.version(), 0);
            }
            if truncated {
                assert!(response.answers.is_empty());
                let mut tcp = TcpStream::connect(addr).await.unwrap();
                tcp_frame(&mut tcp, &wire).await;
                let full = tcp_reply(&mut tcp).await;
                assert_eq!(full.metadata.id, id);
                assert_eq!(full.queries, query.queries);
                assert!(!full.metadata.truncation);
                assert!(full.to_vec().unwrap().len() > bound);
                assert_eq!(full.answers.len(), 1);
                assert_eq!(full.answers[0].data, expected);
            } else {
                assert_eq!(response.answers.len(), 1);
                assert_eq!(response.answers[0].data, expected);
            }
            listener.abort();
            let _ = listener.await;
            fixture.await.unwrap();
        })
        .await
        .expect("bounded loopback DNS exchange");
    }
}
