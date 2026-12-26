//! Public API checks inside the test's loopback-only network namespace.
use meowz_listener::tproxy::TProxyListener;
use meowz_tunnel::Tunnel;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn listener(addr: SocketAddr) -> TProxyListener {
    let resolver = meowz_dns::Resolver::new(
        vec![],
        vec![],
        meowz_common::DnsMode::Normal,
        meowz_trie::DomainTrie::new(),
        false,
        true,
    );
    TProxyListener::new(
        Tunnel::new(Arc::new(resolver)),
        addr,
        false,
        None,
        "udp".into(),
    )
    .with_firewall(false)
    .with_udp(true, Duration::from_secs(60))
}

async fn expect_error(listener: TProxyListener, addr: SocketAddr, kind: ErrorKind, errno: i32) {
    let Err(err) = listener.prepare(addr).await else {
        panic!("UDP prepare unexpectedly succeeded on {addr}");
    };
    let message = err.to_string();
    assert!(
        message.contains("udp") && message.contains(&addr.to_string()),
        "{message}"
    );
    let mut cause: &(dyn std::error::Error + 'static) = err.as_ref();
    loop {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            assert_eq!(io.kind(), kind, "{message}");
            if let Some(code) = io.raw_os_error() {
                assert_eq!(code, errno, "{message}");
                break;
            }
        }
        cause = cause
            .source()
            .unwrap_or_else(|| panic!("lost errno: {message}"));
    }
    println!("UDP_PREPARE {kind:?} errno={errno}: {message}");
}

pub(super) async fn check() -> io::Result<()> {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let tcp = TcpListener::bind(bind)?;
        let addr = tcp.local_addr()?;
        drop(UdpSocket::bind(addr)?); // preflight succeeds
        let late_owner = UdpSocket::bind(addr)?;
        expect_error(listener(addr), addr, ErrorKind::AddrInUse, libc::EADDRINUSE).await;
        drop(late_owner);
        drop(listener(addr).prepare(addr).await.unwrap());
    }

    // The pre-bind callback can fail without any port contention. Neither
    // errno may be reported to the caller as a conflict.
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let addr = tcp.local_addr()?;
    for (code, kind) in [
        (libc::EACCES, ErrorKind::PermissionDenied),
        (libc::EADDRNOTAVAIL, ErrorKind::AddrNotAvailable),
    ] {
        let protected = listener(addr)
            .with_socket_protect(Arc::new(move |_| Err(io::Error::from_raw_os_error(code))));
        expect_error(protected, addr, kind, code).await;
        drop(UdpSocket::bind(addr)?);
    }

    // [::] binds V6ONLY first. Prove that socket was actually held at
    // the second bind and that the failed prepare drops it immediately.
    let tcp = TcpListener::bind("[::]:0")?;
    let addr = tcp.local_addr()?;
    let v6 = (Ipv6Addr::LOCALHOST, addr.port());
    let v4 = (Ipv4Addr::LOCALHOST, addr.port());
    drop(UdpSocket::bind(v4)?);
    let late_owner = UdpSocket::bind(v4)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let dual = listener(addr).with_socket_protect(Arc::new(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 1 {
            assert_eq!(
                UdpSocket::bind(v6).unwrap_err().kind(),
                ErrorKind::AddrInUse
            );
        }
        Ok(())
    }));
    expect_error(dual, addr, ErrorKind::AddrInUse, libc::EADDRINUSE).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(UdpSocket::bind(v6)?);
    drop(late_owner);
    drop(listener(addr).prepare(addr).await.unwrap());
    drop((UdpSocket::bind(v4)?, UdpSocket::bind(v6)?));
    Ok(())
}
