use anyhow::{Context, Result};
use meowz_common::{AuthConfig, LanAclSlot, TcpKeepaliveConfig};
use meowz_config::Config;
use meowz_listener::mixed::{MixedListener, DEFAULT_MAX_CONNECTIONS};
use meowz_tunnel::Tunnel;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::net::TcpListener;

/// Effective bind plan with a shared client ACL for the mixed inbound of an Android attachment.
/// No routing changes, wildcard widening, or controller configuration happen here.
#[derive(Clone)]
pub(crate) struct MixedPlan {
    address: SocketAddr,
    auth: Arc<AuthConfig>,
    acl: LanAclSlot,
    keepalive: TcpKeepaliveConfig,
    max_connections: usize,
}

impl MixedPlan {
    pub(crate) fn from_config(config: &Config) -> Result<Option<Self>> {
        let Some(port) = config.listeners.mixed_port.filter(|&port| port != 0) else {
            return Ok(None);
        };
        let address: IpAddr = config
            .listeners
            .bind_address
            .parse()
            .context("invalid mixed proxy bind-address")?;
        Ok(Some(Self {
            address: SocketAddr::new(address, port),
            auth: Arc::clone(&config.auth),
            acl: Arc::clone(&config.listeners.lan_acl_slot),
            keepalive: config.listeners.tcp_keepalive,
            max_connections: config
                .raw
                .max_connections
                .unwrap_or(DEFAULT_MAX_CONNECTIONS),
        }))
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) async fn bind(self, tunnel: Tunnel) -> io::Result<BoundMixed> {
        let socket = TcpListener::bind(self.address).await?;
        let handler = MixedListener::new(tunnel, self.address, "mixed".to_owned())
            .with_auth(self.auth)
            .with_lan_acl_slot(self.acl)
            .with_tcp_keepalive(self.keepalive)
            .with_max_connections(self.max_connections);
        Ok(BoundMixed { handler, socket })
    }
}

pub(crate) struct BoundMixed {
    handler: MixedListener,
    socket: TcpListener,
}

impl BoundMixed {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn run(self) -> io::Result<()> {
        self.handler
            .run_on_scoped(self.socket)
            .await
            .map_err(|error| match error.downcast::<io::Error>() {
                Ok(error) => *error,
                Err(error) => io::Error::other(error),
            })?;
        Err(io::Error::other("mixed proxy listener exited unexpectedly"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn snapshot(yaml: &str) -> Option<MixedPlan> {
        let config = meowz_config::load_config_from_str(yaml).await.unwrap();
        MixedPlan::from_config(&config).unwrap()
    }

    #[tokio::test]
    async fn mixed_shares_the_profile_acl_without_changing_the_bind_address() {
        let config = meowz_config::load_config_from_str("mixed-port: 12345\nlan-allowed-ips: []\n")
            .await
            .unwrap();
        let plan = MixedPlan::from_config(&config).unwrap().unwrap();
        let peer = "192.0.2.42".parse().unwrap();
        assert!(!plan.acl.read().allows(peer));
        *config.listeners.lan_acl_slot.write() = Arc::new(meowz_common::LanAcl::allow_all());
        assert!(plan.acl.read().allows(peer));
        assert!(plan.address.ip().is_loopback());
    }

    #[tokio::test]
    async fn mixed_bind_receipt_uses_real_socket_and_preserves_owner() {
        use meowz_listener::mixed::MixedStatus;
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = busy.local_addr().unwrap();
        let mut plan = snapshot("mixed-port: 7895\n").await.unwrap();
        plan.address = address;
        let tunnel = Tunnel::new(Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            meowz_common::DnsMode::Normal,
            Default::default(),
            false,
            true,
        )));
        let state = parking_lot::Mutex::new(MixedStatus::Starting);
        assert!(
            crate::attachment::start_mixed(Some(plan.clone()), tunnel.clone(), &state)
                .await
                .is_none()
        );
        assert!(
            matches!(*state.lock(), MixedStatus::Failed { stage: "bind", address: got, errno: Some(_) } if got == address)
        );
        assert!(
            TcpStream::connect(address).await.is_ok(),
            "original owner still listens"
        );

        drop(busy);
        let (installed, bound) = crate::attachment::start_mixed(Some(plan), tunnel, &state)
            .await
            .unwrap();
        assert_eq!(installed, address);
        assert_eq!(*state.lock(), MixedStatus::Listening(address));
        drop(bound);
        assert!(
            TcpListener::bind(address).await.is_ok(),
            "the scoped owner released its port"
        );
    }

    #[tokio::test]
    async fn mixed_requires_a_nonzero_port() {
        assert!(snapshot("allow-lan: true\nbind-address: '*'\n")
            .await
            .is_none());
        assert!(snapshot("mixed-port: 0\n").await.is_none());
    }

    #[tokio::test]
    async fn respects_effective_profile_bind_rules() {
        for (yaml, expected) in [
            ("mixed-port: 12345\n", "127.0.0.1:12345"),
            (
                "mixed-port: 12345\nallow-lan: false\nbind-address: '*'\n",
                "127.0.0.1:12345",
            ),
            ("mixed-port: 12345\nallow-lan: true\n", "127.0.0.1:12345"),
            (
                "mixed-port: 12345\nallow-lan: true\nbind-address: '*'\n",
                "0.0.0.0:12345",
            ),
            (
                "mixed-port: 12345\nallow-lan: true\nbind-address: fd00::10\n",
                "[fd00::10]:12345",
            ),
        ] {
            assert_eq!(snapshot(yaml).await.unwrap().address.to_string(), expected);
        }
    }

    #[tokio::test]
    async fn mixed_uses_configured_auth_and_releases_exact_socket() {
        let mut plan = snapshot(
            "mixed-port: 12345\nallow-lan: true\nbind-address: 127.0.0.1\nauthentication: ['fixture:example']\n",
        )
        .await
        .unwrap();
        // Tests use a per-run port to coexist on the isolated loopback host.
        plan.address.set_port(0);
        let tunnel = Tunnel::new(Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            meowz_common::DnsMode::Normal,
            Default::default(),
            false,
            true,
        )));
        let bound = plan.clone().bind(tunnel.clone()).await.unwrap();
        let local = bound.socket.local_addr().unwrap();
        assert!(local.ip().is_loopback());
        let task = tokio::spawn(bound.run());
        let mut peer = TcpStream::connect(local).await.unwrap();
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0; 2];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut method),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            method,
            [0x05, 0x00],
            "preserve core's default local profile policy"
        );
        drop(peer);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());

        // Require authentication on the test socket without needing an
        // additional loopback address. Keep the profile's credential store.
        plan.auth = Arc::new(AuthConfig::new(
            Arc::clone(&plan.auth.credentials),
            Vec::new(),
        ));
        let bound = plan.bind(tunnel).await.unwrap();
        let local = bound.socket.local_addr().unwrap();
        let task = tokio::spawn(bound.run());
        let mut peer = TcpStream::connect(local).await.unwrap();
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_exact(&mut method),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            method,
            [0x05, 0xff],
            "proxy must reject missing authentication"
        );
        drop(peer);

        // Keep a second connection open halfway through configured auth.
        // Dropping the VPN attachment must reclaim accepted sockets as
        // well as its listener; the prior profile must not survive it.
        let mut in_flight = TcpStream::connect(local).await.unwrap();
        in_flight.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            in_flight.read_exact(&mut method),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(method, [0x05, 0x02]);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(TcpListener::bind(local).await.is_ok());
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            in_flight.read(&mut method),
        )
        .await
        .expect("old attachment must not keep serving its accepted sockets");
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|err| err.kind() == io::ErrorKind::ConnectionReset)
        );
    }
}
