use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context};
use meowz_api::ApiServer;
use meowz_tunnel::Tunnel;
use parking_lot::{Condvar, Mutex, RwLock};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

use crate::Host;
use crate::{Attachment, Status};

static ACTIVE: AtomicBool = AtomicBool::new(false);

pub(crate) struct Options {
    pub yaml: String,
    pub home: PathBuf,
    pub controller: Option<(u16, String)>,
    pub host: Arc<Host>,
    pub owner_lookup: Option<crate::owner::Callback>,
}

pub(crate) type ProxyProviders =
    dashmap::DashMap<String, Arc<meowz_config::proxy_provider::ProxyProvider>>;

#[derive(Clone)]
pub(crate) struct Ready {
    pub tunnel: Tunnel,
    pub runtime: Handle,
    pub port: u16,
    pub raw: Arc<RwLock<meowz_config::raw::RawConfig>>,
    pub proxies: Arc<ProxyProviders>,
    pub rule_providers: Arc<
        RwLock<std::collections::HashMap<String, Arc<meowz_config::rule_provider::RuleProvider>>>,
    >,
}

#[derive(Default)]
pub(crate) struct State {
    pub ready: Option<Ready>,
    pub stopped: Option<Status>,
    pub attachment: Option<Arc<Attachment>>,
    pub children: usize,
    pub network_generation: u64,
    pub dns_revision: u64,
}

pub struct Engine {
    pub(crate) state: Mutex<State>,
    pub(crate) changed: Condvar,
    pub(crate) stop: CancellationToken,
    pub(crate) host: Arc<Host>,
    options: Mutex<Option<Options>>,
}

impl Engine {
    pub(crate) fn new(options: Options) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            changed: Condvar::new(),
            stop: CancellationToken::new(),
            host: Arc::clone(&options.host),
            options: Mutex::new(Some(options)),
        })
    }

    pub(crate) fn set_owner_lookup(&self, lookup: Option<crate::owner::Callback>) -> Status {
        let mut options = self.options.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        let Some(options) = options.as_mut() else {
            return Status::Busy;
        };
        options.owner_lookup = lookup;
        Status::Ok
    }

    pub(crate) fn start(self: &Arc<Self>) -> Status {
        let mut options = self.options.lock();
        if self.stop.is_cancelled() || options.is_none() {
            return Status::Busy;
        }
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Status::Busy;
        }
        let config = options.take().expect("checked options under lock");
        let engine = Arc::clone(self);
        match std::thread::Builder::new()
            .name("meowz-engine".into())
            .spawn(move || {
                let result = Runtime::new()
                    .map_err(anyhow::Error::from)
                    .and_then(|runtime| runtime.block_on(run(&engine, config)));
                if let Err(error) = &result {
                    tracing::error!(%error, "embedded engine stopped with an error");
                }
                engine.host.retire();
                #[cfg(target_os = "android")]
                meowz_common::clear_socket_protector();
                ACTIVE.store(false, Ordering::Release);
                engine.finish(if result.is_ok() {
                    Status::Ok
                } else {
                    Status::Failed
                });
            }) {
            Ok(_) => Status::Ok,
            Err(_) => {
                ACTIVE.store(false, Ordering::Release);
                self.finish(Status::Failed);
                Status::Failed
            }
        }
    }

    pub(crate) fn request_stop(&self) {
        {
            let _guard = self.state.lock();
            self.stop.cancel();
        }
        self.host.dns.expire();
        if self.options.lock().take().is_some() {
            self.finish(Status::Ok);
        }
    }

    fn finish(&self, status: Status) {
        let mut state = self.state.lock();
        state.ready = None;
        state.stopped = Some(status);
        self.changed.notify_all();
    }

    pub(crate) fn wait(&self, wait_ready: bool, timeout_ms: u32) -> Status {
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let mut state = self.state.lock();
        loop {
            if let Some(status) = state.stopped {
                return if wait_ready && status == Status::Ok {
                    Status::Closed
                } else {
                    status
                };
            }
            if wait_ready && state.ready.is_some() && !self.stop.is_cancelled() {
                return Status::Ok;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Status::Timeout;
            }
            self.changed.wait_for(&mut state, remaining);
        }
    }
}

async fn run(engine: &Engine, options: Options) -> anyhow::Result<()> {
    let home = options
        .home
        .canonicalize()
        .context("open MeowZ data directory")?;
    ensure!(home.is_dir(), "MeowZ data path is not a directory");
    meowz_common::set_home_dir(home.clone());
    ensure!(
        meowz_common::meowz_home_dir().as_ref() == Some(&home),
        "MeowZ data directory is process-scoped"
    );

    #[cfg(target_os = "android")]
    meowz_common::set_socket_protector(options.host.clone());

    let owner_lookup = options.owner_lookup.map(|callback| {
        meowz_common::process_lookup::enable_inbound_process_info();
        Arc::new(crate::owner::Lookup::new(
            Arc::clone(&options.host),
            callback,
        )) as Arc<dyn meowz_tunnel::ConnectionOwnerLookup>
    });
    let config = tokio::select! {
        config = meowz_config::load_config_from_str(&options.yaml) => config?,
        () = engine.stop.cancelled() => return Ok(()),
    };
    let mut tunnel =
        Tunnel::new_with_connection_owner(Arc::clone(&config.dns.resolver_slot), owner_lookup);
    let _resolver_lease = meowz_common::HostResolverLease::claim_optional(
        crate::runtime::host_resolver(&options.host, &config.dns),
    )?;
    tunnel.set_host_resolver_publisher(_resolver_lease.publisher());
    tunnel.set_selection_backing(Arc::clone(&config.selection));
    tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
    tunnel.set_dns_outbound_cell(Arc::clone(&config.provider_dns_cell));
    tunnel.set_mode(config.general.mode);
    tunnel.set_connection_notes(config.general.connection_notes);
    tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
    tunnel.set_process_lookup_mode(config.general.find_process_mode);
    tunnel.update_routing(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
    );
    tunnel.spawn_background_tasks();
    {
        let _config_lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
        meowz_api::routes::publish_respect_rules(&config.dns, &tunnel);
    }
    tunnel.reconcile_health_checks(&meowz_config::extract_health_check_specs(
        config.raw.proxy_groups.as_deref().unwrap_or(&[]),
    ));

    let raw = Arc::new(RwLock::new(config.raw));
    let proxies = Arc::new(
        config
            .proxy_providers
            .into_iter()
            .collect::<dashmap::DashMap<_, _>>(),
    );
    let rules = Arc::new(RwLock::new(config.rule_providers));
    let proxy_refresh =
        Arc::new(meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default());
    let rule_refresh = Arc::new(meowz_config::rule_provider_refresh::RefreshSupervisor::default());
    rule_refresh.reconcile(&rules);
    proxy_refresh.reconcile(&proxies, raw.read().proxy_providers.as_ref());

    let mut controller = None;
    let mut port = 0;
    if let Some((requested_port, credential)) = options.controller {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, requested_port));
        let listener = tokio::net::TcpListener::bind(address).await?;
        port = listener.local_addr()?.port();
        let server = ApiServer::new(
            tunnel.clone(),
            Some(listener.local_addr()?),
            Some(credential),
            config.api.cors,
            None,
            Arc::clone(&raw),
            broadcast::channel(64).0,
            Arc::clone(&proxies),
            Arc::clone(&rules),
            rule_refresh,
            proxy_refresh,
            Vec::new(),
            None,
            Arc::default(),
            config.provider_dialer_registry,
            None,
        )
        .with_managed_effective_config();
        controller = Some(tokio::spawn(async move { server.serve_on(listener).await }));
    }

    {
        let mut state = engine.state.lock();
        state.dns_revision = 1;
        state.ready = Some(Ready {
            tunnel: tunnel.clone(),
            runtime: Handle::current(),
            port,
            raw,
            proxies,
            rule_providers: rules,
        });
        engine.changed.notify_all();
    }

    let controller_error = if let Some(mut task) = controller {
        tokio::select! {
            () = engine.stop.cancelled() => {
                task.abort();
                let _ = task.await;
                None
            }
            outcome = &mut task => Some(io::Error::other(format!("controller exited: {outcome:?}"))),
        }
    } else {
        engine.stop.cancelled().await;
        None
    };
    engine.stop.cancel();
    let attachment = engine.state.lock().attachment.clone();
    if let Some(attachment) = attachment {
        let mut state = attachment.state.subscribe();
        let _ = state
            .wait_for(|state| matches!(state, AttachmentState::Stopped(_)))
            .await;
    }
    tunnel.statistics().close_all_connections();
    tunnel.close_all_udp_sessions();
    controller_error.map_or(Ok(()), |error| Err(error.into()))
}

#[derive(Clone, Copy)]
pub(crate) enum AttachmentState {
    Starting,
    Ready,
    Stopped(Status),
}

pub(crate) fn attachment_state() -> watch::Sender<AttachmentState> {
    watch::channel(AttachmentState::Starting).0
}
