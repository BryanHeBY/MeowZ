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
use tracing_subscriber::{layer::SubscriberExt, EnvFilter};

use crate::Host;
use crate::{Attachment, Status};

static ACTIVE: AtomicBool = AtomicBool::new(false);
const PROVIDER_STARTUP_WINDOW: Duration = Duration::from_secs(3);
thread_local! {
    static LOG_DISPATCH: std::cell::RefCell<Option<tracing::dispatcher::DefaultGuard>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) struct Options {
    pub yaml: String,
    pub home: PathBuf,
    pub controller: Option<(u16, String)>,
    pub scoped_status_only: bool,
    pub dashboard: Option<(u16, String)>,
    pub dns_checks: crate::diagnostics::DnsChecks,
    pub fallback_geoip: Option<meowz_config::PreparedFallbackGeoIp>,
    pub host: Arc<Host>,
    pub owner_lookup: Option<crate::owner::Callback>,
    pub traffic_context: crate::history::TrafficContext,
}

pub(crate) type ProxyProviders =
    dashmap::DashMap<String, Arc<meowz_config::proxy_provider::ProxyProvider>>;

#[derive(Clone)]
pub(crate) struct Ready {
    pub tunnel: Tunnel,
    pub runtime: Handle,
    #[cfg(target_os = "android")]
    pub profile_mixed: Option<crate::mixed::MixedPlan>,
    pub port: u16,
    pub dashboard_port: u16,
    pub resources: PathBuf,
    pub dns_checks: crate::diagnostics::DnsChecks,
    pub fallback_geoip: Arc<Mutex<Option<meowz_config::PreparedFallbackGeoIp>>>,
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
    pub error: Option<String>,
    pub attachment: Option<Arc<Attachment>>,
    pub children: usize,
    pub network_generation: u64,
    pub dns_revision: u64,
}

pub struct Engine {
    pub(crate) state: Mutex<State>,
    changed: Condvar,
    notification_generation: Mutex<u64>,
    pub(crate) stop: CancellationToken,
    pub(crate) host: Arc<Host>,
    pub(crate) probe_slots: Arc<tokio::sync::Semaphore>,
    options: Mutex<Option<Options>>,
}

impl Engine {
    pub(crate) fn new(options: Options) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            changed: Condvar::new(),
            notification_generation: Mutex::new(0),
            stop: CancellationToken::new(),
            host: Arc::clone(&options.host),
            probe_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            options: Mutex::new(Some(options)),
        })
    }

    pub(crate) fn set_dashboard(&self, port: u16, credential: String) -> Status {
        let mut options = self.options.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        let Some(options) = options.as_mut() else {
            return Status::Busy;
        };
        if options.scoped_status_only {
            return Status::Unsupported;
        }
        if options
            .controller
            .as_ref()
            .is_some_and(|(internal_port, internal_credential)| {
                (port != 0 && port == *internal_port) || credential == *internal_credential
            })
        {
            return Status::Invalid;
        }
        options.dashboard = Some((port, credential));
        Status::Ok
    }

    pub(crate) fn set_dns_checks(
        &self,
        checks: crate::diagnostics::DnsChecks,
        snapshot: Option<&meowz_config::PreparedFallbackGeoIp>,
    ) -> Status {
        let mut options = self.options.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        let Some(options) = options.as_mut() else {
            return Status::Busy;
        };
        options.dns_checks = checks;
        options.fallback_geoip = snapshot.cloned();
        Status::Ok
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

    pub(crate) fn set_raw_dns(
        &self,
        start: Option<crate::dns::Start<Vec<u8>>>,
        cancel: Option<crate::dns::Cancel>,
    ) -> Status {
        let options = self.options.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        if options.is_none() {
            return Status::Busy;
        }
        #[cfg(feature = "scoped-dns-ffi")]
        if start.is_some() && self.host.scoped_dns.required() {
            return Status::Unsupported;
        }
        self.host.dns.set_raw(start, cancel);
        Status::Ok
    }

    #[cfg(feature = "scoped-dns-ffi")]
    pub(crate) fn set_scoped_dns(&self, configure: impl FnOnce(&Host) -> Status) -> Status {
        let options = self.options.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        if options.is_none() {
            return Status::Busy;
        }
        configure(&self.host)
    }

    #[cfg(feature = "scoped-dns-ffi")]
    pub(crate) fn invalidate_scoped_dns(&self, state: &State) {
        self.host.scoped_dns.revoke(|| {
            if let Some(ready) = &state.ready {
                ready.tunnel.resolver().clear_cache();
            }
        });
    }

    pub(crate) fn set_traffic_context(
        &self,
        generation: u64,
        context: crate::history::TrafficContext,
    ) -> Status {
        let mut options = self.options.lock();
        let state = self.state.lock();
        if self.stop.is_cancelled() {
            return Status::Closed;
        }
        if state.network_generation != generation {
            return Status::Expired;
        }
        if state.ready.is_some() {
            drop(options);
            context.apply();
            return Status::Ok;
        }
        if let Some(options) = options.as_mut() {
            options.traffic_context = context;
            return Status::Ok;
        }
        Status::Busy
    }

    pub(crate) fn start(self: &Arc<Self>) -> Status {
        let mut options = self.options.lock();
        if self.stop.is_cancelled() || options.is_none() {
            return Status::Busy;
        }
        #[cfg(feature = "scoped-dns-ffi")]
        if options
            .as_ref()
            .is_some_and(|config| config.scoped_status_only)
            && !self.host.scoped_dns.required()
        {
            self.state.lock().error = Some("scoped DNS status requires a scoped DNS host".into());
            return Status::Unsupported;
        }
        #[cfg(feature = "scoped-dns-ffi")]
        if self.host.scoped_dns.required() {
            let mut state = self.state.lock();
            if !self.host.scoped_dns.available() {
                state.error = Some("required scoped DNS host is unavailable".into());
                return Status::Unsupported;
            }
            state.error = None;
        }
        if ACTIVE.swap(true, Ordering::AcqRel) {
            return Status::Busy;
        }
        let config = options.take().expect("checked options under lock");
        let engine = Arc::clone(self);
        match std::thread::Builder::new()
            .name("meowz-engine".into())
            .spawn(move || {
                let result = run_with_logging(&engine, config);
                // Close admission before retiring host callbacks. A setter
                // holds the same lane when publishing a new scope.
                {
                    let _state = engine.state.lock();
                    engine.stop.cancel();
                }
                if result.is_err() {
                    meowz_common::logbook::engine_stopped(meowz_common::logbook::Stop::Failed(
                        "embedded engine failed",
                    ));
                } else {
                    meowz_common::logbook::engine_stopped(meowz_common::logbook::Stop::Requested(
                        "host",
                    ));
                }
                meowz_common::traffic_ledger::uninstall();
                meowz_common::logbook::uninstall();
                engine.host.retire();
                #[cfg(target_os = "android")]
                meowz_common::clear_socket_protector();
                ACTIVE.store(false, Ordering::Release);
                engine.finish(result.err());
            }) {
            Ok(_) => Status::Ok,
            Err(error) => {
                ACTIVE.store(false, Ordering::Release);
                self.finish(Some(anyhow::anyhow!("start engine worker: {error}")));
                Status::Failed
            }
        }
    }

    pub(crate) fn request_stop(&self) {
        {
            let _guard = self.state.lock();
            #[cfg(feature = "scoped-dns-ffi")]
            self.host.scoped_dns.revoke(|| {
                if let Some(ready) = &_guard.ready {
                    ready.tunnel.resolver().retire_reply_epoch();
                }
            });
            self.stop.cancel();
        }
        self.host.dns.expire();
        if self.options.lock().take().is_some() {
            self.finish(None);
        }
    }

    fn finish(&self, error: Option<anyhow::Error>) {
        let mut state = self.state.lock();
        self.stop.cancel();
        state.ready = None;
        state.stopped =
            Some(error.as_ref().map_or(
                Status::Ok,
                |failure| match crate::diagnostics::config_status(failure) {
                    Status::Invalid => Status::Failed,
                    status => status,
                },
            ));
        state.error = error.map(|failure| format!("{failure:#}"));
        self.notify_waiters();
    }

    pub(crate) fn notify_waiters(&self) {
        let mut generation = self.notification_generation.lock();
        *generation = generation.wrapping_add(1);
        self.changed.notify_all();
    }

    pub(crate) fn wait_for_state(
        &self,
        timeout_ms: u32,
        result: impl Fn(&State) -> Option<Status>,
    ) -> Status {
        self.wait_for_result(timeout_ms, |deadline| {
            let state = match deadline {
                Some(deadline) => self.state.try_lock_until(deadline),
                None => self.state.try_lock(),
            }?;
            result(&state)
        })
    }

    pub(crate) fn wait_for_result(
        &self,
        timeout_ms: u32,
        result: impl Fn(Option<Instant>) -> Option<Status>,
    ) -> Status {
        if timeout_ms == 0 {
            return result(None).unwrap_or(Status::Timeout);
        }
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            let Some(generation) = self.notification_generation.try_lock_until(deadline) else {
                return Status::Timeout;
            };
            let observed = *generation;
            drop(generation);
            if let Some(status) = result(Some(deadline)) {
                return status;
            }
            // The condvar only reacquires this short-lived notification
            // lock. Persistence callbacks can hold the state lock.
            let Some(mut generation) = self.notification_generation.try_lock_until(deadline) else {
                return Status::Timeout;
            };
            if Instant::now() >= deadline {
                return Status::Timeout;
            }
            if *generation == observed
                && self
                    .changed
                    .wait_until(&mut generation, deadline)
                    .timed_out()
            {
                return Status::Timeout;
            }
        }
    }

    pub(crate) fn wait(&self, wait_ready: bool, timeout_ms: u32) -> Status {
        self.wait_for_state(timeout_ms, |state| {
            if let Some(status) = state.stopped {
                return Some(if wait_ready && status == Status::Ok {
                    Status::Closed
                } else {
                    status
                });
            }
            (wait_ready && state.ready.is_some() && !self.stop.is_cancelled()).then_some(Status::Ok)
        })
    }
}

fn run_with_logging(engine: &Engine, options: Options) -> anyhow::Result<()> {
    let raw = meowz_config::parse_raw_yaml(&options.yaml).context("parse engine configuration")?;
    let level = match raw.log_level.as_deref() {
        Some("debug") => "debug",
        Some("warning" | "warn") => "warn",
        Some("error") => "error",
        Some("silent") => "off",
        _ => "info",
    };
    let (logs, _) = broadcast::channel(256);
    let dispatch = tracing::Dispatch::new(
        tracing_subscriber::registry()
            .with(EnvFilter::new(level))
            .with(meowz_api::log_stream::LogBroadcastLayer { tx: logs.clone() }),
    );
    tracing::dispatcher::with_default(&dispatch, || {
        let worker_dispatch = dispatch.clone();
        let runtime: Runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .on_thread_start(move || {
                LOG_DISPATCH.with(|slot| {
                    *slot.borrow_mut() = Some(tracing::dispatcher::set_default(&worker_dispatch));
                });
            })
            .on_thread_stop(|| LOG_DISPATCH.with(|slot| drop(slot.borrow_mut().take())))
            .build()
            .context("start engine runtime")?;
        runtime.block_on(run(engine, options, raw, logs))
    })
}

async fn run(
    engine: &Engine,
    options: Options,
    raw: meowz_config::raw::RawConfig,
    logs: broadcast::Sender<meowz_api::log_stream::LogMessage>,
) -> anyhow::Result<()> {
    #[cfg(feature = "scoped-dns-ffi")]
    if options.host.scoped_dns.required() {
        crate::scoped_dns::validate_startup(&options, &raw)?;
    }
    let home = options
        .home
        .canonicalize()
        .context("open MeowZ data directory")?;
    ensure!(home.is_dir(), "MeowZ data path is not a directory");
    let prepared_geoip = if options.dns_checks.require_geoip {
        meowz_config::prepare_required_fallback_geoip(&raw, &home, options.fallback_geoip.as_ref())?
    } else {
        None
    };
    meowz_common::set_home_dir(home.clone());
    ensure!(
        meowz_common::meowz_home_dir().as_ref() == Some(&home),
        "MeowZ data directory is process-scoped"
    );

    #[cfg(target_os = "android")]
    {
        let protector = Arc::clone(&options.host);
        meowz_common::set_socket_protector(protector);
    }

    meowz_common::logbook::apply(meowz_config::raw::RawLogbook::enabled(raw.logbook.as_ref()));
    options.traffic_context.apply();
    meowz_common::traffic_ledger::apply(
        meowz_config::raw::RawTrafficLedger::enabled(raw.traffic_ledger.as_ref()),
        meowz_config::raw::RawTrafficLedger::options(raw.traffic_ledger.as_ref()),
    );
    let keepalive = meowz_config::resolve_outbound_tcp_keepalive(&raw)?;
    meowz_common::dial::set_tcp_concurrent(meowz_config::effective_tcp_concurrent(
        raw.tcp_concurrent,
    ));
    meowz_common::set_outbound_tcp_keepalive(keepalive);
    meowz_proxy::health::set_unified_delay(raw.unified_delay.unwrap_or(false));

    let owner_lookup = options.owner_lookup.map(|callback| {
        meowz_common::process_lookup::enable_inbound_process_info();
        Arc::new(crate::owner::Lookup::new(
            Arc::clone(&options.host),
            callback,
        )) as Arc<dyn meowz_tunnel::ConnectionOwnerLookup>
    });
    let config = tokio::select! {
        config = meowz_config::build_embedded_config_with_dns(
            raw, &home, PROVIDER_STARTUP_WINDOW, options.dns_checks.proxy,
            prepared_geoip.as_ref(),
        ) => {
            config.context("build engine configuration")?
        }
        () = engine.stop.cancelled() => return Ok(()),
    };
    #[cfg(feature = "scoped-dns-ffi")]
    if options.host.scoped_dns.required() {
        config
            .dns
            .resolver
            .set_scoped_dns(Arc::clone(&options.host) as Arc<dyn meowz_dns::ScopedDns>)
            .map_err(anyhow::Error::msg)?;
    }
    #[cfg(target_os = "android")]
    let profile_mixed = crate::mixed::MixedPlan::from_config(&config)?;
    let mut tunnel = Tunnel::new_with_policy_and_owner(
        Arc::clone(&config.dns.resolver_slot),
        config.direct_policy.clone(),
        owner_lookup,
    );
    tunnel.set_dns_proxy_checks(options.dns_checks.proxy);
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
    tunnel.reconcile_health_checks(&meowz_config::extract_health_check_specs_with_default(
        config.raw.proxy_groups.as_deref().unwrap_or(&[]),
        config.general.health_check_lazy,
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

    config.dropped_providers.record();
    let mut controller_listeners = Vec::with_capacity(2);
    let mut controller_ports = [0; 2];
    for (slot, settings) in controller_ports
        .iter_mut()
        .zip([options.controller, options.dashboard])
    {
        let Some((requested_port, credential)) = settings else {
            continue;
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, requested_port));
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .with_context(|| format!("bind loopback controller {address}"))?;
        *slot = listener.local_addr()?.port();
        controller_listeners.push((listener, credential));
    }

    // All requested endpoints are bound. Only a live generation may take
    // ownership of persistent pools, never a validate-only profile.
    config.dns.resolver.activate_fake_ip_persistence();
    let mut controllers = tokio::task::JoinSet::new();
    for (listener, credential) in controller_listeners {
        #[cfg(feature = "scoped-dns-ffi")]
        if options.scoped_status_only {
            let host = Arc::downgrade(&options.host);
            let stop = engine.stop.clone();
            controllers.spawn(meowz_api::serve_scoped_dns_status(
                listener,
                credential,
                move || {
                    !stop.is_cancelled()
                        && host
                            .upgrade()
                            .is_some_and(|host| host.scoped_dns.status_available())
                },
                engine.stop.clone().cancelled_owned(),
            ));
            continue;
        }
        let server = ApiServer::new_with_lan_acl(
            tunnel.clone(),
            Some(listener.local_addr()?),
            Some(credential),
            config.api.cors.clone(),
            None,
            Arc::clone(&raw),
            logs.clone(),
            Arc::clone(&proxies),
            Arc::clone(&rules),
            Arc::clone(&rule_refresh),
            Arc::clone(&proxy_refresh),
            Vec::new(),
            None,
            None,
            Arc::default(),
            config.provider_dialer_registry.clone(),
            None,
            Arc::clone(&config.listeners.lan_acl_slot),
        )
        .with_managed_effective_config();
        controllers.spawn(async move { server.serve_on(listener).await });
    }

    meowz_common::logbook::engine_started("embedded configuration");
    {
        let mut state = engine.state.lock();
        state.dns_revision = 1;
        state.ready = Some(Ready {
            tunnel: tunnel.clone(),
            runtime: Handle::current(),
            #[cfg(target_os = "android")]
            profile_mixed,
            port: controller_ports[0],
            dashboard_port: controller_ports[1],
            resources: home,
            dns_checks: options.dns_checks,
            fallback_geoip: Arc::new(Mutex::new(if options.dns_checks.require_geoip {
                prepared_geoip.or(options.fallback_geoip)
            } else {
                meowz_config::PreparedFallbackGeoIp::from_resolver(&config.dns.resolver)
            })),
            raw,
            proxies: Arc::clone(&proxies),
            rule_providers: rules,
        });
        engine.notify_waiters();
    }
    meowz_config::proxy_provider::spawn_deferred_initial_fetches(&proxies);

    let controller_error = tokio::select! {
        () = engine.stop.cancelled() => None,
        Some(outcome) = controllers.join_next() => {
            // The status server can finish its graceful shutdown before
            // this task observes the same stop signal.
            if options.scoped_status_only && engine.stop.is_cancelled() {
                None
            } else {
                Some(io::Error::other(format!("controller exited: {outcome:?}")))
            }
        }
    };
    controllers.shutdown().await;
    let attachment = {
        let state = engine.state.lock();
        engine.stop.cancel();
        state.attachment.clone()
    };
    if let Some(attachment) = attachment {
        let mut state = attachment.state.subscribe();
        let _ = state
            .wait_for(|state| matches!(state, AttachmentState::Stopped(_)))
            .await;
    }
    tunnel.statistics().close_all_connections();
    tunnel.close_all_udp_sessions();
    // Do not hold engine.state across storage I/O or delay stop requests.
    let resolver = tunnel.resolver();
    tokio::task::spawn_blocking(move || resolver.shutdown_fake_ip())
        .await?
        .context("persist embedded fake-IP mappings at shutdown")?;
    controller_error.map_or(Ok(()), |error| Err(error.into()))
}

#[derive(Clone, Copy)]
pub(crate) enum AttachmentState {
    Starting,
    Ready,
    // The forwarding result is known, but the exit callback may still run.
    Finishing(Status),
    Stopped(Status),
}

pub(crate) fn attachment_state() -> watch::Sender<AttachmentState> {
    watch::channel(AttachmentState::Starting).0
}
