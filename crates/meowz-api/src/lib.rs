//! REST API server (Axum) for the MeowZ proxy kernel.
//!
//! Runtime control of proxies, rules, connections, config, traffic, and DNS,
//! plus the built-in web dashboard.

#[cfg(feature = "adaptive")]
mod adaptive;
#[cfg(feature = "http-capture")]
mod capture;
pub mod cors;
#[cfg(feature = "embedded-runtime")]
pub mod embedded_runtime;
pub mod endpoint;
pub mod external_ui;
pub use external_ui::ExternalUiConfig;
pub mod log_stream;
mod logbook;
#[cfg(feature = "probe")]
pub mod probe;
mod route_check;
pub mod routes;
pub use routes::ControllerPeerIp;
mod storage;
pub use storage::{UiStorage, UiStorageSlot};
mod traffic_ledger;
pub mod ui;

use dashmap::DashMap;
use log_stream::LogMessage;
use meowz_config::{
    proxy_provider::ProxyProvider, raw::RawConfig, rule_provider::RuleProvider, NamedListener,
};
use meowz_tunnel::Tunnel;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::{info, warn};

/// Serve the embedded scoped DNS availability probe on its own loopback listener.
pub async fn serve_scoped_dns_status(
    listener: tokio::net::TcpListener,
    credential: String,
    available: impl Fn() -> bool + Clone + Send + Sync + 'static,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    use axum::{
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::get,
        Json, Router,
    };

    if !listener.local_addr()?.ip().is_loopback() || credential.len() < 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "scoped DNS status requires a loopback listener and credential",
        ));
    }
    let credential: Arc<str> = credential.into();
    let status = get(move |headers: HeaderMap| {
        let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
        let authorized = authorization
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| routes::token_matches(token, &credential))
            && authorization.next().is_none();
        let response = if authorized {
            Json(serde_json::json!({"available": available()})).into_response()
        } else {
            StatusCode::UNAUTHORIZED.into_response()
        };
        std::future::ready((
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::CONNECTION, "close"),
            ],
            response,
        ))
    })
    .head(|| async { StatusCode::METHOD_NOT_ALLOWED });

    axum::serve(listener, Router::new().route("/scoped-dns/status", status))
        .with_graceful_shutdown(shutdown)
        .await
}

/// How long to wait for the TUN readiness signal (device creation + stack
/// init + child-task setup) before treating the listener as failed to
/// start. Shared between the startup path (`meowz/src/main.rs`) and the
/// config-reload path (`routes.rs::spawn_tun_from_raw`) so the two don't
/// drift.
///
/// Setup *failures* return immediately via `TunReady::Failed` — this bound
/// only covers genuine hangs and legitimately slow startups: wintun adapter
/// creation, first-time driver install, and the PowerShell DNS backup/set
/// can together take minutes on slow Windows machines (5 s and 30 s both
/// proved too aggressive there; 300 s measured comfortable in practice).
/// Trade-off to be aware of: the config-reload path awaits this inside the
/// `CONFIG_MUTATION` lane, so a hung startup blocks every config-mutation
/// API call for the full duration — including `POST /api/config/save`,
/// which queues behind the same lane (issue #543). The stop/restart side
/// adds its own lane-held wait: `DnsGuard::drop` runs the Windows
/// PowerShell DNS restore synchronously on the listener task before
/// `stop_tun`'s 10 s reap bound even applies.
pub const TUN_STARTUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Map a parsed `TunConfig` onto a `TunListenerConfig`. Shared between the
/// startup path (`meowz/src/main.rs`) and the config-reload path
/// (`routes.rs::spawn_tun_from_raw`) so the two don't drift.
#[cfg(feature = "listener-tun")]
pub fn tun_config_to_listener_config(
    tun: &meowz_config::TunConfig,
) -> meowz_listener::TunListenerConfig {
    meowz_listener::TunListenerConfig {
        device: tun.device.clone(),
        mtu: tun.mtu,
        inet4_address: tun.inet4_address,
        inet6_address: tun.inet6_address,
        auto_route: tun.auto_route,
        route_exclude_address: tun.route_exclude_address.clone(),
        route_scope: match tun.route_mode {
            meowz_config::TunRouteMode::FakeIp => meowz_listener::TunRouteScope::FakeIp,
            meowz_config::TunRouteMode::Global => meowz_listener::TunRouteScope::Global,
        },
        outbound_interface: tun.outbound_interface.clone(),
        dns_hijack: tun.dns_hijack,
        udp_timeout: tun.udp_timeout,
        max_connections: tun.max_connections,
        stack: match tun.stack {
            meowz_config::TunStack::Lwip => meowz_listener::TunStack::Lwip,
            meowz_config::TunStack::System => meowz_listener::TunStack::System,
        },
    }
}

/// The TUN listener's outbound-interface binding — or an uninhabited
/// stand-in in builds without the `listener-tun` feature, where no TUN
/// (and so no global route scope) can run.
#[cfg(feature = "listener-tun")]
pub(crate) type OutboundBinding = meowz_listener::OutboundBinding;
#[cfg(not(feature = "listener-tun"))]
pub(crate) type OutboundBinding = std::convert::Infallible;

/// A `tun.auto-route: global` outbound-interface binding installed for a
/// configuration *before* its first dial (issue #695), as returned by
/// [`preinstall_global_route_binding`]. Holding it keeps the binding in
/// effect; handing it to the TUN listener the configuration spawns keeps it
/// in effect for as long as the listener's routes exist; dropping it gives
/// it up, which restores the binding of a still-running older owner (the
/// previous configuration's listener) or clears it when there is none.
#[must_use = "dropping it gives the pre-installed binding up immediately"]
#[derive(Debug, Default)]
pub struct PreinstalledBinding {
    binding: Option<OutboundBinding>,
    interface_changed: bool,
    #[cfg(feature = "listener-tun")]
    _publication: Option<meowz_common::route_check::Publication>,
}

impl PreinstalledBinding {
    /// Whether a binding was installed: the configuration selects an
    /// enabled TUN with `auto-route: global` and the install succeeded.
    pub fn is_installed(&self) -> bool {
        self.binding.is_some()
    }

    /// Whether installing the binding changed the interface in effect —
    /// none was bound (`None → Some(Y)`) or another one was
    /// (`Some(X) → Some(Y ≠ X)`). Sockets and pooled sessions created
    /// before such a transition are not bound to `Y`: they stay unbound
    /// (or bound to `X`) for life, and once global routes steer through
    /// the TUN their traffic can loop into it. `false` when nothing was
    /// installed. Read before installing, so a mutation must evaluate it
    /// under the `CONFIG_MUTATION` lane it installed in.
    pub fn interface_changed(&self) -> bool {
        self.interface_changed
    }

    /// The binding, for `TunListener::with_outbound_binding`.
    #[cfg(feature = "listener-tun")]
    pub fn into_binding(self) -> Option<meowz_listener::OutboundBinding> {
        self.binding
    }

    /// Move the binding out (into a TUN listener) while keeping
    /// [`Self::interface_changed`] readable.
    pub(crate) fn take_binding(&mut self) -> Option<OutboundBinding> {
        self.binding.take()
    }
}

/// When [`preinstall_global_route_binding`] runs — which arm of `raw` may
/// select the binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreinstallScope {
    /// Process startup: the sole effective TUN may come from the `tun:`
    /// section or a named `listeners: type: tun` entry — both are
    /// consulted, `tun:` first
    /// ([`meowz_config::named_tun_global_route_interface`]).
    Startup,
    /// A live-config mutation (PUT/PATCH and every candidate commit): only
    /// the `tun:` section may install. A staged named entry takes effect on
    /// the next boot — installing its interface now would retarget live
    /// egress for a device that does not run (and may never run). And
    /// while a named TUN owns the running slot, no mutation may displace
    /// its binding at all.
    Mutation { named_tun_running: bool },
}

/// Install the `tun.auto-route: global` outbound-interface binding for `raw`
/// before anything dials on its behalf (issue #695).
///
/// The binding is per-socket and applied at creation, so a socket opened
/// before it exists stays unbound for life and loops into the TUN once the
/// split default routes go in. Every dial a configuration triggers before
/// its TUN listener comes up must therefore see the binding already: at
/// startup the config build's ECH / provider / geodata fetches and
/// everything `run()` starts ahead of the listener; on a config reload
/// (`PUT /configs` and every other mutation that commits a candidate) the
/// candidate's ECH pre-resolution, the rebuild's provider fetches with the
/// new adapters, the DNS rebuild, and any dial routed through the new
/// adapters once the route swap publishes them. The (re)spawned listener
/// adopts the returned binding (`TunListener::with_outbound_binding`)
/// instead of installing its own, so the binding stays in effect without
/// a gap across a listener restart.
///
/// The registry is owner-aware (`meowz_common::OutboundIfaceGuard`): this
/// install supersedes a running listener's binding without invalidating it.
/// If the mutation is rejected the returned value is dropped and the
/// listener's binding is back in effect; if it commits a restart, the old
/// listener's teardown does not disturb this one.
///
/// A no-op (default value) unless `raw` and `scope` select an enabled TUN
/// in global route scope (`auto-route` unset, `true` or `global`) —
/// TUN-off, fake-IP-scope and `auto-route: false` configs are untouched.
/// An install failure is not fatal here: the listener retries before it
/// touches any route and fails closed with the same error, exactly as
/// before, and until then no global route exists for a socket to loop on.
/// API callers must hold the `CONFIG_MUTATION` lane (the registry's
/// before/after comparison and the install must not interleave with a
/// sibling mutation's).
#[cfg(feature = "listener-tun")]
pub fn preinstall_global_route_binding(
    raw: &RawConfig,
    scope: PreinstallScope,
) -> PreinstalledBinding {
    match try_preinstall_global_route_binding(raw, scope) {
        Ok(binding) => binding,
        Err(error) => {
            tracing::debug!(
                "early outbound-interface binding failed ({error}); the TUN listener retries \
                 before installing routes"
            );
            PreinstalledBinding::default()
        }
    }
}

#[cfg(feature = "listener-tun")]
fn try_preinstall_global_route_binding(
    raw: &RawConfig,
    scope: PreinstallScope,
) -> std::io::Result<PreinstalledBinding> {
    let Some(iface) = requested_global_route_interface(raw, scope) else {
        return Ok(PreinstalledBinding::default());
    };
    let publication = matches!(scope, PreinstallScope::Mutation { .. })
        .then(meowz_common::route_check::publishing);
    let previous = meowz_common::outbound_interface();
    let binding = meowz_listener::OutboundBinding::install(iface.as_deref())?;
    Ok(PreinstalledBinding {
        interface_changed: previous.as_deref() != Some(binding.interface()),
        binding: Some(binding),
        _publication: publication,
    })
}

/// Mutations must not wait for a default route while holding CONFIG_MUTATION.
/// On Linux a requested-but-failed binding is an admission error, not an
/// empty successful binding (meaning no binding was requested).
#[cfg_attr(
    not(all(target_os = "linux", feature = "listener-tun")),
    allow(
        clippy::unnecessary_wraps,
        reason = "API mutation handlers share the fallible Linux TUN admission contract"
    )
)]
pub(crate) fn preinstall_mutation_binding(
    raw: &RawConfig,
    named_tun_running: bool,
) -> std::io::Result<PreinstalledBinding> {
    let scope = PreinstallScope::Mutation { named_tun_running };
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    return try_preinstall_global_route_binding(raw, scope);
    #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
    Ok(preinstall_global_route_binding(raw, scope))
}

#[cfg(feature = "listener-tun")]
fn requested_global_route_interface(
    raw: &RawConfig,
    scope: PreinstallScope,
) -> Option<Option<String>> {
    match scope {
        PreinstallScope::Startup => meowz_config::global_route_outbound_interface(raw.tun.as_ref())
            .or_else(|| meowz_config::named_tun_global_route_interface(raw)),
        PreinstallScope::Mutation {
            named_tun_running: false,
        } => meowz_config::global_route_outbound_interface(raw.tun.as_ref()),
        // A running named TUN owns its binding until restart.
        PreinstallScope::Mutation {
            named_tun_running: true,
        } => None,
    }
}

/// Linux process startup: finish binding before *any* outbound dial.
/// Unlike an API mutation, startup has no existing listener that can
/// keep serving while physical routing is unavailable.
#[cfg(all(target_os = "linux", feature = "listener-tun"))]
pub async fn wait_for_startup_global_route_binding(
    raw: &RawConfig,
) -> std::io::Result<Option<meowz_listener::OutboundBinding>> {
    wait_for_startup_global_route_binding_with_wait(
        raw,
        meowz_listener::tun::StartupRouteWait::Limited,
    )
    .await
}

/// Linux-only startup wait for embedders that explicitly opt into remaining offline.
#[cfg(all(target_os = "linux", feature = "listener-tun"))]
pub async fn wait_for_startup_global_route_binding_with_wait(
    raw: &RawConfig,
    wait: meowz_listener::tun::StartupRouteWait,
) -> std::io::Result<Option<meowz_listener::OutboundBinding>> {
    let Some(iface) = requested_global_route_interface(raw, PreinstallScope::Startup) else {
        return Ok(None);
    };
    meowz_listener::OutboundBinding::install_for_startup_with_wait(iface.as_deref(), wait)
        .await
        .map(Some)
}

/// Without the `listener-tun` feature no TUN can run, so there is never a
/// global-route binding to install.
#[cfg(not(feature = "listener-tun"))]
pub fn preinstall_global_route_binding(
    _raw: &RawConfig,
    _scope: PreinstallScope,
) -> PreinstalledBinding {
    PreinstalledBinding::default()
}

/// Which cargo feature a listener type needs, when the running binary did
/// not compile it. The gate is injected by the embedder (`meowz` knows
/// its own feature set); the API alone cannot observe the binary's cargo
/// features.
pub type ListenerGate = fn(&meowz_config::ListenerSpec) -> Option<&'static str>;

/// Default gate before [`set_listener_gate`] runs, and permanently for
/// tests/embedders that never install one: report every listener type
/// supported, preserving the pre-gate behaviour.
pub fn permissive_listener_gate(_spec: &meowz_config::ListenerSpec) -> Option<&'static str> {
    None
}

/// The feature set is a property of the compiled binary, not of an
/// `ApiServer` instance — a process-global cell is the honest shape.
static LISTENER_GATE: std::sync::OnceLock<ListenerGate> = std::sync::OnceLock::new();

/// Install the binary's real listener-feature set (meowz calls this at
/// startup). A second install keeps the first — the binary's features do
/// not change at runtime. Tests must not install a gate: `OnceLock` makes
/// it process-global, so one test's install would leak into every
/// sibling.
pub fn set_listener_gate(gate: ListenerGate) {
    let _ = LISTENER_GATE.set(gate);
}

/// The installed gate, or [`permissive_listener_gate`] when none was.
pub fn listener_gate() -> ListenerGate {
    LISTENER_GATE
        .get()
        .copied()
        .unwrap_or(permissive_listener_gate)
}

pub type ListenerValidator = fn(&[meowz_config::NamedListener]) -> Result<(), anyhow::Error>;

pub fn permissive_listener_validator(
    _listeners: &[meowz_config::NamedListener],
) -> Result<(), anyhow::Error> {
    Ok(())
}

static LISTENER_VALIDATOR: std::sync::OnceLock<ListenerValidator> = std::sync::OnceLock::new();

pub fn set_listener_validator(validator: ListenerValidator) {
    let _ = LISTENER_VALIDATOR.set(validator);
}

pub fn listener_validator() -> ListenerValidator {
    LISTENER_VALIDATOR
        .get()
        .copied()
        .unwrap_or(permissive_listener_validator)
}

/// Fail when `named` declares a listener type the running binary cannot
/// serve, per `gate`.
///
/// Listener implementations are cargo-feature-gated (ADR-0007 size caps).
/// Before this check a missing feature only produced a startup `warn!`
/// and the declared port simply never listened — `-t` reported
/// "Configuration test passed" on a config whose inbound was dead on
/// arrival. Unknown *type names* already hard-error at parse; a
/// known-but-uncompiled type is the same severity (the listener cannot
/// exist), so it errors too.
///
/// Called by `meowz -t` and the startup path after `load_config`, and by
/// the `PUT /configs` gate (on `resolve_named_listeners`' output) so a
/// persisted `listeners:` section cannot wedge the next boot — unless
/// `force` is set, which logs-and-commits by design.
pub fn ensure_listeners_supported(
    named: &[NamedListener],
    gate: ListenerGate,
) -> Result<(), anyhow::Error> {
    let missing: Vec<String> = named
        .iter()
        .filter_map(|l| {
            gate(&l.spec).map(|feature| {
                format!(
                    "'{}' (type {}, needs feature '{feature}')",
                    l.name,
                    l.spec.type_name()
                )
            })
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "listener(s) require cargo features this build lacks: {} — \
         rebuild with the named feature(s) or remove the listener entries",
        missing.join(", ")
    )
}

/// Checks whether a configured listener index has a running listener.
pub type ListenerStatus = Arc<dyn Fn(usize) -> bool + Send + Sync>;

pub struct ApiServer {
    /// The plain `external-controller` TCP address, when configured — the
    /// only endpoint whose bind is startup-fatal (issue #974).
    listen_addr: Option<SocketAddr>,
    /// The shared router state built once in [`Self::new`]: every
    /// configured transport — plain TCP, `external-controller-tls`,
    /// `external-controller-unix`, `external-controller-pipe` — serves a
    /// clone of the router over this one `AppState` (issue #974).
    state: Arc<routes::AppState>,
    config_revision: Option<Arc<meowz_config::ConfigFileRevision>>,
    listener_status: Option<ListenerStatus>,
}

impl ApiServer {
    #[allow(
        clippy::too_many_arguments,
        reason = "startup wiring funnel: every arg is an independently owned \
                  runtime handle assembled in main; bundling them into a \
                  params struct would only rename the same arity"
    )]
    pub fn new(
        tunnel: Tunnel,
        listen_addr: Option<SocketAddr>,
        secret: Option<String>,
        cors: meowz_config::ApiCorsConfig,
        config_path: Option<String>,
        raw_config: Arc<RwLock<RawConfig>>,
        log_tx: broadcast::Sender<LogMessage>,
        proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
        rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
        rule_provider_refresh: Arc<meowz_config::rule_provider_refresh::RefreshSupervisor>,
        proxy_provider_refresh: Arc<
            meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
        >,
        listeners: Vec<NamedListener>,
        external_ui: Option<&std::path::Path>,
        dns_server: Arc<RwLock<Option<routes::DnsServerHandle>>>,
        provider_dialer_registry: meowz_proxy::dialer::ProxyRegistry,
        ntp_reconcile: Option<routes::NtpReconcile>,
    ) -> Self {
        Self::new_with_lan_acl(
            tunnel,
            listen_addr,
            secret,
            cors,
            config_path,
            raw_config,
            log_tx,
            proxy_providers,
            rule_providers,
            rule_provider_refresh,
            proxy_provider_refresh,
            listeners,
            external_ui,
            None,
            dns_server,
            provider_dialer_registry,
            ntp_reconcile,
            meowz_common::new_lan_acl_slot(Arc::new(meowz_common::LanAcl::allow_all())),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "startup wiring funnel: every arg is an independently owned \
                  runtime handle assembled in main; bundling them into a \
                  params struct would only rename the same arity"
    )]
    pub fn new_with_ui_name(
        tunnel: Tunnel,
        listen_addr: Option<SocketAddr>,
        secret: Option<String>,
        cors: meowz_config::ApiCorsConfig,
        config_path: Option<String>,
        raw_config: Arc<RwLock<RawConfig>>,
        log_tx: broadcast::Sender<LogMessage>,
        proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
        rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
        rule_provider_refresh: Arc<meowz_config::rule_provider_refresh::RefreshSupervisor>,
        proxy_provider_refresh: Arc<
            meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
        >,
        listeners: Vec<NamedListener>,
        external_ui: Option<&std::path::Path>,
        external_ui_name: Option<&str>,
        dns_server: Arc<RwLock<Option<routes::DnsServerHandle>>>,
        provider_dialer_registry: meowz_proxy::dialer::ProxyRegistry,
        ntp_reconcile: Option<routes::NtpReconcile>,
    ) -> Self {
        Self::new_with_lan_acl(
            tunnel,
            listen_addr,
            secret,
            cors,
            config_path,
            raw_config,
            log_tx,
            proxy_providers,
            rule_providers,
            rule_provider_refresh,
            proxy_provider_refresh,
            listeners,
            external_ui,
            external_ui_name,
            dns_server,
            provider_dialer_registry,
            ntp_reconcile,
            meowz_common::new_lan_acl_slot(Arc::new(meowz_common::LanAcl::allow_all())),
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "startup wiring funnel: every arg is an independently owned \
                  runtime handle assembled in main; bundling them into a \
                  params struct would only rename the same arity"
    )]
    pub fn new_with_lan_acl(
        tunnel: Tunnel,
        listen_addr: Option<SocketAddr>,
        secret: Option<String>,
        cors: meowz_config::ApiCorsConfig,
        config_path: Option<String>,
        raw_config: Arc<RwLock<RawConfig>>,
        log_tx: broadcast::Sender<LogMessage>,
        proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
        rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
        rule_provider_refresh: Arc<meowz_config::rule_provider_refresh::RefreshSupervisor>,
        proxy_provider_refresh: Arc<
            meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
        >,
        listeners: Vec<NamedListener>,
        external_ui: Option<&std::path::Path>,
        external_ui_name: Option<&str>,
        dns_server: Arc<RwLock<Option<routes::DnsServerHandle>>>,
        provider_dialer_registry: meowz_proxy::dialer::ProxyRegistry,
        ntp_reconcile: Option<routes::NtpReconcile>,
        lan_acl_slot: meowz_common::LanAclSlot,
    ) -> Self {
        Self {
            listen_addr,
            listener_status: None,
            config_revision: None,
            state: Arc::new(routes::AppState {
                tunnel,
                secret,
                config_path,
                raw_config,
                log_tx,
                proxy_providers,
                rule_providers,
                rule_provider_refresh,
                proxy_provider_refresh,
                listeners,
                external_ui: resolve_external_ui(external_ui, external_ui_name),
                traffic_feed: Default::default(),
                dns_server,
                ui_storage: Default::default(),
                provider_dialer_registry,
                ntp_reconcile,
                managed_effective_config: false,
                managed_fallback_geoip: None,
                lan_acl_slot,
                listener_gate: None,
                cors,
            }),
        }
    }

    /// Keep full configuration replacement, effective DNS configuration and
    /// network listener lifecycle under the embedder's control.
    #[must_use]
    pub fn with_managed_effective_config(mut self) -> Self {
        Arc::get_mut(&mut self.state)
            .expect("managed configuration must be installed before constructing the API router")
            .managed_effective_config = true;
        self
    }

    /// Replace the shutdown cancellation token watched by streaming handlers
    /// and the traffic sampler.
    #[must_use]
    pub fn with_shutdown_token(mut self, token: tokio_util::sync::CancellationToken) -> Self {
        Arc::get_mut(&mut self.state)
            .expect("shutdown token must be installed before constructing the API router")
            .traffic_feed
            .shutdown = token;
        self
    }

    /// Clone the shutdown cancellation token watched by streaming handlers
    /// and the traffic sampler.
    pub fn shutdown_token(&self) -> tokio_util::sync::CancellationToken {
        self.state.traffic_feed.shutdown.clone()
    }

    /// Cancel the shutdown token so active streaming handlers and the traffic
    /// sampler exit promptly.
    pub fn shutdown(&self) {
        self.state.traffic_feed.shutdown.cancel();
    }

    /// Keep the embedder's private prepared Country reader authoritative on
    /// this listener. The caller must pass the same reader used by the
    /// running resolver and by any embedder-owned DNS mode changes.
    #[must_use]
    pub fn with_managed_fallback_geoip(
        mut self,
        prepared: meowz_config::PreparedFallbackGeoIp,
    ) -> Self {
        // The server is consumed by this startup builder, before any router
        // may borrow the state. Fail loudly if called after creating one.
        Arc::get_mut(&mut self.state)
            .expect("managed resolver context must be installed before constructing the API router")
            .managed_fallback_geoip = Some(prepared);
        self
    }

    /// Share the accepted backing-file revision across daemon writers.
    #[must_use]
    pub fn with_config_revision(
        mut self,
        revision: Option<Arc<meowz_config::ConfigFileRevision>>,
    ) -> Self {
        self.config_revision = revision;
        self
    }

    #[must_use]
    pub fn with_listener_status(mut self, listener_status: ListenerStatus) -> Self {
        self.listener_status = Some(listener_status);
        self
    }

    /// A fresh router over the shared state — one per configured endpoint
    /// transport (issue #974). Routes, auth and the CORS middleware are
    /// identical on all of them.
    pub fn router(&self) -> axum::Router {
        let mut router = routes::create_router(Arc::clone(&self.state));
        if let Some(revision) = &self.config_revision {
            router = router.layer(axum::Extension(Arc::clone(revision)));
        }
        match &self.listener_status {
            Some(status) => router.layer(axum::Extension(Arc::clone(status))),
            None => router,
        }
    }

    /// Router for host-authenticated local IPC (for example, a Unix domain
    /// socket whose peer has been verified with `SO_PEERCRED`).
    ///
    /// Installs the route-check controller marker without requiring TCP
    /// `ConnectInfo<SocketAddr>`. Browser origin checks
    /// (`require_controller_origin`) remain active when no secret is set, and
    /// Bearer auth remains enforced when a secret is configured. Non-browser
    /// requests on this router (no `Origin` and no cross-site `Sec-Fetch-Site`)
    /// may use synthetic `Host` names such as `meowz.local`, while browser
    /// `Origin` and cross-site `Sec-Fetch-Site` headers remain enforced.
    ///
    /// **Never mount this router on a TCP listener.**
    pub fn trusted_local_router(&self) -> axum::Router {
        self.router()
            .layer(axum::Extension(Arc::new(
                route_check::LoopbackController::new(),
            )))
            .layer(axum::Extension(route_check::TrustedLocalPeer))
    }

    /// Bind and serve the plain `external-controller` TCP listener in one
    /// call. Kept for callers that await `run()` directly and can observe
    /// its error; embedders that spawn the serve loop should bind
    /// themselves and use [`Self::run_on`] so bind failures surface at
    /// startup instead of inside a detached task.
    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = self
            .listen_addr
            .ok_or("external-controller is not configured")?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.run_on(listener).await
    }

    /// Serve one already-bound endpoint — TLS, Unix socket or named pipe —
    /// over the shared router (issue #974). Keeps `axum` out of the
    /// embedder's hands.
    pub async fn serve_on<L>(&self, listener: L) -> std::io::Result<()>
    where
        L: axum::serve::Listener,
        L::Addr: std::fmt::Debug,
    {
        serve_erased(
            ErasedApiListener::without_peer_ip(listener),
            self.router(),
            None,
        )
        .await
    }

    /// `serve_on` for `external-controller-tls`: the router clone carries
    /// the [`routes::TlsTransport`] marker so the no-secret origin guard
    /// sees the `https` scheme the decrypted bytes can't express
    /// (issue #974). Only compiled with the `api-tls` feature.
    #[cfg(feature = "api-tls")]
    pub async fn serve_tls_on<L>(&self, listener: L) -> std::io::Result<()>
    where
        L: axum::serve::Listener<Addr = SocketAddr>,
    {
        if !self.state.has_secret() {
            if let Ok(bound) = listener.local_addr() {
                if !bound.ip().to_canonical().is_loopback() {
                    warn!(
                        "external-controller-tls on {bound} has no 'secret' configured; non-loopback clients will be rejected with 401 Unauthorized until a secret is set"
                    );
                }
            }
        }
        let full = self
            .router()
            .layer(axum::middleware::from_fn(routes::mark_tls_transport));
        let unauthed_remote = (!self.state.has_secret())
            .then(|| routes::create_unauthed_remote_router(Arc::clone(&self.state)));
        serve_erased(
            ErasedApiListener::with_socket_addr(listener),
            full,
            unauthed_remote,
        )
        .await
    }

    /// Serve on a pre-bound listener (issue #641 — the startup path binds
    /// eagerly so `EADDRINUSE` is a hard error, not a dead spawned task).
    pub async fn run_on(
        &self,
        listener: tokio::net::TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let local_addr = listener.local_addr().ok();
        let bound_addr = local_addr.or(self.listen_addr);
        if !self.state.has_secret() {
            if let Some(b) = bound_addr.filter(|b| !b.ip().to_canonical().is_loopback()) {
                warn!(
                    "external-controller on {b} has no 'secret' configured; non-loopback clients will be rejected with 401 Unauthorized until a secret is set"
                );
            }
        }
        let bound = bound_addr.map_or_else(|| "<unknown>".to_string(), |a| a.to_string());
        info!("REST API listening on {bound}");
        info!("Web UI available at http://{bound}/ui");
        let app = self.router();
        if local_addr.is_some_and(route_check::is_loopback) && self.state.auth_required() {
            let app = app.layer(axum::Extension(Arc::new(
                route_check::LoopbackController::new(),
            )));
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await?;
        } else {
            let unauthed_remote = (!self.state.has_secret())
                .then(|| routes::create_unauthed_remote_router(Arc::clone(&self.state)));
            serve_erased(
                ErasedApiListener::with_socket_addr(listener),
                app,
                unauthed_remote,
            )
            .await?;
        }
        Ok(())
    }
}

trait ApiIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> ApiIo for T {}

type BoxApiIo = Box<dyn ApiIo>;
type AcceptFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = (BoxApiIo, Option<std::net::IpAddr>)> + Send + 'a>,
>;

trait DynApiListener: Send + 'static {
    fn accept(&mut self) -> AcceptFuture<'_>;
    fn local_ip(&self) -> std::io::Result<Option<std::net::IpAddr>>;
}

struct MappedApiListener<L: axum::serve::Listener> {
    inner: L,
    peer_ip: fn(&L::Addr) -> Option<std::net::IpAddr>,
}

impl<L: axum::serve::Listener> DynApiListener for MappedApiListener<L> {
    fn accept(&mut self) -> AcceptFuture<'_> {
        let peer_ip = self.peer_ip;
        Box::pin(async move {
            let (io, addr) = self.inner.accept().await;
            let ip = peer_ip(&addr);
            (Box::new(io) as BoxApiIo, ip)
        })
    }

    fn local_ip(&self) -> std::io::Result<Option<std::net::IpAddr>> {
        self.inner.local_addr().map(|addr| (self.peer_ip)(&addr))
    }
}

struct ErasedApiListener(Box<dyn DynApiListener>);

impl ErasedApiListener {
    fn without_peer_ip<L: axum::serve::Listener>(listener: L) -> Self {
        Self(Box::new(MappedApiListener {
            inner: listener,
            peer_ip: |_| None,
        }))
    }

    fn with_socket_addr<L: axum::serve::Listener<Addr = SocketAddr>>(listener: L) -> Self {
        Self(Box::new(MappedApiListener {
            inner: listener,
            peer_ip: |addr| Some(addr.ip()),
        }))
    }
}

impl axum::serve::Listener for ErasedApiListener {
    type Io = BoxApiIo;
    type Addr = Option<std::net::IpAddr>;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        self.0.accept().await
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_ip()
    }
}

async fn serve_erased(
    listener: ErasedApiListener,
    full: axum::Router,
    unauthed_remote: Option<axum::Router>,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        PeerGatedRouter {
            full,
            unauthed_remote,
        },
    )
    .await
}

#[derive(Clone)]
struct PeerGatedRouter {
    full: axum::Router,
    unauthed_remote: Option<axum::Router>,
}

impl tower::Service<axum::serve::IncomingStream<'_, ErasedApiListener>> for PeerGatedRouter {
    type Response = axum::Router;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<axum::Router, std::convert::Infallible>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, stream: axum::serve::IncomingStream<'_, ErasedApiListener>) -> Self::Future {
        let router = match (&self.unauthed_remote, *stream.remote_addr()) {
            (Some(remote), Some(ip)) if !ip.to_canonical().is_loopback() => remote.clone(),
            _ => self.full.clone(),
        };
        std::future::ready(Ok(router))
    }
}

/// Build an [`ExternalUiConfig`] for a configured `external-ui` path.
///
/// The config is retained even when `dir` does not exist yet so `/ui/` falls
/// back to the built-in panel until `POST /upgrade/ui` populates `dir`, then
/// serves the external dashboard immediately without a restart.
fn resolve_external_ui(
    dir: Option<&std::path::Path>,
    default_subdir: Option<&str>,
) -> Option<ExternalUiConfig> {
    let dir = dir?;
    let default_subdir = default_subdir
        .filter(|s| !s.is_empty())
        .filter(|s| meowz_config::validate_external_ui_name(Some(s)).is_ok())
        .map(str::to_owned);
    if dir.is_dir() {
        info!("Serving external Web UI from {}", dir.display());
    } else {
        warn!(
            "external-ui directory {} not found; serving the built-in panel instead",
            dir.display()
        );
    }
    Some(ExternalUiConfig {
        root: dir.to_path_buf(),
        default_subdir,
    })
}
