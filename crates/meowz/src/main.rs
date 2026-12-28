// dhat heap profiling — only active when compiled with --features dhat-heap.
// The profiler writes dh_out.json on process exit; parse with dhat-viewer.
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

// mimalloc global allocator — always on for Linux (musl and gnu) to avoid both
// musl's churn-ratchet (#911) and glibc's multi-arena interior fragmentation
// under Tokio work-stealing (#1171); opt-in on Android via --features
// alloc-mimalloc. Mirrors the target-gated deps in Cargo.toml (RFC 2957).
#[cfg(all(
    not(feature = "dhat-heap"),
    feature = "alloc-mimalloc",
    any(target_os = "linux", target_os = "android")
))]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

// The combined feature build selects dhat while Cargo still enables the
// platform's mimalloc dependency.
#[cfg(all(
    feature = "dhat-heap",
    any(
        target_os = "linux",
        all(target_os = "android", feature = "alloc-mimalloc")
    )
))]
use mimalloc as _;

#[cfg(all(
    not(feature = "dhat-heap"),
    feature = "alloc-mimalloc",
    any(target_os = "linux", target_os = "android")
))]
fn reclaim_mimalloc_worker() {
    extern "C" {
        fn mi_collect(force: bool);
    }
    // SAFETY: `mi_collect` is exported by the linked `libmimalloc-sys` static
    // library and operates strictly on the calling thread's mimalloc heap.
    unsafe { mi_collect(true) };
}

#[cfg(all(not(feature = "dhat-heap"), target_os = "linux", target_env = "gnu"))]
fn reclaim_glibc_c_heap() {
    extern "C" {
        fn malloc_trim(pad: libc::size_t) -> libc::c_int;
    }
    // SAFETY: `malloc_trim(0)` is a standard glibc call returning interior
    // free pages in C arenas (BoringSSL, SQLite) to the OS.
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(all(
    not(feature = "dhat-heap"),
    not(feature = "alloc-mimalloc"),
    target_os = "linux",
    target_env = "gnu"
))]
fn reclaim_noop_worker() {}

#[allow(
    clippy::unnecessary_wraps,
    reason = "returns None on platforms/configs without an allocator reclaim pass"
)]
fn build_memory_reclaimer() -> Option<meowz::memory_reclaim::MemoryReclaimer> {
    #[cfg(all(
        not(feature = "dhat-heap"),
        feature = "alloc-mimalloc",
        any(target_os = "linux", target_os = "android")
    ))]
    {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let after_workers: Option<fn()> = Some(reclaim_glibc_c_heap);
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let after_workers: Option<fn()> = None;
        Some(meowz::memory_reclaim::MemoryReclaimer::new(
            reclaim_mimalloc_worker,
            after_workers,
        ))
    }
    #[cfg(all(
        not(feature = "dhat-heap"),
        not(feature = "alloc-mimalloc"),
        target_os = "linux",
        target_env = "gnu"
    ))]
    {
        Some(meowz::memory_reclaim::MemoryReclaimer::new(
            reclaim_noop_worker,
            Some(reclaim_glibc_c_heap),
        ))
    }
    #[cfg(not(any(
        all(
            not(feature = "dhat-heap"),
            feature = "alloc-mimalloc",
            any(target_os = "linux", target_os = "android")
        ),
        all(
            not(feature = "dhat-heap"),
            not(feature = "alloc-mimalloc"),
            target_os = "linux",
            target_env = "gnu"
        )
    )))]
    {
        None
    }
}

/// Disable transparent huge pages for this process on Linux unless the operator
/// explicitly requested `MIMALLOC_ALLOW_THP=1`. `mimalloc`'s `no_thp` feature
/// suppresses `MADV_HUGEPAGE` (covering `madvise`-mode kernels), while
/// `PR_SET_THP_DISABLE` also blocks `khugepaged` on `always`-mode kernels.
fn disable_linux_thp_default() {
    #[cfg(all(target_os = "linux", not(feature = "dhat-heap")))]
    {
        if std::env::var_os("MIMALLOC_ALLOW_THP").as_deref() != Some(std::ffi::OsStr::new("1")) {
            // SAFETY: `PR_SET_THP_DISABLE` takes a boolean flag and trailing zeroes.
            unsafe {
                let _ = libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
            }
        }
    }
}

use anyhow::Context as _;
use anyhow::Result;
use clap::{Parser, Subcommand};
use dashmap::DashMap;
#[cfg(feature = "listener-tun")]
use meowz_api::tun_config_to_listener_config;
use meowz_api::ApiServer;
use meowz_config::load_config;
use meowz_config::proxy_provider::ProxyProvider;
use meowz_dns::DnsServer;
#[cfg(feature = "listener-mixed")]
use meowz_listener::MixedListener;
#[cfg(feature = "listener-shadowsocks")]
use meowz_listener::ShadowsocksListener;
use meowz_listener::SnifferRuntime;
#[cfg(feature = "listener-tproxy")]
use meowz_listener::TProxyListener;
#[cfg(feature = "listener-tun")]
use meowz_listener::TunListener;
#[cfg(feature = "listener-wireguard")]
use meowz_listener::WireGuardListener;
use meowz_tunnel::Tunnel;
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{error, info, warn};

mod ntp;
#[cfg(target_os = "windows")]
mod windows_service;

#[cfg(target_os = "linux")]
const SERVICE_NAME: &str = "meowz";

#[derive(Parser)]
#[command(name = "meowz", version = env!("MEOWZ_VERSION"), about = "A rule-based tunnel in Rust")]
struct Args {
    /// Path to configuration file
    #[arg(short = 'f', long = "config", default_value = "config.yaml")]
    config: String,

    /// Home directory
    #[arg(short = 'd', long = "directory")]
    directory: Option<String>,

    /// Test configuration and exit
    #[arg(short = 't', long = "test")]
    test: bool,

    /// Delegated configuration save, after validating the same candidate bytes.
    #[arg(long, hide = true, requires_all = ["test", "config_base"], conflicts_with = "config_string")]
    commit_config_to: Option<PathBuf>,

    #[arg(long, hide = true, requires = "commit_config_to")]
    config_base: Option<PathBuf>,

    /// Wait for the automatic physical IPv4 or IPv6 default before launching Linux global TUN.
    /// While pending no controller, listeners or capture routes are started.
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    #[arg(long)]
    wait_for_physical_route: bool,

    /// Report offline wait and bootstrap transitions to a supervising process.
    /// This Linux-only option requires an inherited, writable pipe descriptor.
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    #[arg(long, requires = "wait_for_physical_route")]
    startup_progress_fd: Option<std::os::fd::RawFd>,

    /// Allow a supervisor to cancel only an automatic top-level TUN route wait.
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    #[arg(long, requires = "startup_progress_fd")]
    startup_cancel_fd: Option<std::os::fd::RawFd>,

    /// Set geodata mode
    #[arg(short = 'm', long = "geodata-mode")]
    geodata_mode: bool,

    /// Specify base64-encoded configuration string
    #[arg(long = "config-string")]
    config_string: Option<String>,

    /// Override external UI directory
    #[arg(long = "ext-ui")]
    ext_ui: Option<String>,

    /// Override external controller address
    #[arg(long = "ext-ctl")]
    ext_ctl: Option<String>,

    /// Override external controller TLS address
    #[arg(long = "ext-ctl-tls")]
    ext_ctl_tls: Option<String>,

    /// Override external controller unix address
    #[arg(long = "ext-ctl-unix")]
    ext_ctl_unix: Option<String>,

    /// Override external controller pipe address
    #[arg(long = "ext-ctl-pipe")]
    ext_ctl_pipe: Option<String>,

    /// Override external controller routing mark
    #[arg(long = "ext-ctl-routing-mark")]
    ext_ctl_routing_mark: Option<u32>,

    /// Keep the configured Linux routing mark fixed until the process exits
    #[cfg(target_os = "linux")]
    #[arg(long)]
    pin_routing_mark: bool,

    /// Override secret for RESTful API
    #[arg(long = "secret")]
    secret: Option<String>,

    /// Read the REST API secret from a single-line file
    #[arg(long = "secret-file", conflicts_with = "secret")]
    secret_file: Option<PathBuf>,

    /// Set post-up script
    #[arg(long = "post-up")]
    post_up: Option<String>,

    /// Set post-down script
    #[arg(long = "post-down")]
    post_down: Option<String>,

    /// Specify age secret key to decrypt configuration
    #[arg(long = "age-secret-key")]
    age_secret_key: Option<String>,

    /// Disable executable SIP003 plugins (built-in plugins remain available)
    #[arg(long)]
    no_external_plugins: bool,

    /// Require HTTPS for all remote proxy and rule providers, including redirects.
    #[arg(long)]
    providers_require_https: bool,

    /// Wait limit in milliseconds per uncached remote provider phase. Zero adds no
    /// wait for unfinished downloads; already-ready results may be used. Omitted:
    /// HTTPS-only keeps its legacy 250ms budget; otherwise wait for completion.
    #[arg(long, value_parser = clap::value_parser!(u64).range(0..=60_000))]
    provider_fetch_deadline_ms: Option<u64>,

    #[command(subcommand)]
    command: Option<Command>,
}

impl Args {
    fn provider_fetch_deadline(&self) -> Option<std::time::Duration> {
        let legacy_https_budget = self.providers_require_https.then_some(250);
        self.provider_fetch_deadline_ms
            .or(legacy_https_budget)
            .map(std::time::Duration::from_millis)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Evaluate a trusted local HTTP hook against a JSON fixture
    #[cfg(all(
        feature = "surge-module",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    ScriptTest {
        script: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
    /// Send one unicast ARP reply to a selected LAN client (Linux only)
    #[cfg(target_os = "linux")]
    ArpReply {
        interface: String,
        sender: std::net::Ipv4Addr,
        target_mac: String,
        target_ip: std::net::Ipv4Addr,
    },
    /// Install as a system service
    Install {
        /// Config file path for the service
        #[arg(short = 'f', long = "config")]
        config: Option<String>,
    },
    /// Convert a rule-set file, as mihomo's `convert-ruleset`: an upstream
    /// `.mrs` (`domain` or `ipcidr`) to text, one entry per line — e.g. for
    /// inspecting the `.mrs` rule-providers OpenWrt frontends ship.
    ConvertRuleset {
        /// `domain` or `ipcidr`
        behavior: String,
        /// Source format; only `mrs` is read
        format: String,
        source: std::path::PathBuf,
        /// Output file (default: the source path with `.txt`)
        target: Option<std::path::PathBuf>,
    },
    /// Uninstall the system service
    Uninstall,
    /// Show service status
    Status,
    /// Internal entry point used by the Windows Service Control Manager
    #[cfg(target_os = "windows")]
    #[command(hide = true)]
    RunService,
}

#[cfg(all(target_os = "linux", feature = "listener-tun"))]
mod startup_progress;

enum LogTarget {
    Console,
    #[cfg(target_os = "windows")]
    WindowsService(std::path::PathBuf),
}

enum ShutdownSignal {
    Console,
    #[cfg(target_os = "windows")]
    WindowsService(tokio::sync::oneshot::Receiver<()>),
}

impl ShutdownSignal {
    /// Wait for the stop request; names what asked.
    async fn wait(self) -> Result<&'static str> {
        match self {
            Self::Console => {
                #[cfg(unix)]
                {
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => Ok("SIGINT"),
                        _ = sigterm.recv() => Ok("SIGTERM"),
                    }
                }
                #[cfg(not(unix))]
                {
                    tokio::signal::ctrl_c().await?;
                    Ok("Ctrl-C")
                }
            }
            #[cfg(target_os = "windows")]
            Self::WindowsService(receiver) => receiver
                .await
                .map(|()| "service stop")
                .map_err(|_| anyhow::anyhow!("Windows service shutdown channel closed")),
        }
    }
}

struct Logging {
    tx: tokio::sync::broadcast::Sender<meowz_api::log_stream::LogMessage>,
    #[cfg(target_os = "windows")]
    _file_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
}

type ReadyCallback = Box<dyn FnOnce() -> Result<()> + Send>;

/// Install subscriber and `log` bridge manually: `tracing_subscriber`'s
/// `init()` would register a *plain* `tracing_log::LogTracer` (and panic
/// over an already-registered logger), but dependency frame dumps must be
/// dropped before they ever become tracing events — see
/// [`meowz::log_sanitizer`]. The bridge goes in first so no record can
/// race past it during startup.
fn install_subscriber_and_log_bridge<S>(subscriber: S) -> Result<()>
where
    S: tracing::Subscriber + Send + Sync + 'static,
{
    log::set_boxed_logger(Box::new(meowz::log_sanitizer::SanitizingLogTracer::new()))
        .map_err(|e| anyhow::anyhow!("failed to install the sanitizing log bridge: {e}"))?;
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|e| anyhow::anyhow!("failed to install the tracing subscriber: {e}"))?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run_cli() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Preserve Rust's Result-returning main diagnostic on both exits.
            eprintln!("Error: {error:?}");
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            if error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(
                    <dyn std::error::Error + Send + Sync>::is::<
                        meowz_listener::tun::StartupRoutePending,
                    >,
                )
            {
                // EX_TEMPFAIL: a supervisor may wait for the physical route
                // before starting a new owned generation. No listener is up.
                return std::process::ExitCode::from(75);
            }
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_cli() -> Result<()> {
    // dhat profiler guard — must be the first local, lives for the duration of the CLI invocation.
    // Writes dh_out.json on drop. Active only when compiled with --features dhat-heap.
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    disable_linux_thp_default();

    // nyanpasu uses -v to query version (mihomo format)
    if std::env::args_os().any(|a| a == "-v") {
        println!("MeowZ {}", env!("MEOWZ_VERSION"));
        return Ok(());
    }

    let args = Args::parse();
    meowz_config::set_external_plugins_allowed(!args.no_external_plugins);
    meowz_config::set_providers_require_https(args.providers_require_https);
    meowz_config::set_provider_fetch_deadline(args.provider_fetch_deadline());

    // Hard-error on unsupported flags instead of silently ignoring them.
    if args.post_up.is_some() {
        anyhow::bail!("--post-up is not yet supported");
    }
    if args.post_down.is_some() {
        anyhow::bail!("--post-down is not yet supported");
    }
    if args.age_secret_key.is_some() {
        anyhow::bail!("--age-secret-key is not yet supported");
    }
    // `--ext-ctl-{tls,unix,pipe}` map onto the `external-controller-*`
    // overrides applied after config load (issue #974).

    // Accepted for mihomo CLI compatibility but not implemented. Frontends may
    // pass these blindly, so warn instead of bailing (tracing is not yet
    // initialized here, hence eprintln).
    if args.geodata_mode {
        eprintln!("warning: --geodata-mode is not supported and will be ignored");
    }
    if args.ext_ctl_routing_mark.is_some() {
        eprintln!("warning: --ext-ctl-routing-mark is not supported and will be ignored");
    }

    if let Some(cmd) = &args.command {
        return handle_subcommand(cmd, &args);
    }

    // SAFETY: no runtime or application-owned descriptors have been opened
    // yet. This option transfers the write end inherited across exec.
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let startup_progress = args
        .startup_progress_fd
        .map(|fd| unsafe { startup_progress::open(fd) })
        .transpose()?;
    // SAFETY: as above; the command descriptor must be the other private pipe's read end.
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let startup_cancel = args
        .startup_cancel_fd
        .map(|fd| unsafe { startup_progress::open_cancel(fd) })
        .transpose()?;
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let (Some(progress), Some(cancel)) = (&startup_progress, &startup_cancel) {
        progress.require_distinct_cancel_pipe(cancel)?;
    }
    run_application(
        args,
        &LogTarget::Console,
        ShutdownSignal::Console,
        None,
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        startup_progress,
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        startup_cancel,
    )
}

#[allow(clippy::unnecessary_wraps)] // WindowsService arm uses `?`
fn init_logging(target: &LogTarget) -> Result<Logging> {
    // LogBroadcastLayer sits on its own TRACE filter so it receives ALL events
    // (including DEBUG/TRACE) regardless of the fmt layer's EnvFilter. This
    // ensures GET /logs?level=debug works even when the console/file filter is
    // set to info. Per-connection ?level= filtering in the WS handler provides
    // client-visible suppression.
    use meowz_api::log_stream::LogBroadcastLayer;
    use tokio::sync::broadcast;
    use tracing_subscriber::filter::LevelFilter;
    use tracing_subscriber::prelude::*;

    // mihomo uses "warning"/"silent" but EnvFilter only understands "warn"/"off".
    let normalize_level = |level: &str| -> String {
        match level.to_ascii_lowercase().as_str() {
            "warning" => "warn".to_string(),
            "silent" => "off".to_string(),
            other => other.to_string(),
        }
    };

    let env_filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
    };

    match target {
        LogTarget::Console => {
            let (tx, _) = broadcast::channel(128);
            let log_layer = LogBroadcastLayer { tx: tx.clone() }.with_filter(LevelFilter::TRACE);
            let filter = env_filter();
            let log_level = log_max_level(&filter);
            let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(filter);
            let subscriber = tracing_subscriber::registry()
                .with(tracing_subscriber::fmt::layer().with_filter(filter_layer))
                .with(log_layer);
            install_subscriber_and_log_bridge(subscriber)?;
            log::set_max_level(log_level);
            meowz_api::log_stream::install_log_reloader(move |level| {
                let filter = tracing_subscriber::EnvFilter::new(normalize_level(level));
                let log_level = log_max_level(&filter);
                reload_handle.reload(filter).map_err(|e| e.to_string())?;
                log::set_max_level(log_level);
                Ok(())
            });
            Ok(Logging {
                tx,
                #[cfg(target_os = "windows")]
                _file_guard: None,
            })
        }
        #[cfg(target_os = "windows")]
        LogTarget::WindowsService(log_dir) => {
            std::fs::create_dir_all(log_dir).map_err(|e| {
                anyhow::anyhow!(
                    "failed to create Windows service log directory {}: {e}",
                    log_dir.display()
                )
            })?;
            let appender = tracing_appender::rolling::RollingFileAppender::builder()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix("meowz")
                .filename_suffix("log")
                .max_log_files(7)
                .build(log_dir)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "failed to initialize Windows service log in {}: {e}",
                        log_dir.display()
                    )
                })?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let (tx, _) = broadcast::channel(128);
            let log_layer = LogBroadcastLayer { tx: tx.clone() }.with_filter(LevelFilter::TRACE);
            let filter = env_filter();
            let log_level = log_max_level(&filter);
            let (filter_layer, reload_handle) = tracing_subscriber::reload::Layer::new(filter);
            let subscriber = tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(writer)
                        .with_ansi(false)
                        .with_filter(filter_layer),
                )
                .with(log_layer);
            install_subscriber_and_log_bridge(subscriber)?;
            log::set_max_level(log_level);
            meowz_api::log_stream::install_log_reloader(move |level| {
                let filter = tracing_subscriber::EnvFilter::new(normalize_level(level));
                let log_level = log_max_level(&filter);
                reload_handle.reload(filter).map_err(|e| e.to_string())?;
                log::set_max_level(log_level);
                Ok(())
            });
            Ok(Logging {
                tx,
                _file_guard: Some(guard),
            })
        }
    }
}

/// The `log` facade's max level under a console filter: DEBUG, or TRACE when
/// the filter asks for it (RUST_LOG). `init()` leaves it at the subscriber's
/// max level, which the broadcast layer's TRACE filter pins at TRACE, so every
/// `log` record crossed into tracing only to be dropped there. quiche writes
/// one per QUIC packet and frame, an eighth of a hysteria2 download's CPU. The
/// DEBUG floor keeps `log` debug records for GET /logs?level=debug.
fn log_max_level(filter: &tracing_subscriber::EnvFilter) -> log::LevelFilter {
    use tracing_subscriber::filter::LevelFilter;
    if filter
        .max_level_hint()
        .is_none_or(|level| level == LevelFilter::TRACE)
    {
        log::LevelFilter::Trace
    } else {
        log::LevelFilter::Debug
    }
}

fn run_application(
    args: Args,
    log_target: &LogTarget,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
    #[cfg(all(target_os = "linux", feature = "listener-tun"))] startup_progress: Option<
        startup_progress::StartupProgress,
    >,
    #[cfg(all(target_os = "linux", feature = "listener-tun"))] startup_cancel: Option<
        std::os::fd::OwnedFd,
    >,
) -> Result<()> {
    let logging = init_logging(log_target)?;
    let log_tx = logging.tx.clone();
    let result = run_application_inner(
        args,
        log_tx,
        shutdown,
        on_ready,
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        startup_progress,
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        startup_cancel,
    );

    // Keep the non-blocking file writer guard alive while recording the
    // terminal error. Dropping it afterwards flushes the queued record before
    // the Windows service host reports Stopped to SCM.
    if let Err(error) = &result {
        error!(error = %format_args!("{error:#}"), "MeowZ stopped with an error");
        meowz_common::logbook::engine_stopped(meowz_common::logbook::Stop::Failed(&format!(
            "{error:#}"
        )));
        // The ledger opened at startup; a run that failed later still
        // writes out what it counted and lets the directory go.
        meowz_common::traffic_ledger::uninstall();
    }
    drop(logging);
    result
}

#[cfg(unix)]
const NOFILE_REMEDY: &str =
    "raise via ulimit -n / launchd SoftResourceLimits / systemd LimitNOFILE";

/// Raise this process's `RLIMIT_NOFILE` soft limit toward the hard
/// limit. Deployment vectors that already ship a large limit (systemd
/// `LimitNOFILE`, OpenWrt procd, meowz-bench's own raise) make the bare
/// launchd/shell default of 256 the odd one out — do it in-process so
/// every launch path benefits. Never fatal: a denied or clamped raise
/// only warns.
#[cfg(unix)]
fn raise_nofile_limit() {
    // 64K covers ~32K proxied conns without excessive fd-leak runway.
    #[inline(never)]
    fn warn_nofile(args: std::fmt::Arguments<'_>) {
        warn!("{args}; {NOFILE_REMEDY}");
    }
    // Deliberately conservative vs. the 1M shipped in the systemd/procd
    // vectors: 64K covers ~32K proxied conns (128× the default listener
    // cap) while keeping fd-leak runway bounded in bare shell/launchd
    // runs — and matches the plist + meowz-bench values.
    const TARGET: libc::rlim_t = 65_536;
    /// Final limits below this warn no matter which branch produced
    /// them — a low *hard* ceiling is as real as a kernel clamp.
    const COMFORTABLE: libc::rlim_t = 4096;
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            warn_nofile(format_args!(
                "getrlimit(RLIMIT_NOFILE) failed ({}) — conn-heavy traffic may hit the inherited cap",
                std::io::Error::last_os_error()
            ));
            return;
        }
        let target = lim.rlim_max.min(TARGET);
        if lim.rlim_cur >= target {
            if lim.rlim_cur < COMFORTABLE {
                warn_nofile(format_args!(
                    "RLIMIT_NOFILE capped at {} by the hard limit — conn-heavy traffic may hit the cap",
                    lim.rlim_cur
                ));
            } else {
                tracing::debug!(
                    soft = lim.rlim_cur,
                    "RLIMIT_NOFILE soft limit already sufficient"
                );
            }
            return;
        }
        let previous = lim.rlim_cur;
        lim.rlim_cur = target;
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            warn_nofile(format_args!(
                "setrlimit(RLIMIT_NOFILE, {target}) failed ({}) — conn-heavy traffic may hit the low cap",
                std::io::Error::last_os_error()
            ));
            return;
        }
        // XNU can *silently clamp* rlim_cur to kern.maxfilesperproc and
        // still return success — re-read to confirm the raise landed.
        let mut after = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) != 0 {
            tracing::debug!(
                "getrlimit(RLIMIT_NOFILE) re-check failed ({})",
                std::io::Error::last_os_error()
            );
        } else if after.rlim_cur < COMFORTABLE {
            warn_nofile(format_args!(
                "RLIMIT_NOFILE only reached {} (wanted {target}, hard {}) — conn-heavy traffic may hit the low cap",
                after.rlim_cur, lim.rlim_max
            ));
        } else if after.rlim_cur < target {
            info!(
                "RLIMIT_NOFILE clamped to {} by the OS ceiling (wanted {target}) — still comfortably above the default 256",
                after.rlim_cur
            );
        } else {
            info!(
                "raised RLIMIT_NOFILE soft limit {previous} → {}",
                after.rlim_cur
            );
        }
    }
}

fn run_application_inner(
    args: Args,
    log_tx: tokio::sync::broadcast::Sender<meowz_api::log_stream::LogMessage>,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
    #[cfg(all(target_os = "linux", feature = "listener-tun"))] mut startup_progress: Option<
        startup_progress::StartupProgress,
    >,
    #[cfg(all(target_os = "linux", feature = "listener-tun"))] startup_cancel: Option<
        std::os::fd::OwnedFd,
    >,
) -> Result<()> {
    info!("MeowZ starting...");

    let file_secret = args
        .secret_file
        .as_deref()
        .map(read_api_secret)
        .transpose()?;

    // Raise RLIMIT_NOFILE before the runtime and any listener come up —
    // every proxied conn costs two fds (inbound + outbound), and the
    // macOS/launchd default of 256 EMFILEs at ~120 live conns while the
    // default 256-conn listener cap never binds (issue #670).
    #[cfg(unix)]
    raise_nofile_limit();

    // Propagate -d to the process-wide home directory so all resource-path
    // helpers (default_geoip_path, default_asn_path, default_geosite_path, …)
    // resolve under that directory instead of $XDG_CONFIG_HOME/meowz.
    if let Some(dir) = &args.directory {
        meowz_common::set_home_dir(std::path::PathBuf::from(dir));
    }

    let config_path = if let Some(dir) = &args.directory {
        let config = std::path::Path::new(&args.config);
        if config.is_absolute() {
            args.config.clone()
        } else {
            std::path::Path::new(dir)
                .join(config)
                .to_string_lossy()
                .to_string()
        }
    } else {
        args.config.clone()
    };

    if args.test {
        // Validate config only — spin up a minimal runtime for the async load.
        // Offline: a config *test* checks structure, so it must not block on a
        // slow or unreachable subscription fetch (which also lets LuCI's
        // pre-save `meowz -t` finish inside rpcd's exec timeout).
        meowz_config::set_offline_validate(true);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let mut pending_save = None;
            // Same source as the run path: `-t --config-string` must
            // validate the string, not the file (issue #711).
            let config = if let Some(ref cs) = args.config_string {
                let raw = parse_config_string(cs)?;
                meowz_config::build_config(raw, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("--config-string: {e}"))?
            } else if let (Some(target), Some(base)) = (&args.commit_config_to, &args.config_base) {
                let yaml = read_config_save_input(std::path::Path::new(&config_path))?;
                let expected = read_config_save_input(base)?;
                let raw =
                    meowz_config::parse_raw_yaml(yaml.strip_prefix('\u{feff}').unwrap_or(&yaml))?;
                let resources = meowz_config::resource_cache_dir_for_config_path(&config_path);
                pending_save = Some((target, expected, yaml));
                meowz_config::build_config(raw, Some(&resources)).await?
            } else {
                load_config(&config_path).await?
            };
            // An inbound this build did not compile would be
            // warn-skipped at startup — that must not pass a config test.
            ensure_inbounds_supported(&config)?;
            #[cfg(any(
                feature = "listener-shadowsocks",
                feature = "listener-anytls",
                feature = "listener-vless"
            ))]
            ensure_listener_construction_valid(&config)?;
            if let Some((target, expected, yaml)) = pending_save {
                meowz_config::replace_config_if_current(target, expected.as_bytes(), &yaml)?;
            }
            if args.config_string.is_some() {
                info!("Configuration test passed (--config-string)");
            } else {
                info!("Configuration test passed");
            }
            Ok::<(), anyhow::Error>(())
        })?;
        return Ok(());
    }

    let cli_ext_ctl = parse_cli_ext_ctl(args.ext_ctl.as_deref())?;

    let reclaimer = build_memory_reclaimer();
    let mut runtime_builder = tokio::runtime::Builder::new_multi_thread();
    runtime_builder.enable_all();
    if let Some(ref reclaimer) = reclaimer {
        runtime_builder.on_thread_park(reclaimer.park_hook());
    }
    let runtime = runtime_builder.build()?;

    let mutation_guard = runtime.block_on(async move {
        // --config-string replaces the config file as the source (mihomo
        // behavior); the flag overrides below apply on top of either source.
        //
        // Parse first and build second: the build is where startup network
        // I/O begins (ECH pre-resolution, provider / geodata fetches), and a
        // `tun.auto-route: global` config needs its outbound-interface
        // binding in place before the first of those sockets exists
        // (issue #695) — see `preinstall_global_route_binding`.
        let (raw, config_revision) = if let Some(ref cs) = args.config_string {
            (parse_config_string(cs)?, None)
        } else {
            let (raw, revision) = meowz_config::load_raw_config_with_revision(&config_path).await?;
            (raw, Some(Arc::new(revision)))
        };

        // `log-level:` is the deployment's stated level — apply it to the
        // reloadable filter before build_config so parse/provider warnings
        // are already at the configured level, matching mihomo's
        // parseGeneral → SetLogLevel ordering (issue #729: the field was
        // parsed but never applied, so a configured `debug` silently ran
        // at `info` until a PATCH). An explicit `RUST_LOG` wins: env is
        // the operator override, config is the baseline.
        if std::env::var_os("RUST_LOG").is_none() {
            let level = raw.log_level.as_deref().unwrap_or("info");
            // Whitelist before reload: an invalid string would reach
            // EnvFilter as a `target=TRACE` directive and silence all
            // logging instead of erroring (same set PATCH enforces).
            if meowz_api::log_stream::is_valid_log_level(level) {
                if let Err(e) = meowz_api::log_stream::reload_log_level(level) {
                    warn!("failed to apply log-level '{level}': {e}");
                }
            } else {
                warn!(
                    "unknown log-level '{level}' — keeping current filter \
                     (expected one of: debug, info, warning, warn, error, silent)"
                );
            }
        }

        // Open persistence ahead of `build_config` so startup provider events
        // are recorded; when `enable` is omitted in the standalone CLI, gate
        // both stores on whether a servable external-controller exists (#1218).
        let controller_servable = raw_controller_servable(
            &raw,
            cli_ext_ctl.is_some(),
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
        );
        meowz_common::logbook::apply(effective_cli_persistence(
            raw.logbook.as_ref().and_then(|l| l.enable),
            controller_servable,
        ));
        meowz_common::traffic_ledger::apply(
            effective_cli_persistence(
                raw.traffic_ledger.as_ref().and_then(|l| l.enable),
                controller_servable,
            ),
            meowz_config::raw::RawTrafficLedger::options(raw.traffic_ledger.as_ref()),
        );

        // mihomo's `routing-mark` marks every outbound socket, from the first
        // provider fetch on (the deployer's rules exempt it).
        meowz_common::set_routing_mark(raw.routing_mark);
        // External firewall rules may depend on the same exemption as the
        // managed tproxy tables. Hold the pin across build, reload and shutdown.
        #[cfg(target_os = "linux")]
        let _routing_mark_pin = args.pin_routing_mark.then(meowz_common::pin_routing_mark);
        // mihomo's `interface-name` (issue #974) binds every outbound
        // socket likewise — installed before the build so the first
        // provider fetch already takes it. A node's own `interface-name`
        // and the loopback exemption outrank it inside the dial scope;
        // `None`/empty clears.
        meowz_common::set_global_interface_name(raw.interface_name.as_deref());
        // `global-ua` (issue #974) — same process-wide shape as
        // `interface-name`/`routing-mark`: validate and install before the
        // build's first provider/geodata fetch emits a `User-Agent`.
        // `build_config` re-asserts it ahead of those fetches.
        meowz_common::set_global_ua(meowz_config::validate_global_ua(raw.global_ua.as_deref())?);
        // `tcp-concurrent` — live dial policy on the same process-global
        // lane: installed before the build's first provider fetch dials,
        // so those candidates already honor it. `-t` validation never
        // reaches here; PUT/PATCH re-assert at their commit points.
        meowz_common::dial::set_tcp_concurrent(meowz_config::effective_tcp_concurrent(
            raw.tcp_concurrent,
        ));
        // `keep-alive-*` — the outbound-dial keepalive policy, same
        // lane and same ordering rationale: `connect_tcp` snapshots it
        // per dial, so it must be installed before the build's first
        // provider/geodata fetch opens a socket. `-t` never reaches here;
        // PUT/PATCH re-assert at their commit points.
        meowz_common::set_outbound_tcp_keepalive(meowz_config::resolve_outbound_tcp_keepalive(
            &raw,
        )?);

        // No process can reach irreversible TUN setup before its own
        // startup await completes. The service still stops an unpublished
        // Linux child by terminating it; no detached retry survives that.
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        let wait_for_physical_route = args.wait_for_physical_route;
        #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
        let wait_for_physical_route = false;
        // Keep the same receiver through TUN activation: replacing it would
        // discard a SIGTERM queued just as the physical route returned.
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        let mut startup_sigterm = wait_for_physical_route
            .then(|| tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()))
            .transpose()?;
        let load = async {
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            if let Some(progress) = &mut startup_progress {
                progress.waiting()?;
            }
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            let early_binding = match startup_cancel {
                Some(cancel)
                    if meowz_config::global_route_outbound_interface(raw.tun.as_ref())
                        == Some(None) =>
                {
                    let progress = startup_progress
                        .as_mut()
                        .context("missing startup progress pipe")?;
                    let receiver = tokio::net::unix::pipe::Receiver::from_owned_fd(cancel)?;
                    let binding = meowz_listener::OutboundBinding::install_for_cancellable_startup(
                        || progress.waiting_tun(),
                        startup_progress::wait_for_tun_cancellation(receiver),
                    )
                    .await?;
                    let Some(binding) = binding else {
                        startup_progress
                            .take()
                            .context("lost startup progress pipe")?
                            .cancelled_tun()?;
                        return Ok(None);
                    };
                    Some(binding)
                }
                other => {
                    // No cancellable TUN wait: close the descriptor before any bootstrap.
                    drop(other);
                    preinstall_global_route_binding(&raw, wait_for_physical_route).await?
                }
            };
            #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
            let early_binding =
                preinstall_global_route_binding(&raw, wait_for_physical_route).await?;
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            if let Some(progress) = startup_progress {
                progress.bootstrapping()?;
            }
            let config = if args.config_string.is_some() {
                let config = meowz_config::build_config(raw, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("--config-string: {e}"))?;
                info!("Config loaded from --config-string");
                config
            } else {
                let cache_dir = meowz_config::resource_cache_dir_for_config_path(&config_path);
                let config = meowz_config::build_config(raw, Some(cache_dir.as_path())).await?;
                info!("Config loaded from {}", config_path);
                config
            };
            Ok::<_, anyhow::Error>(Some((early_binding, config)))
        };
        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
        let loaded = match startup_sigterm.as_mut() {
            Some(signal) => {
                match startup_readiness_or_shutdown(load, receive_startup_sigterm(signal)).await {
                    Some(result) => result,
                    None => {
                        info!("Shutting down (SIGTERM before TUN startup)...");
                        return Ok(None);
                    }
                }
            }
            None => load.await,
        };
        #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
        let loaded = load.await;
        let Some((early_binding, mut config)) = loaded? else {
            info!("Supervisor cancelled the pending top-level TUN before startup");
            return Ok(None);
        };

        // Global like mihomo's: every delay probe (API, groups, providers).
        // Set once the config built; PUT /configs re-applies it on commit.
        meowz_proxy::health::set_unified_delay(config.raw.unified_delay.unwrap_or(false));

        if let Some(secret) = file_secret {
            config.api.secret = Some(secret);
            info!("API secret overridden by --secret-file");
        } else if let Some(secret) = args.secret {
            config.api.secret = Some(secret);
            info!("API secret overridden by --secret");
        }
        if let Some(addr) = cli_ext_ctl {
            config.api.external_controller = Some(addr);
            info!("External controller overridden by --ext-ctl: {addr}");
        }
        apply_ext_controller_overrides(
            args.ext_ctl_tls.as_deref(),
            args.ext_ctl_unix.as_deref(),
            args.ext_ctl_pipe.as_deref(),
            &mut config.api,
        );
        debug_assert_eq!(controller_servable, api_endpoint_servable(&config.api));
        if let Some(ref ui) = args.ext_ui {
            let path = std::path::Path::new(ui);
            config.api.external_ui = Some(match &args.directory {
                Some(dir) if !path.is_absolute() => std::path::Path::new(dir).join(path),
                _ => path.to_path_buf(),
            });
            info!("External UI overridden by --ext-ui");
        }

        // A declared inbound this build cannot serve must fail startup,
        // not warn-and-skip: the port would never listen (silent inbound
        // outage). Unknown type names are already fatal at parse.
        ensure_inbounds_supported(&config)?;
        // The `PUT /configs` persistence gate checks the same feature set.
        meowz_api::set_listener_gate(listener_feature_gate);
        #[cfg(any(
            feature = "listener-shadowsocks",
            feature = "listener-anytls",
            feature = "listener-vless"
        ))]
        meowz_api::set_listener_validator(ensure_listener_construction_valid_named);

        run(
            config,
            // A --config-string run has no backing file: persist paths
            // (PUT/save, subscription write-back) must not invent one
            // (issue #717).
            args.config_string.is_none().then_some(config_path),
            config_revision,
            log_tx,
            shutdown,
            on_ready,
            early_binding,
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            startup_sigterm,
            reclaimer,
        )
        .await
    })?;
    // Keep the config-mutation lane held while the Tokio runtime tears down:
    // a reload/save request queued during the DNS drain must be cancelled with
    // the runtime, not resume after the final fake-IP persist.
    drop(runtime);
    drop(mutation_guard);
    Ok(())
}

fn read_config_save_input(path: &std::path::Path) -> Result<String> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Configuration save input must be a regular file."
    );
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

fn read_api_secret(path: &Path) -> Result<String> {
    let mut secret = std::fs::read_to_string(path)
        .with_context(|| format!("--secret-file: could not read {}", path.display()))?;
    let line = secret
        .strip_suffix("\r\n")
        .or_else(|| secret.strip_suffix('\n'))
        .unwrap_or(&secret);
    if line.is_empty() || line.ends_with(' ') || !line.bytes().all(|b| matches!(b, b' '..=b'~')) {
        anyhow::bail!(
            "--secret-file: expected a nonempty line of printable ASCII without trailing spaces"
        );
    }
    secret.truncate(line.len());
    Ok(secret)
}

/// The extended controller flags (`--ext-ctl-tls` / `-unix` / `-pipe`)
/// override the matching raw keys verbatim (issue #974): strings,
/// resolved at endpoint bind like the config values they replace. Like
/// upstream, an *empty* override is not applied — `--ext-ctl-tls ''`
/// must not erase a YAML endpoint.
fn apply_ext_controller_overrides(
    ext_ctl_tls: Option<&str>,
    ext_ctl_unix: Option<&str>,
    ext_ctl_pipe: Option<&str>,
    api: &mut meowz_config::ApiConfig,
) {
    if let Some(ctl) = ext_ctl_tls.filter(|s| !s.is_empty()) {
        api.external_controller_tls = Some(ctl.to_owned());
        info!("External controller TLS overridden by --ext-ctl-tls: {ctl}");
    }
    if let Some(ctl) = ext_ctl_unix.filter(|s| !s.is_empty()) {
        api.external_controller_unix = Some(ctl.to_owned());
        info!("External controller unix socket overridden by --ext-ctl-unix: {ctl}");
    }
    if let Some(ctl) = ext_ctl_pipe.filter(|s| !s.is_empty()) {
        api.external_controller_pipe = Some(ctl.to_owned());
        info!("External controller pipe overridden by --ext-ctl-pipe: {ctl}");
    }
}

fn parse_cli_ext_ctl(ext_ctl: Option<&str>) -> Result<Option<SocketAddr>> {
    ext_ctl
        .map(|ctl| {
            ctl.parse()
                .map_err(|e| anyhow::anyhow!("--ext-ctl: invalid address '{ctl}': {e}"))
        })
        .transpose()
}

fn raw_controller_servable(
    raw: &meowz_config::raw::RawConfig,
    cli_ext_ctl: bool,
    ext_ctl_tls: Option<&str>,
    ext_ctl_unix: Option<&str>,
    ext_ctl_pipe: Option<&str>,
) -> bool {
    let present = |cli: Option<&str>, yaml: Option<&str>| {
        cli.is_some_and(|s| !s.is_empty()) || yaml.is_some_and(|s| !s.is_empty())
    };
    cli_ext_ctl
        || raw
            .external_controller
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || (cfg!(feature = "api-tls")
            && present(ext_ctl_tls, raw.external_controller_tls.as_deref()))
        || (cfg!(unix) && present(ext_ctl_unix, raw.external_controller_unix.as_deref()))
        || (cfg!(windows) && present(ext_ctl_pipe, raw.external_controller_pipe.as_deref()))
}

fn effective_cli_persistence(explicit: Option<bool>, controller_servable: bool) -> bool {
    explicit.unwrap_or(controller_servable)
}

/// Whether this binary can actually serve one of the configured
/// controller endpoints. `ApiConfig::has_servable_endpoint` reports the
/// *configured* set; `external-controller-tls` additionally needs the
/// `api-tls` build feature (`minimal` compiles the endpoint out,
/// ADR-0007), so a TLS-only config on a TLS-less build is headless and
/// must not spawn an API server that binds nothing (issue #974).
fn api_endpoint_servable(api: &meowz_config::ApiConfig) -> bool {
    api.external_controller.is_some()
        || (cfg!(feature = "api-tls") && api.external_controller_tls.is_some())
        || (cfg!(unix) && api.external_controller_unix.is_some())
        || (cfg!(windows) && api.external_controller_pipe.is_some())
}

/// True when `dir` does not exist yet or exists as an empty directory, so
/// `external-ui-url` auto-download should populate it without clobbering
/// existing files or non-directory paths.
fn external_ui_needs_download(dir: &std::path::Path) -> bool {
    if !dir.exists() {
        return true;
    }
    if !dir.is_dir() {
        return false;
    }
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

/// Owner of the outbound-interface binding installed ahead of the config
/// build (see [`preinstall_global_route_binding`]); handed to the TUN
/// listener, which keeps it for as long as its routes exist.
#[cfg(feature = "listener-tun")]
type EarlyOutboundBinding = Option<meowz_listener::OutboundBinding>;
#[cfg(not(feature = "listener-tun"))]
type EarlyOutboundBinding = Option<std::convert::Infallible>;

/// Install the `tun.auto-route: global` outbound-interface binding before
/// anything dials (issue #695).
///
/// The binding is per-socket and applied at creation, so any socket opened
/// before it exists stays unbound for life: the config build's provider /
/// geodata / ECH fetches, provider and subscription refreshes, health-check
/// probes and DNS upstreams all run before the TUN listener comes up, and a
/// session they leave open (QUIC, mux, pooled DNS TCP) re-enters the TUN as
/// soon as the split default routes go in — looping until it times out.
/// Installing here, between parsing the raw document and building it,
/// precedes every one of those sockets; the TUN listener then adopts the
/// binding instead of installing its own (`TunListener::with_outbound_binding`).
///
/// Linux waits before the first config-build dial. Other platforms keep
/// their existing pre-installation and listener retry behavior.
fn preinstall_global_route_binding(
    raw: &meowz_config::raw::RawConfig,
    wait_for_physical_route: bool,
) -> impl std::future::Future<Output = Result<EarlyOutboundBinding>> + '_ {
    #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
    let _ = wait_for_physical_route;
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    {
        async move {
            use meowz_listener::tun::StartupRouteWait;
            let wait = if wait_for_physical_route {
                StartupRouteWait::UntilAvailable
            } else {
                StartupRouteWait::Limited
            };
            meowz_api::wait_for_startup_global_route_binding_with_wait(raw, wait)
                .await
                .context("TUN startup: cannot bind a physical outbound interface; no global routes installed")
        }
    }
    #[cfg(all(not(target_os = "linux"), feature = "listener-tun"))]
    {
        std::future::ready(Ok(meowz_api::preinstall_global_route_binding(
            raw,
            meowz_api::PreinstallScope::Startup,
        )
        .into_binding()))
    }
    #[cfg(not(feature = "listener-tun"))]
    {
        let _ = raw;
        std::future::ready(Ok(None))
    }
}

/// The cargo feature a `listeners:` entry needs when this binary did not
/// compile it — `None` when the entry can run. Mirrors the
/// `#[cfg(feature = …)]` arms in the listener spawn loop below: `mixed`,
/// `http` and `socks5` are all served by `MixedListener` under
/// `listener-mixed`; `listener-http`/`listener-socks5` do not gate named
/// listeners. Installed into [`meowz_api::set_listener_gate`] so the
/// `PUT /configs` persistence gate enforces the same contract.
fn listener_feature_gate(spec: &meowz_config::ListenerSpec) -> Option<&'static str> {
    use meowz_config::ListenerSpec as S;
    // Exhaustive on purpose — no `_` arm: a future ListenerSpec variant
    // must fail compile here, not silently map to "supported".
    match spec {
        S::Mixed | S::Http | S::Socks5 => {
            (!cfg!(feature = "listener-mixed")).then_some("listener-mixed")
        }
        S::TProxy { .. } => (!cfg!(feature = "listener-tproxy")).then_some("listener-tproxy"),
        S::Shadowsocks(_) => {
            (!cfg!(feature = "listener-shadowsocks")).then_some("listener-shadowsocks")
        }
        S::WireGuard(_) => (!cfg!(feature = "listener-wireguard")).then_some("listener-wireguard"),
        S::Tun(_) => (!cfg!(feature = "listener-tun")).then_some("listener-tun"),
        S::Anytls(_) => (!cfg!(feature = "listener-anytls")).then_some("listener-anytls"),
        S::Vless(_) => (!cfg!(feature = "listener-vless")).then_some("listener-vless"),
        S::Tailscale(_) => (!cfg!(feature = "listener-tailscale")).then_some("listener-tailscale"),
    }
}

/// All declared inbounds (`listeners:` and the top-level `tun:` section)
/// must be servable by this build — `meowz -t` and startup share the check
/// so a config that can never listen fails identically on both paths.
fn ensure_inbounds_supported(config: &meowz_config::Config) -> anyhow::Result<()> {
    meowz_api::ensure_listeners_supported(&config.listeners.named, listener_feature_gate)?;
    if let Some(feature) = tun_feature_gate(config.tun.enable) {
        anyhow::bail!(
            "tun.enable is set but this build lacks the '{feature}' feature — \
             rebuild with it or set tun.enable: false"
        );
    }
    #[cfg(all(feature = "tailscale", not(feature = "listener-tailscale")))]
    if config
        .tailscale_nodes
        .iter_nodes()
        .any(|n| n.inline_inbound_config().is_some())
    {
        anyhow::bail!(
            "tailscale proxy sets `inbound: true` but this build lacks the \
             'listener-tailscale' feature — rebuild with it or set `inbound: false`"
        );
    }
    Ok(())
}

#[cfg(feature = "listener-anytls")]
fn anytls_listener_spec(
    cfg: &meowz_config::AnytlsListenerConfig,
) -> meowz_listener::AnytlsListenerSpec {
    meowz_listener::AnytlsListenerSpec {
        users: cfg
            .users
            .iter()
            .map(|u| (u.name.clone(), u.password_sha256))
            .collect(),
        certificate: cfg.certificate.clone(),
        private_key: cfg.private_key.clone(),
        allow_insecure: cfg.allow_insecure,
        padding_scheme: cfg.padding_scheme.clone(),
    }
}

#[cfg(feature = "listener-vless")]
fn vless_security_spec(
    security: &meowz_config::VlessSecurity,
) -> meowz_listener::VlessSecuritySpec {
    match security {
        meowz_config::VlessSecurity::StandardTls {
            certificate,
            private_key,
            alpn,
        } => meowz_listener::VlessSecuritySpec::StandardTls {
            certificate: certificate.clone(),
            private_key: private_key.clone(),
            alpn: alpn.clone(),
        },
        meowz_config::VlessSecurity::Reality(reality) => {
            meowz_listener::VlessSecuritySpec::Reality(meowz_listener::VlessRealitySpec {
                dest_host: reality.dest_host.clone(),
                dest_port: reality.dest_port,
                private_key: reality.private_key,
                short_ids: reality.short_ids.clone(),
                server_names: reality.server_names.clone(),
                max_time_difference_us: reality.max_time_difference_us,
                limit_fallback_upload: meowz_listener::VlessFallbackLimit {
                    after_bytes: reality.limit_fallback_upload.after_bytes,
                    bytes_per_sec: reality.limit_fallback_upload.bytes_per_sec,
                    burst_bytes_per_sec: reality.limit_fallback_upload.burst_bytes_per_sec,
                },
                limit_fallback_download: meowz_listener::VlessFallbackLimit {
                    after_bytes: reality.limit_fallback_download.after_bytes,
                    bytes_per_sec: reality.limit_fallback_download.bytes_per_sec,
                    burst_bytes_per_sec: reality.limit_fallback_download.burst_bytes_per_sec,
                },
                mimic: reality.mimic,
                require_x25519_mlkem768: reality.require_x25519_mlkem768,
            })
        }
    }
}

/// `meowz -t` shares the listener crates' offline construction checks. This
/// deliberately reads referenced PEM files: key material whose syntax and
/// cert/key match cannot be checked from YAML shape alone. It binds nothing,
/// resolves no cover target, and makes no network connection.
#[cfg(any(
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
fn ensure_listener_construction_valid_named(
    named: &[meowz_config::NamedListener],
) -> anyhow::Result<()> {
    use meowz_config::ListenerSpec as S;
    for nl in named {
        match &nl.spec {
            S::Shadowsocks(cfg) => {
                #[cfg(feature = "listener-shadowsocks")]
                meowz_listener::validate_listener_material(&cfg.cipher, &cfg.password).map_err(
                    |e| anyhow::anyhow!("listener '{}': invalid shadowsocks config: {e}", nl.name),
                )?;
                #[cfg(not(feature = "listener-shadowsocks"))]
                let _ = cfg;
            }
            S::Anytls(cfg) => {
                #[cfg(feature = "listener-anytls")]
                meowz_listener::validate_listener_spec(&anytls_listener_spec(cfg)).map_err(
                    |e| anyhow::anyhow!("listener '{}': invalid anytls config: {e}", nl.name),
                )?;
                #[cfg(not(feature = "listener-anytls"))]
                let _ = cfg;
            }
            S::Vless(cfg) => {
                #[cfg(feature = "listener-vless")]
                meowz_listener::validate_vless_security_spec(vless_security_spec(&cfg.security))
                    .map_err(|e| {
                        anyhow::anyhow!("listener '{}': invalid vless security: {e}", nl.name)
                    })?;
                #[cfg(not(feature = "listener-vless"))]
                let _ = cfg;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(any(
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
fn ensure_listener_construction_valid(config: &meowz_config::Config) -> anyhow::Result<()> {
    ensure_listener_construction_valid_named(&config.listeners.named)
}

/// Decode a `--config-string` argument (base64-encoded YAML — mihomo
/// compat) into the raw config document. Shared by `-t` and the run path
/// so both validate/run the same source (issue #711 — `-t` used to ignore
/// the string and test the file).
fn parse_config_string(cs: &str) -> anyhow::Result<meowz_config::raw::RawConfig> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cs)
        .map_err(|e| anyhow::anyhow!("--config-string: invalid base64: {e}"))?;
    let yaml = String::from_utf8(bytes)
        .map_err(|e| anyhow::anyhow!("--config-string: invalid UTF-8: {e}"))?;
    // Parity with `load_raw_config`: strip a leading UTF-8 BOM before YAML parsing.
    let yaml = yaml.strip_prefix('\u{feff}').unwrap_or(&yaml);
    meowz_config::parse_raw_yaml(yaml).map_err(|e| anyhow::anyhow!("--config-string: {e}"))
}

/// `tun:` isn't a `listeners:` entry so [`listener_feature_gate`] can't
/// see it — same contract separately: enabled on a build without the
/// feature is unservable.
fn tun_feature_gate(enable: bool) -> Option<&'static str> {
    (enable && !cfg!(feature = "listener-tun")).then_some("listener-tun")
}

mod subcommands;
#[cfg(test)]
use subcommands::convert_ruleset;
use subcommands::handle_subcommand;

/// Build a listener bind address from an IP-literal `listen` string and a port.
///
/// Parses `listen` as an `IpAddr` and composes via `SocketAddr::new`, instead
/// of `format!("{listen}:{port}")`. The string form produces an unparseable
/// `:::7890` for an IPv6 listen address like `::`, which silently broke
/// dual-stack binding (`bind-address: '::'`); `SocketAddr::new` handles IPv4
/// and IPv6 uniformly. `listen` is always an IP literal here (`0.0.0.0`, `::`,
/// `127.0.0.1`, or a specific address).
fn bind_socket_addr(listen: &str, port: u16) -> Result<SocketAddr> {
    let ip: IpAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid bind address '{listen}': {e}"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Bind ALL of one multi-address TCP listener's addresses, then apply its
/// `routing-mark` — atomically: any failure returns the error and the
/// already-bound sockets drop with the `Vec`, so a half-bound group is
/// never left holding ports. `listeners[].routing-mark` applies to every
/// socket this listener binds; a mark failure is a startup failure, not a
/// skip: the group must not half-publish.
#[cfg(any(feature = "listener-anytls", feature = "listener-vless"))]
async fn bind_multi_tcp_sockets(
    name: &str,
    addrs: &[meowz_config::ListenerBind],
    routing_mark: Option<u32>,
) -> Result<Vec<tokio::net::TcpListener>> {
    let mut sockets = Vec::with_capacity(addrs.len());
    for a in addrs {
        let addr = bind_socket_addr(&a.listen, a.port).map_err(|e| {
            listener_failed(name, &format!("invalid listen address '{}': {e}", a.listen));
            anyhow::anyhow!(
                "listener '{name}': invalid listen address '{}': {e}",
                a.listen
            )
        })?;
        match tokio::net::TcpListener::bind(addr).await {
            Ok(s) => sockets.push(s),
            Err(e) => {
                listener_failed(name, &format!("bind {addr} failed: {e}"));
                return Err(anyhow::anyhow!(
                    "listener '{name}': bind {addr} failed: {e}"
                ));
            }
        }
    }
    for s in &sockets {
        if !apply_listener_mark(name, s, routing_mark) {
            return Err(anyhow::anyhow!(
                "listener '{name}': routing-mark setup failed"
            ));
        }
    }
    Ok(sockets)
}

#[allow(clippy::too_many_arguments)]
async fn run(
    config: meowz_config::Config,
    config_path: Option<String>,
    config_revision: Option<Arc<meowz_config::ConfigFileRevision>>,
    log_tx: tokio::sync::broadcast::Sender<meowz_api::log_stream::LogMessage>,
    shutdown: ShutdownSignal,
    on_ready: Option<ReadyCallback>,
    early_binding: EarlyOutboundBinding,
    #[cfg(all(target_os = "linux", feature = "listener-tun"))] mut startup_sigterm: Option<
        tokio::signal::unix::Signal,
    >,
    reclaimer: Option<meowz::memory_reclaim::MemoryReclaimer>,
) -> Result<Option<tokio::sync::MutexGuard<'static, ()>>> {
    let raw_config = Arc::new(RwLock::new(config.raw.clone()));
    // Startup is the first live generation: claim persistent fake-IP paths
    // (candidate builds stay unclaimed until install/publish).
    config.dns.resolver.activate_fake_ip_persistence();

    let proxy_providers: Arc<DashMap<String, Arc<ProxyProvider>>> = {
        let map = DashMap::new();
        for (name, provider) in config.proxy_providers {
            map.insert(name, provider);
        }
        Arc::new(map)
    };

    let rule_providers = Arc::new(RwLock::new(config.rule_providers));

    // Install the configured resolver as the global host-resolver hook used
    // by `meowz_common::connect_tcp_host` / `resolve_host`, so a proxy node's
    // own server hostname is resolved by the DNS in the config — matching
    // mihomo, and matching what `DirectAdapter` already does for destination
    // hostnames. Without it the proxy adapters fall back to libc's
    // `getaddrinfo`, which ignores `dns:` entirely (wrong nameserver,
    // wrong `hosts:` entries) and, on a VPN-active device, opens DNS sockets
    // that bypass `VpnService.protect(fd)` so the query loops back through
    // our own tunnel. See `meowz-common/src/socket_protect.rs` for the full
    // failure mode; the Android `SocketProtector` is installed separately by
    // the JNI bridge.
    //
    // On desktop this is gated on `dns.enable`: with DNS off,
    // `config.dns.resolver` is a stub pointing at a hard-coded upstream, and
    // forcing every proxy dial through it would be worse than the OS resolver
    // the user asked for. Clearing otherwise keeps a config reload from
    // leaving a stale hook installed.
    //
    // The VPN platforms are the exception and install it unconditionally.
    // There the hook is not a DNS-quality choice but a correctness one: it is
    // the only thing keeping proxy-server lookups off libc `getaddrinfo`,
    // whose sockets bypass `VpnService.protect(fd)` / the NE tunnel's
    // exclusion and therefore loop the query back through our own tunnel.
    // Android installed it unconditionally before proxy-server resolution
    // moved cross-platform; gating it on `dns.enable` there would resurrect
    // that loop for `dns.enable: false` configs (the very case
    // `socket_protect::resolve_addrs` warns about). With `dns.enable: false`,
    // `config.dns.resolver` is `Resolver::new_system`, which queries platform
    // nameservers over protected sockets instead of a hardcoded public IP.
    const VPN_PLATFORM: bool = cfg!(any(target_os = "android", target_os = "ios"));
    if config.dns.enabled || VPN_PLATFORM {
        meowz_common::set_host_resolver(Arc::new(
            meowz_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&config.dns.resolver),
                config.dns.proxy_resolver.clone(),
            ),
        ));
    } else {
        meowz_common::clear_host_resolver();
    }

    // Share the DNS config's resolver slot so runtime `set_resolver` swaps
    // reach the map's DIRECT adapters built from this slot (issue #514).
    let tunnel = Tunnel::new_with_policy(
        Arc::clone(&config.dns.resolver_slot),
        config.direct_policy.clone(),
    );
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let hold_api_tun_until_ready = !config.tun.enable
        && !config
            .listeners
            .named
            .iter()
            .any(|listener| matches!(listener.spec, meowz_config::ListenerSpec::Tun(_)))
        && api_endpoint_servable(&config.api);
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if hold_api_tun_until_ready {
        tunnel.hold_linux_tun_for_app_boot();
    }
    // The config-scoped `profile.store-selected` persistence owner — every
    // rebuild lane (API PUT, subscription/geodata republish) attaches
    // through it so groups share the startup store and enable epoch.
    tunnel.set_selection_backing(Arc::clone(&config.selection));
    tunnel.set_tailscale_registry(Arc::clone(meowz_common::global_tailscale_registry()));
    // Holds Weak<Tunnel> to avoid shutdown drop cycles; started after TUN settles.
    // The `ntp:` supervisor holds only a Weak at the tunnel so shutdown's
    // drop order can't strand it; the worker starts after TUN binding
    // settles below, and PUT reconciles it through the API lane
    // (issue #974).
    let ntp_supervisor = Arc::new(ntp::NtpSupervisor::new(&tunnel));
    meowz_tunnel::nftset::install(
        &tunnel,
        config
            .raw
            .dns
            .as_ref()
            .and_then(|d| d.nftset.as_ref())
            .and_then(|n| n.parse().ok().flatten()),
    );
    if !api_endpoint_servable(&config.api) {
        // No API can inspect individual connections. Keep cancellation handles
        // for cold reloads without storing their display metadata.
        tunnel.statistics().set_headless();
    }
    // Provider-sourced nodes resolve `dialer-proxy` names against this
    // registry; install before the first `update_routing` so it publishes
    // the initial route map (issue #489).
    tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
    // `type: dns` leaves — static and provider-sourced alike — resolve the
    // live resolver through this cell; `install_resolver_everywhere`
    // republishes the tunnel's slot into it on every DNS install
    // (issue #974).
    tunnel.set_dns_outbound_cell(Arc::clone(&config.provider_dns_cell));
    tunnel.set_mode(config.general.mode);
    tunnel.set_connection_notes(config.general.connection_notes);
    tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
    // `find-process-mode` — install before dispatch starts: the cell is
    // shared with the traffic ledger's app lookup (issue #974). `-t`
    // validation never reaches here; PUT/PATCH re-assert at commit.
    tunnel.set_process_lookup_mode(config.general.find_process_mode);
    tunnel.update_routing_with_https(
        config.proxies,
        config.rules,
        config.sub_rules,
        config.dialer_registry,
        config.https,
    );
    tunnel.spawn_background_tasks();
    let _reclaim_guard = reclaimer.as_ref().map(|r| {
        r.spawn_scavenger(
            Arc::downgrade(tunnel.statistics()),
            meowz::memory_reclaim::ScavengerPolicy::default(),
        )
    });

    // `dns.respect-rules`: hand the resolver generation its rule-routed
    // dialer directly (listeners and API routes are not yet running).
    if let Some(cell) = &config.dns.respect_rules_cell {
        meowz_tunnel::rules_dialer::publish(
            cell,
            &tunnel,
            config.dns.respect_rules_bootstrap.clone(),
        );
    }

    tunnel.reconcile_health_checks(&meowz_config::extract_health_check_specs_with_default(
        config.raw.proxy_groups.as_deref().unwrap_or(&[]),
        config.general.health_check_lazy,
    ));

    // The DNS server handle is shared with the API layer so `PUT /configs` can
    // hot-swap the resolver or rebind on a `dns.listen` change (issue #514).
    let dns_server_handle = Arc::new(parking_lot::RwLock::new(None));
    if let Some(listen_addr) = config.dns.listen_addr {
        let dns_server = DnsServer::new(Arc::clone(&config.dns.resolver), listen_addr);
        let slot = dns_server.resolver_slot();
        // Bind eagerly: a `dns.listen` failure (EADDRINUSE, sandbox deny)
        // is a hard startup error — there is no prior listener to fall
        // back to, and a detached `run()` would leave the process
        // "running" with a dead DNS endpoint (issue #641).
        let bound = dns_server
            .bind()
            .await
            .map_err(|e| anyhow::anyhow!("dns.listen {listen_addr}: {e}"))?;
        let shutdown = bound.shutdown_handle();
        let socket = bound.socket_weak();
        let task = tokio::spawn(async move {
            if let Err(e) = bound.run().await {
                error!("DNS server error: {}", e);
            }
        });
        *dns_server_handle.write() = Some(meowz_api::routes::DnsServerHandle {
            listen: listen_addr,
            task,
            resolver_slot: slot,
            socket: Some(socket),
            shutdown: Some(shutdown),
        });
    }

    // Interval-refresh loops are owned by a supervisor so commits that
    // swap the registry (PUT /configs, subscription refresh) can spawn or
    // abort tasks — startup reconciles the initial set (issue #543).
    let rule_provider_refresh =
        Arc::new(meowz_config::rule_provider_refresh::RefreshSupervisor::default());
    rule_provider_refresh.reconcile(&rule_providers);
    // The providers the startup build left out, recorded once now that it
    // runs (startup builds its providers more than once).
    config.dropped_providers.record();

    // Same supervision for `proxy-providers` `interval:` — reconciled
    // against the committed declarations on every registry swap
    // (`commit_proxy_providers`), and once here for the startup set
    // (issue #625).
    let proxy_provider_refresh =
        Arc::new(meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default());
    proxy_provider_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());

    // Providers the startup load left owing a remote fetch — served from
    // their on-disk cache, failed, or with a `proxy:` name that could not
    // resolve before `update_routing` populated the provider dialer
    // registry (issue #625) — fetch now, retrying with backoff.
    //
    // Detached, and after the listeners are up: a provider reached through
    // a proxy front is the flakiest thing at cold start, and awaiting it
    // here would leave the box with no listener, no DNS and no API for as
    // long as the fetch takes — or, if it is treated as fatal, refuse to
    // start at all over a third-party feed being down.
    meowz_config::proxy_provider::spawn_deferred_initial_fetches(&proxy_providers);

    {
        let raw_config = Arc::clone(&raw_config);
        let tunnel = tunnel.clone();
        let config_path = config_path.clone();
        let config_revision = config_revision.clone();
        let dns_server = Arc::clone(&dns_server_handle);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let rule_provider_refresh = Arc::clone(&rule_provider_refresh);
        let proxy_provider_refresh = Arc::clone(&proxy_provider_refresh);
        let provider_dialer_registry = config.provider_dialer_registry.clone();
        // Refresh never rebinds listeners, so the startup snapshot is the
        // right dependency set for the prospective-route sweep.
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meowz::subscription_refresh::run_loop_with_revision(
                raw_config,
                tunnel,
                config_path,
                config_revision,
                dns_server,
                rule_providers,
                proxy_providers,
                provider_dialer_registry,
                rule_provider_refresh,
                proxy_provider_refresh,
                running_listeners,
            )
            .await;
        });
    }

    // Rebuild context mirrors startup: a `--config-string` run had no
    // backing file, so provider `path:`/fakeip resolution must see the
    // same `cache_dir: None` here (issue #717). Geodata download targets
    // resolve under the `-d`/XDG home independently.
    let geodata_cache_dir = config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meowz_config::resource_cache_dir_for_config_path);

    #[cfg(feature = "surge-module-core")]
    tokio::spawn(meowz::module_refresh::run_loop(
        Arc::clone(&raw_config),
        tunnel.clone(),
        geodata_cache_dir.clone(),
        Arc::clone(&proxy_providers),
        Arc::clone(&rule_providers),
    ));

    // A referenced geosite DB that `build_config` failed to download is
    // tolerated absent (its rules no-match); keep retrying it in the
    // background so a transient CDN error does not last until restart.
    if config.geo_needs.geosite && !meowz_config::geosite_db_present(&config.geodata) {
        let geodata = config.geodata.clone();
        let tunnel = tunnel.clone();
        let raw_config = Arc::clone(&raw_config);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let dns_server = Arc::clone(&dns_server_handle);
        let cache_dir = geodata_cache_dir.clone();
        // Refreshes never rebind listeners — the startup snapshot is the
        // republish sweep's dependency set, as subscription_refresh's.
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meowz::geodata_fetch::missing_geosite_retry_loop(
                geodata,
                tunnel,
                raw_config,
                rule_providers,
                proxy_providers,
                running_listeners,
                dns_server,
                cache_dir,
            )
            .await;
        });
    }

    // `geo_needs` is the startup snapshot of which DBs the config references —
    // the tick refreshes only those.
    if config.geodata.auto_update {
        let geodata = config.geodata.clone();
        let geo_needs = config.geo_needs;
        let tunnel = tunnel.clone();
        let raw_config = Arc::clone(&raw_config);
        let rule_providers = Arc::clone(&rule_providers);
        let proxy_providers = Arc::clone(&proxy_providers);
        let dns_server = Arc::clone(&dns_server_handle);
        let cache_dir = geodata_cache_dir;
        let running_listeners = config.listeners.named.clone();
        tokio::spawn(async move {
            meowz::geodata_fetch::auto_update_loop(
                geodata,
                geo_needs,
                tunnel,
                raw_config,
                rule_providers,
                proxy_providers,
                running_listeners,
                dns_server,
                cache_dir,
            )
            .await;
        });
    }

    let sniffer_runtime = Arc::new(SnifferRuntime::new(config.sniffer));
    let auth = config.auth;
    // Suppress unused-variable warnings: sniffer_runtime and auth are
    // consumed only inside feature-gated listener blocks below.
    let _ = (&sniffer_runtime, &auth);
    // `take()`d by the TUN spawn paths below, which exist only under
    // `listener-tun`; the not-feature build moves it once at the end.
    #[cfg(feature = "listener-tun")]
    let mut early_binding = early_binding;

    // Bind before spawning the accept loops so a `port: 0` (ephemeral) listener
    // resolves to its OS-assigned port up front; the resolved ports are patched
    // into `named_listeners`, which feeds the startup logs and the API snapshot
    // (`GET /listeners`) below.
    use meowz_config::ListenerSpec;

    #[cfg(not(all(
        feature = "listener-tun",
        feature = "listener-mixed",
        feature = "listener-tproxy",
        feature = "listener-shadowsocks",
        feature = "listener-wireguard"
    )))]
    #[inline(never)]
    fn warn_listener_feature(name: &str, kind: &str, feature: &str) {
        tracing::warn!("listener '{name}': {kind} requires feature '{feature}'");
    }

    #[cfg(not(all(feature = "listener-anytls", feature = "listener-vless")))]
    #[inline(never)]
    fn fail_listener_feature(name: &str, kind: &str, feature: &str) -> anyhow::Error {
        let msg = format!("{kind} requires feature '{feature}'");
        listener_failed(name, &msg);
        anyhow::anyhow!("listener '{name}': {msg}")
    }

    let mut named_listeners = config.listeners.named.clone();
    #[cfg(any(
        all(feature = "listener-tun", target_os = "linux"),
        feature = "listener-mixed",
        feature = "listener-tproxy",
        feature = "listener-shadowsocks",
        feature = "listener-wireguard",
        feature = "listener-anytls",
        feature = "listener-vless"
    ))]
    let mut named_activation = NamedListenerActivation::default();
    #[cfg(not(any(
        all(feature = "listener-tun", target_os = "linux"),
        feature = "listener-mixed",
        feature = "listener-tproxy",
        feature = "listener-shadowsocks",
        feature = "listener-wireguard",
        feature = "listener-anytls",
        feature = "listener-vless"
    )))]
    let named_activation = NamedListenerActivation::default();
    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    let mut deferred_named_tun = None;
    for (index, nl) in named_listeners.iter_mut().enumerate() {
        let _ = index;
        // A named `type: tun` owns no socket — skip the bind entirely
        // (`""` is not a bindable address). It spawns here like every
        // named inbound, but its startup failures are fatal: the sole
        // effective TUN cannot be left half-started behind a "running"
        // banner, and no PUT-path rollback exists for it.
        if let ListenerSpec::Tun(cfg) = &nl.spec {
            #[cfg(all(feature = "listener-tun", target_os = "linux"))]
            {
                named_activation.defer = true;
                deferred_named_tun = Some((
                    index,
                    cfg.clone(),
                    nl.name.clone(),
                    nl.route_override.clone(),
                ));
            }
            #[cfg(all(feature = "listener-tun", not(target_os = "linux")))]
            {
                match spawn_named_tun(
                    &tunnel,
                    cfg,
                    &nl.name,
                    nl.route_override.clone(),
                    Arc::clone(&sniffer_runtime),
                    early_binding.take(),
                )
                .await
                {
                    Ok(NamedTunStartupOutcome::Ready(task)) => named_activation.track(index, task),
                    Err(msg) => {
                        listener_failed(&nl.name, &format!("TUN failed to start: {msg}"));
                        return Err(anyhow::anyhow!(
                            "listener '{}': TUN failed to start: {msg}",
                            nl.name
                        ));
                    }
                }
            }
            #[cfg(not(feature = "listener-tun"))]
            {
                let _ = cfg;
                warn_listener_feature(&nl.name, "type tun", "listener-tun");
                continue;
            }
            #[cfg(feature = "listener-tun")]
            {
                continue;
            }
        }
        let addr = bind_socket_addr(&nl.listen, nl.port)
            .map_err(|e| anyhow::anyhow!("listener '{}': {e}", nl.name))?;
        // Suppress unused-variable warning: addr is consumed only inside
        // feature-gated match arms below.
        let _ = addr;
        match &nl.spec {
            ListenerSpec::Mixed | ListenerSpec::Http | ListenerSpec::Socks5 => {
                #[cfg(feature = "listener-mixed")]
                {
                    let socket = match tokio::net::TcpListener::bind(addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    // `listeners[].routing-mark` — ingress SO_MARK on the
                    // listen socket; accepted sockets inherit it.
                    if !apply_listener_mark(&nl.name, &socket, nl.routing_mark) {
                        continue;
                    }
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let listener = MixedListener::new(tunnel.clone(), bound, nl.name.clone())
                        .with_sniffer(Arc::clone(&sniffer_runtime))
                        .with_auth(Arc::clone(&auth))
                        .with_lan_acl_slot(Arc::clone(&config.listeners.lan_acl_slot))
                        .with_client_acl(nl.client_acl.clone())
                        .with_max_connections(nl.max_connections)
                        .with_tcp_keepalive(config.listeners.tcp_keepalive)
                        .with_route_override(nl.route_override.clone())
                        // The SOCKS5 UDP-associate relay socket binds per
                        // association inside the listener — its mark cannot
                        // come from the listen socket's inheritance.
                        .with_routing_mark(nl.routing_mark);
                    named_activation.launch_tracked(index, move || {
                        Some(tokio::spawn(async move {
                            if let Err(e) = listener.run_on(socket).await {
                                error!("Listener error: {}", e);
                            }
                        }))
                    });
                }
                #[cfg(not(feature = "listener-mixed"))]
                {
                    warn_listener_feature(&nl.name, "mixed/http/socks", "listener-mixed");
                    continue;
                }
            }
            ListenerSpec::TProxy {
                sni,
                firewall,
                udp,
                udp_timeout,
                transparent,
            } => {
                #[cfg(feature = "listener-tproxy")]
                {
                    let socket = match meowz_listener::tproxy::bind_tcp(addr, *transparent) {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    // No `routing-mark` here: the parser already warns and
                    // drops it on `type: tproxy` — marking the transparent
                    // socket would mark the reply packets the policy rules
                    // must route back.
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let mut listener = TProxyListener::new(
                        tunnel.clone(),
                        bound,
                        *sni,
                        config.listeners.routing_mark,
                        nl.name.clone(),
                    );
                    if !*sni || sniffer_runtime.is_enabled() {
                        listener = listener.with_sniffer(Arc::clone(&sniffer_runtime));
                    }
                    let listener = listener
                        .with_max_connections(nl.max_connections)
                        .with_firewall(*firewall)
                        .with_udp(*udp, std::time::Duration::from_secs(*udp_timeout))
                        .with_tcp_keepalive(config.listeners.tcp_keepalive)
                        .with_transparent(*transparent)
                        .with_route_override(nl.route_override.clone())
                        .with_client_acl(nl.client_acl.clone());
                    // Firewall rules and the UDP TPROXY socket are fallible
                    // setup — run them eagerly so a failure can't drop the
                    // bound TCP socket inside a detached task (issue #641).
                    let listener = match listener.prepare(bound).await {
                        Ok(l) => l,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("setup failed: {e}"));
                            continue;
                        }
                    };
                    named_activation.launch_tracked(index, move || {
                        Some(tokio::spawn(async move {
                            if let Err(e) = listener.run_on(socket).await {
                                error!("TProxy listener error: {}", e);
                            }
                        }))
                    });
                }
                #[cfg(not(feature = "listener-tproxy"))]
                {
                    // `sni`/`firewall`/`udp`/`udp_timeout` are only consumed by
                    // the `listener-tproxy` build above; mark them used so the
                    // bindings don't trip `-D warnings` on tproxy-less feature
                    // sets.
                    let _ = (sni, firewall, udp, udp_timeout, transparent);
                    warn_listener_feature(&nl.name, "TProxy", "listener-tproxy");
                    continue;
                }
            }
            ListenerSpec::Shadowsocks(cfg) => {
                #[cfg(feature = "listener-shadowsocks")]
                {
                    use meowz_config::ObfsMode as CfgObfsMode;
                    use meowz_listener::SsObfsMode;

                    let socket = match tokio::net::TcpListener::bind(addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    if !apply_listener_mark(&nl.name, &socket, nl.routing_mark) {
                        continue;
                    }
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    let obfs = cfg.simple_obfs.as_ref().map(|o| match o.mode {
                        CfgObfsMode::Http => SsObfsMode::Http,
                        CfgObfsMode::Tls => SsObfsMode::Tls,
                    });
                    let listener = match ShadowsocksListener::new(
                        tunnel.clone(),
                        bound,
                        nl.name.clone(),
                        &cfg.cipher,
                        &cfg.password,
                        cfg.udp,
                        obfs,
                    ) {
                        Ok(l) => l
                            .with_max_connections(nl.max_connections)
                            .with_tcp_keepalive(config.listeners.tcp_keepalive)
                            .with_route_override(nl.route_override.clone())
                            .with_client_acl(nl.client_acl.clone())
                            // The UDP relay socket binds inside the
                            // listener — the TCP listen socket's mark
                            // can't reach it.
                            .with_routing_mark(nl.routing_mark),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid shadowsocks config: {e}"));
                            continue;
                        }
                    };
                    // The UDP relay socket binds eagerly — otherwise a UDP
                    // bind failure would drop the already-bound TCP socket
                    // when the detached task exits (issue #641).
                    let udp_sock = match listener.bind_udp(bound).await {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &e.to_string());
                            continue;
                        }
                    };
                    named_activation.launch_tracked(index, move || {
                        Some(tokio::spawn(async move {
                            if let Err(e) = listener.run_on_udp(socket, udp_sock).await {
                                error!("Shadowsocks listener error: {}", e);
                            }
                        }))
                    });
                }
                #[cfg(not(feature = "listener-shadowsocks"))]
                {
                    let _ = cfg;
                    warn_listener_feature(&nl.name, "shadowsocks", "listener-shadowsocks");
                    continue;
                }
            }
            ListenerSpec::WireGuard(cfg) => {
                #[cfg(feature = "listener-wireguard")]
                {
                    // UDP bind here (not inside the listener) so a
                    // `port: 0` resolves to the real port for the
                    // `/listeners` snapshot — the same bind-before-spawn
                    // contract the TCP listeners follow.
                    let socket = match WireGuardListener::bind(addr) {
                        Ok(s) => s,
                        Err(e) => {
                            listener_failed(&nl.name, &format!("bind {addr} failed: {e}"));
                            continue;
                        }
                    };
                    // No `routing-mark` here either — the parser warns and
                    // drops it on `type: wireguard`; marking the responder
                    // socket would mark handshake replies the policy rules
                    // must route back.
                    let bound = socket.local_addr().unwrap_or(addr);
                    nl.port = bound.port();
                    // meowz-listener takes plain ctor args, never a
                    // meowz-config type — map the validated config onto
                    // the listener-facing spec.
                    let spec = meowz_listener::WgListenerSpec {
                        private_key: cfg.private_key,
                        peers: cfg
                            .peers
                            .iter()
                            .map(|p| meowz_listener::WgPeerSpec {
                                public_key: p.public_key,
                                preshared_key: p.preshared_key,
                                allowed_ips: p.allowed_ips.clone(),
                                name: p.name.clone(),
                                reserved: p.reserved,
                            })
                            .collect(),
                        mtu: cfg.mtu,
                        udp: cfg.udp,
                        udp_timeout: cfg.udp_timeout,
                    };
                    let listener = WireGuardListener::new(tunnel.clone(), spec, nl.name.clone())
                        .with_max_connections(nl.max_connections)
                        .with_sniffer(Arc::clone(&sniffer_runtime))
                        .with_route_override(nl.route_override.clone())
                        .with_client_acl(nl.client_acl.clone());
                    let name = nl.name.clone();
                    named_activation.launch_tracked(index, move || match listener.spawn(socket) {
                        Ok(guard) => Some(tokio::spawn(async move {
                            if let Err(e) = guard.wait().await {
                                error!("WireGuard listener error: {e}");
                            }
                        })),
                        Err(e) => {
                            listener_failed(&name, &format!("spawn failed: {e}"));
                            None
                        }
                    });
                }
                #[cfg(not(feature = "listener-wireguard"))]
                {
                    let _ = cfg;
                    warn_listener_feature(&nl.name, "wireguard", "listener-wireguard");
                    continue;
                }
            }
            ListenerSpec::Anytls(cfg) => {
                #[cfg(feature = "listener-anytls")]
                {
                    // TLS material + padding resolve BEFORE any socket is
                    // bound: a bad PEM, mixed cert/key form, or broken
                    // scheme fails the listener outright — never leaves
                    // bound sockets behind on a "skipped" entry.
                    let spec = anytls_listener_spec(cfg);
                    let listener = match meowz_listener::AnytlsListener::new(
                        tunnel.clone(),
                        nl.name.clone(),
                        spec,
                    ) {
                        Ok(l) => std::sync::Arc::new(
                            l.with_max_connections(nl.max_connections)
                                .with_tcp_keepalive(config.listeners.tcp_keepalive)
                                .with_route_override(nl.route_override.clone())
                                .with_client_acl(nl.client_acl.clone()),
                        ),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid anytls config: {e}"));
                            return Err(anyhow::anyhow!(
                                "listener '{}': invalid anytls config: {e}",
                                nl.name
                            ));
                        }
                    };
                    // Bind every configured address eagerly and
                    // atomically: any bind/mark failure fails the whole
                    // listener and the already-bound sockets drop with
                    // the returned Vec (upstream iterates all listen
                    // addresses; partial binds release on drop here).
                    let sockets =
                        bind_multi_tcp_sockets(&nl.name, &cfg.addresses, nl.routing_mark).await?;
                    // Publish the REAL bound endpoints: `local_addr()`
                    // from EVERY socket, collected atomically — a single
                    // failure used to drop that entry and `zip`-misalign
                    // the rest. Snapshot top-level `listen`/`port` and
                    // the `addresses` array from this ONE complete list
                    // so they can never diverge (F11).
                    let bound_addrs: Vec<(String, u16)> = sockets
                        .iter()
                        .map(|s| {
                            s.local_addr()
                                .map(|b| (b.ip().to_string(), b.port()))
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "listener '{}': bound address read failed: {e}",
                                        nl.name
                                    )
                                })
                        })
                        .collect::<Result<_, _>>()?;
                    if let ListenerSpec::Anytls(cfg) = &mut nl.spec {
                        for (a, (ip, port)) in cfg.addresses.iter_mut().zip(&bound_addrs) {
                            a.listen = ip.clone();
                            a.port = *port;
                        }
                    }
                    if let Some((ip, port)) = bound_addrs.first() {
                        nl.listen = ip.clone();
                        nl.port = *port;
                    }
                    for socket in sockets {
                        let listener = std::sync::Arc::clone(&listener);
                        named_activation.launch_tracked(index, move || {
                            Some(tokio::spawn(async move {
                                if let Err(e) = listener.run_on(socket).await {
                                    error!("AnyTLS listener error: {}", e);
                                }
                            }))
                        });
                    }
                }
                #[cfg(not(feature = "listener-anytls"))]
                {
                    let _ = cfg;
                    // Same contract as the feature-on arm: a listener that
                    // cannot start fails startup — a silent skip would
                    // still publish it in the /listeners snapshot (F09).
                    return Err(fail_listener_feature(&nl.name, "anytls", "listener-anytls"));
                }
            }
            ListenerSpec::Vless(cfg) => {
                #[cfg(feature = "listener-vless")]
                {
                    let security = vless_security_spec(&cfg.security);
                    let spec = meowz_listener::VlessListenerSpec {
                        users: cfg
                            .users
                            .iter()
                            .map(|u| meowz_listener::VlessUserSpec {
                                username: u.username.clone(),
                                uuid: u.uuid,
                            })
                            .collect(),
                        security,
                        udp: cfg.udp,
                    };
                    let listener = match meowz_listener::VlessListener::new(
                        tunnel.clone(),
                        nl.name.clone(),
                        spec,
                    ) {
                        Ok(l) => std::sync::Arc::new(
                            l.with_max_connections(nl.max_connections)
                                .with_tcp_keepalive(config.listeners.tcp_keepalive)
                                .with_route_override(nl.route_override.clone())
                                .with_client_acl(nl.client_acl.clone()),
                        ),
                        Err(e) => {
                            listener_failed(&nl.name, &format!("invalid vless config: {e}"));
                            return Err(anyhow::anyhow!(
                                "listener '{}': invalid vless config: {e}",
                                nl.name
                            ));
                        }
                    };
                    // Same atomic multi-bind contract as AnyTLS. REALITY
                    // self-loop protection learns the real endpoints before
                    // any accept task can classify a probe — important when
                    // `port: 0` resolves to ephemeral ports.
                    let sockets =
                        bind_multi_tcp_sockets(&nl.name, &cfg.addresses, nl.routing_mark).await?;
                    let bound_addrs: Vec<(String, u16)> = sockets
                        .iter()
                        .map(|s| {
                            s.local_addr()
                                .map(|b| {
                                    listener.note_bound_endpoint(s, b);
                                    (b.ip().to_string(), b.port())
                                })
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "listener '{}': bound address read failed: {e}",
                                        nl.name
                                    )
                                })
                        })
                        .collect::<Result<_, _>>()?;
                    if let ListenerSpec::Vless(cfg) = &mut nl.spec {
                        for (a, (ip, port)) in cfg.addresses.iter_mut().zip(&bound_addrs) {
                            a.listen = ip.clone();
                            a.port = *port;
                        }
                    }
                    if let Some((ip, port)) = bound_addrs.first() {
                        nl.listen = ip.clone();
                        nl.port = *port;
                    }
                    for socket in sockets {
                        let listener = std::sync::Arc::clone(&listener);
                        named_activation.launch_tracked(index, move || {
                            Some(tokio::spawn(async move {
                                if let Err(e) = listener.run_on(socket).await {
                                    error!("VLESS listener error: {}", e);
                                }
                            }))
                        });
                    }
                }
                #[cfg(not(feature = "listener-vless"))]
                {
                    let _ = cfg;
                    return Err(fail_listener_feature(&nl.name, "vless", "listener-vless"));
                }
            }
            ListenerSpec::Tun(_) | ListenerSpec::Tailscale(_) => {}
        }
    }

    meowz_api::routes::tailscale::commit_tailscale_generation(
        &tunnel,
        &config.raw,
        config.tailscale_nodes,
    );

    // On Linux, finish the startup-fatal bind operations before a named
    // TUN can acquire host resources. Do not serve the controller until the
    // named listener reports ready; its API ownership contract is unchanged.
    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    let named_was_prepared = deferred_named_tun.is_some();
    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    let mut named_startup_stopped = false;
    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    let named_controller_socket = if let Some((index, cfg, name, route_override)) =
        deferred_named_tun
    {
        prepare_named_tun_startup(
            async {
                let tcp = match config.api.external_controller {
                    Some(addr) => Some(bind_tcp_controller(addr).await?),
                    None => None,
                };
                if api_endpoint_servable(&config.api) {
                    // This can download and unzip. Do not arm the named TUN
                    // signal handler until this unrelated work has finished.
                    prepare_external_ui(&config.api, &tunnel).await;
                }
                Ok(tcp)
            },
            async {
                // Named startup is the only path armed here. Providers and
                // fatal socket reservations already finished; no controller
                // can race a replacement while this generation starts.
                let sigterm = startup_sigterm_receiver(&mut startup_sigterm)?;
                match spawn_named_tun(
                    &tunnel,
                    &cfg,
                    &name,
                    route_override,
                    Arc::clone(&sniffer_runtime),
                    early_binding.take(),
                    sigterm,
                )
                .await
                {
                    Ok(NamedTunStartupOutcome::Ready(task)) => named_activation.track(index, task),
                    Ok(NamedTunStartupOutcome::Stopped) => named_startup_stopped = true,
                    Err(msg) => {
                        listener_failed(&name, &format!("TUN failed to start: {msg}"));
                        anyhow::bail!("listener '{name}': TUN failed to start: {msg}");
                    }
                }
                Ok(())
            },
        )
        .await?
    } else {
        None
    };

    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    if named_startup_stopped {
        info!("Shutting down (SIGTERM during named TUN startup)...");
        ntp_supervisor.shutdown().await;
        meowz_common::traffic_ledger::uninstall();
        return Ok(None);
    }

    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let default_tun_startup_armed = config.tun.enable && !named_was_prepared;
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if default_tun_startup_armed {
        // Dashboard extraction is unrelated and may be blocking; finish
        // it before installing the early handler or exposing a controller.
        if api_endpoint_servable(&config.api) {
            prepare_external_ui(&config.api, &tunnel).await;
        }
        startup_sigterm_receiver(&mut startup_sigterm)?;
    }
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let mut deferred_tcp_controller = None;
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let mut deferred_unix_controller = None;

    // Start REST API if configured. Runs after the listener bind phase so the
    // `GET /listeners` snapshot reports OS-assigned ports for `port: 0`
    // (ephemeral) listeners rather than the configured `0`.
    let mut controller_file = None;
    // Owns the `external-controller-unix` socket-path cleanup for the
    // daemon's lifetime — declared out here so the guard drops at shutdown,
    // not when the endpoint block ends (issue #974).
    #[cfg(unix)]
    let mut _unix_socket_guard: Option<meowz_api::endpoint::UnixSocketGuard> = None;
    // Non-native transports configured by config key or CLI override warn
    // here too — `api_endpoint_servable` already excludes them, so an
    // unsupported-only config would otherwise go silent (issue #974).
    #[cfg(not(unix))]
    if let Some(ref unix_path) = config.api.external_controller_unix {
        warn!("external-controller-unix '{unix_path}' ignored — Unix sockets are unsupported on this platform");
    }
    #[cfg(not(windows))]
    if let Some(ref pipe_name) = config.api.external_controller_pipe {
        warn!("external-controller-pipe '{pipe_name}' ignored — named pipes are Windows-only");
    }
    // The HTTPS endpoint is a build feature, not just a platform gate:
    // `minimal` leaves it out (ADR-0007) and parses the key as dead
    // config — loud like the plugin placeholders, never silently dropped
    // (issue #974).
    #[cfg(not(feature = "api-tls"))]
    if let Some(ref tls_addr) = config.api.external_controller_tls {
        warn!("external-controller-tls '{tls_addr}' ignored — the HTTPS controller is not compiled into this build (feature 'api-tls')");
    }
    // The controller can serve while the startup TUN changes the active
    // outbound path. Publish its diagnostic generation once that settles.
    let startup_route_publication = (cfg!(feature = "listener-tun") && config.tun.enable)
        .then(meowz_common::route_check::publishing);
    let controller_startup = async {
        if api_endpoint_servable(&config.api) {
            #[cfg(all(target_os = "linux", feature = "listener-tun"))]
            if !named_was_prepared && !default_tun_startup_armed {
                prepare_external_ui(&config.api, &tunnel).await;
            }
            #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
            prepare_external_ui(&config.api, &tunnel).await;
            let api_server = std::sync::Arc::new(
                ApiServer::new_with_lan_acl(
                    tunnel.clone(),
                    config.api.external_controller,
                    config.api.secret.clone(),
                    config.api.cors.clone(),
                    config_path.clone(),
                    Arc::clone(&raw_config),
                    log_tx.clone(),
                    Arc::clone(&proxy_providers),
                    Arc::clone(&rule_providers),
                    Arc::clone(&rule_provider_refresh),
                    Arc::clone(&proxy_provider_refresh),
                    named_listeners.clone(),
                    config.api.external_ui.as_deref(),
                    config.api.external_ui_name.as_deref(),
                    Arc::clone(&dns_server_handle),
                    config.provider_dialer_registry.clone(),
                    Some({
                        let supervisor = Arc::clone(&ntp_supervisor);
                        Arc::new(move |cfg| supervisor.reconcile(cfg))
                            as meowz_api::routes::NtpReconcile
                    }),
                    Arc::clone(&config.listeners.lan_acl_slot),
                )
                .with_config_revision(config_revision.clone())
                .with_listener_status(named_activation.status()),
            );
            // Every configured endpoint attempts its own bind: the plain TCP
            // controller stays startup-fatal (issue #641), while the TLS/unix/
            // pipe listeners are best-effort — a bad one is logged and skipped
            // so the rest still serve (issue #974).
            let mut bound_any = false;
            if let Some(api_addr) = config.api.external_controller {
                #[cfg(all(feature = "listener-tun", target_os = "linux"))]
                let socket = match named_controller_socket {
                    Some(socket) => socket,
                    None => bind_tcp_controller(api_addr).await?,
                };
                #[cfg(not(all(feature = "listener-tun", target_os = "linux")))]
                let socket = bind_tcp_controller(api_addr).await?;
                bound_any = true;
                let server = std::sync::Arc::clone(&api_server);
                #[cfg(all(target_os = "linux", feature = "listener-tun"))]
                if named_was_prepared {
                    deferred_tcp_controller = Some((socket, server));
                } else {
                    controller_file = launch_tcp_controller(
                        socket,
                        server,
                        config.api.secret.as_deref(),
                        config_path.as_deref(),
                    );
                }
                #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
                {
                    controller_file = launch_tcp_controller(
                        socket,
                        server,
                        config.api.secret.as_deref(),
                        config_path.as_deref(),
                    );
                }
            }
            // On builds without `api-tls` the field is dead config — the warn
            // above already named it; this arm is what the feature compiles.
            #[cfg(feature = "api-tls")]
            if let Some(ref tls_addr) = config.api.external_controller_tls {
                match meowz_api::endpoint::bind_tls(
                    tls_addr,
                    config.api.tls_certificate.as_deref(),
                    config.api.tls_private_key.as_deref(),
                )
                .await
                {
                    Ok(endpoint) => {
                        bound_any = true;
                        info!("REST API (TLS) listening on https://{}", endpoint.addr());
                        let server = std::sync::Arc::clone(&api_server);
                        let launch = move || {
                            tokio::spawn(async move {
                                if let Err(e) = server.serve_tls_on(endpoint).await {
                                    error!("API TLS server error: {e}");
                                }
                            });
                        };
                        #[cfg(all(target_os = "linux", feature = "listener-tun"))]
                        named_activation.launch(launch);
                        #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
                        launch();
                    }
                    Err(e) => {
                        error!("external-controller-tls {tls_addr}: {e:#} — endpoint skipped");
                    }
                }
            }
            #[cfg(unix)]
            if let Some(ref unix_path) = config.api.external_controller_unix {
                #[cfg(all(target_os = "linux", feature = "listener-tun"))]
                let defer_unix = named_was_prepared;
                #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
                let defer_unix = false;
                if defer_unix {
                    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
                    {
                        deferred_unix_controller =
                            Some((unix_path, Arc::clone(&api_server), bound_any));
                    }
                    // Only report all endpoints unavailable after this late
                    // reservation has actually been attempted.
                    bound_any = true;
                } else {
                    match meowz_api::endpoint::bind_unix(unix_path).await {
                        Ok((endpoint, guard)) => {
                            bound_any = true;
                            _unix_socket_guard = Some(launch_unix_controller(
                                endpoint,
                                guard,
                                Arc::clone(&api_server),
                            ));
                        }
                        Err(e) => {
                            error!(
                                "external-controller-unix {unix_path}: {e:#} — endpoint skipped"
                            );
                        }
                    }
                }
            }

            #[cfg(windows)]
            if let Some(ref pipe_name) = config.api.external_controller_pipe {
                match meowz_api::endpoint::bind_pipe(pipe_name) {
                    Ok(endpoint) => {
                        bound_any = true;
                        info!("REST API listening on named pipe {pipe_name}");
                        let server = std::sync::Arc::clone(&api_server);
                        tokio::spawn(async move {
                            if let Err(e) = server.serve_on(endpoint).await {
                                error!("API pipe server error: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        error!("external-controller-pipe '{pipe_name}': {e:#} — endpoint skipped");
                    }
                }
            }
            if !bound_any {
                error!(
                    "external-controller endpoints are configured but no controller is available"
                );
            }
        }

        Ok::<(), anyhow::Error>(())
    };
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let Some(sigterm) = startup_sigterm.as_mut() {
        match startup_readiness_or_shutdown(controller_startup, receive_startup_sigterm(sigterm))
            .await
        {
            None => {
                drop((
                    named_activation,
                    deferred_tcp_controller,
                    _unix_socket_guard,
                ));
                return finish_tun_startup_stop(&tunnel, &ntp_supervisor)
                    .await
                    .map(|()| None);
            }
            Some(Err(error)) => {
                drop((
                    named_activation,
                    deferred_tcp_controller,
                    _unix_socket_guard,
                ));
                finish_tun_startup_stop(&tunnel, &ntp_supervisor).await?;
                return Err(error);
            }
            Some(Ok(())) => {}
        }
    } else {
        controller_startup.await?;
    }
    #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
    controller_startup.await?;

    // TUN inbound (issue #326) — spawned from the top-level `tun:` section,
    // not the `listeners:` array (mihomo layout).
    let top_level_tun_startup = async {
        if config.tun.enable {
            #[cfg(feature = "listener-tun")]
            {
                // Snapshot the TunConfig this generation is built from — the
                // Ready arm re-validates against the *committed* config.
                let startup_tun = config.tun.clone();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                let mut listener = TunListener::new(
                    tunnel.clone(),
                    tun_config_to_listener_config(&config.tun),
                    "meowz-tun".to_string(),
                )
                .with_readiness_signal(ready_tx)
                .with_sniffer(Arc::clone(&sniffer_runtime))
                .with_tcp_dns_hijack(config.tun.dns_hijack);
                // The global-route binding installed before the config build
                // moves into the listener, which clears it with its routes —
                // or right away if startup fails (issue #695).
                if let Some(binding) = early_binding.take() {
                    listener = listener.with_outbound_binding(binding);
                }

                #[cfg(target_os = "linux")]
                let (listener, startup_owner) = listener.with_startup_retirement();
                #[cfg(target_os = "linux")]
                if let Some(owner) = startup_owner.as_ref() {
                    if !tunnel.register_starting_linux_tun(owner) {
                        anyhow::bail!("Linux TUN process shutdown has begun");
                    }
                }
                let handle = tokio::spawn(async move {
                    if let Err(e) = listener.run().await {
                        error!("TUN listener error: {}", e);
                    }
                });

                // Await device readiness before treating TUN as "running".
                // If device creation fails (permission denied, etc.) the
                // notifier sends `TunReady::Failed` immediately — no timeout
                // wait.  Only a genuinely stuck setup hits the timeout.
                match tokio::time::timeout(meowz_api::TUN_STARTUP_TIMEOUT, ready_rx).await {
                    Ok(Ok(meowz_listener::TunReady::Ready {
                        core_done,
                        udp_flows,
                        retirement,
                    })) => {
                        publish_tun_if_committed(
                            &tunnel,
                            &raw_config,
                            &startup_tun,
                            meowz_tunnel::TunHandle {
                                task: handle,
                                owner: meowz_tunnel::TunOwner::TopLevel,
                                core_done: Some(core_done),
                                retirement,
                                udp_flows,
                            },
                        )
                        .await;
                    }
                    Ok(Ok(meowz_listener::TunReady::Failed(msg))) => {
                        if msg.contains("wintun.dll") {
                            error!("TUN listener failed to start: {msg}");
                        } else {
                            error!(
                                "TUN listener failed to start: {msg} — \
                             check permissions / admin / CAP_NET_ADMIN"
                            );
                        }
                        meowz_api::routes::tun_failed(format!(
                            "TUN failed to start and was turned off: {msg}"
                        ));
                        #[cfg(target_os = "linux")]
                        meowz_tunnel::tun_retirement::settle_startup_failure(
                            handle,
                            startup_owner.as_deref(),
                        )
                        .await;
                        #[cfg(not(target_os = "linux"))]
                        handle.abort();
                        rollback_tun_enable(&tunnel, &raw_config).await;
                    }
                    Ok(Err(_)) => {
                        error!("TUN listener readiness signal dropped unexpectedly");
                        meowz_api::routes::tun_failed(
                            "TUN failed to start and was turned off: the listener exited".into(),
                        );
                        #[cfg(target_os = "linux")]
                        meowz_tunnel::tun_retirement::settle_startup_failure(
                            handle,
                            startup_owner.as_deref(),
                        )
                        .await;
                        #[cfg(not(target_os = "linux"))]
                        handle.abort();
                        rollback_tun_enable(&tunnel, &raw_config).await;
                    }
                    Err(_) => {
                        let timeout = meowz_api::TUN_STARTUP_TIMEOUT.as_secs();
                        error!("TUN listener startup timed out after {timeout} s");
                        meowz_api::routes::tun_failed(format!(
                            "TUN failed to start and was turned off: timed out after {timeout} s"
                        ));
                        #[cfg(target_os = "linux")]
                        meowz_tunnel::tun_retirement::settle_startup_failure(
                            handle,
                            startup_owner.as_deref(),
                        )
                        .await;
                        #[cfg(not(target_os = "linux"))]
                        handle.abort();
                        rollback_tun_enable(&tunnel, &raw_config).await;
                    }
                }
            }
            #[cfg(not(feature = "listener-tun"))]
            {
                let _ = early_binding;
                warn!("tun.enable is set but this build lacks the 'listener-tun' feature");
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let Some(sigterm) = startup_sigterm
        .as_mut()
        .filter(|_| default_tun_startup_armed)
    {
        // Cancel the coordinator, not its worker. A provisional owner is
        // registered synchronously before spawn; if it already committed,
        // the installed ownership slot is covered by the same final fence.
        match startup_readiness_or_shutdown(top_level_tun_startup, receive_startup_sigterm(sigterm))
            .await
        {
            None => {
                drop(controller_file);
                drop(_unix_socket_guard);
                return finish_tun_startup_stop(&tunnel, &ntp_supervisor)
                    .await
                    .map(|()| None);
            }
            Some(Err(error)) => {
                drop(controller_file);
                drop(_unix_socket_guard);
                finish_tun_startup_stop(&tunnel, &ntp_supervisor).await?;
                return Err(error);
            }
            Some(Ok(())) => {}
        }
    } else {
        top_level_tun_startup.await?;
    }
    #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
    top_level_tun_startup.await?;

    drop(startup_route_publication);

    // Start the NTP worker now that routing, the resolver hook, and any
    // TUN binding are settled — its own dial may ride the tunnel.
    // Reconcile from the COMMITTED document rather than the boot
    // `config.ntp` snapshot: the API lane has been serving since before
    // the TUN wait, and a PUT committed in that window already swapped
    // `raw_config` and fired its own reconcile — firing the stale boot
    // target now would resurrect a worker the operator just disabled
    // (issue #974 review). The resolve+reconcile pair runs inside the
    // `CONFIG_MUTATION` lane so it cannot split a PUT's commit (publish
    // seen, its reconcile still pending) — either this fires before the
    // PUT's own reconcile or it already sees the fully committed
    // document. A committed document always resolves (PUT admission
    // gates `resolve_ntp`); on a defect leave the worker stopped and
    // say so.
    let settle_ntp = async {
        let _mutation = meowz_api::routes::CONFIG_MUTATION.lock().await;
        // Arm the supervisor only now that readiness settled: a PUT
        // committed while the TUN wait was open already fired its own
        // reconcile — stored, never spawned — and its stored config
        // starts below (issue #974 review).
        ntp_supervisor.settle();
        match meowz_config::resolve_ntp(&raw_config.read()) {
            Ok(ntp) => ntp_supervisor.reconcile(ntp),
            Err(e) => warn!("startup ntp resolution failed; worker left stopped: {e}"),
        }
    };
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let Some(sigterm) = startup_sigterm.as_mut() {
        if startup_readiness_or_shutdown(settle_ntp, receive_startup_sigterm(sigterm))
            .await
            .is_none()
        {
            drop((
                named_activation,
                deferred_tcp_controller,
                _unix_socket_guard,
            ));
            return finish_tun_startup_stop(&tunnel, &ntp_supervisor)
                .await
                .map(|()| None);
        }
    } else {
        settle_ntp.await;
    }
    #[cfg(not(all(target_os = "linux", feature = "listener-tun")))]
    settle_ntp.await;

    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let (Some(sigterm), Some((path, server, other_bound))) =
        (startup_sigterm.as_mut(), deferred_unix_controller)
    {
        // MVR uses socket-path existence as a readiness hint. Preserve the
        // narrow bind-to-serving handoff: place the inode only after the
        // other startup waits, and schedule its exact server before any
        // synchronous suffix activation. There is no atomic inode/serve.
        match startup_readiness_or_shutdown(
            meowz_api::endpoint::bind_unix(path),
            receive_startup_sigterm(sigterm),
        )
        .await
        {
            None => {
                drop((named_activation, deferred_tcp_controller));
                return finish_tun_startup_stop(&tunnel, &ntp_supervisor)
                    .await
                    .map(|()| None);
            }
            Some(Ok((endpoint, guard))) => {
                _unix_socket_guard = Some(launch_unix_controller(endpoint, guard, server));
            }
            Some(Err(e)) => {
                error!("external-controller-unix {path}: {e:#} — endpoint skipped");
                if !other_bound {
                    error!("external-controller endpoints are configured but no controller is available");
                }
            }
        }
    }

    // Named reservations other than the Unix endpoint are not advertised
    // until all cancellable startup waits finish.

    named_activation.release();
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let Some((socket, server)) = deferred_tcp_controller {
        controller_file = launch_tcp_controller(
            socket,
            server,
            config.api.secret.as_deref(),
            config_path.as_deref(),
        );
    }

    // Only now: a signal before `shutdown.wait()` installs its handler
    // kills the process, which must not read as an unclean exit.
    meowz_common::logbook::engine_started(config_path.as_deref().unwrap_or("--config-string"));
    if let Some(on_ready) = on_ready {
        on_ready()?;
    }
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if hold_api_tun_until_ready {
        let sigterm = startup_sigterm_receiver(&mut startup_sigterm)?;
        // A queued stop wins over opening admission, even if the remainder
        // of app startup can complete immediately. After this point any
        // acquired API generation is covered by this same consumer.
        if !release_api_tun_after_boot(&tunnel, receive_startup_sigterm(sigterm)).await? {
            finish_tun_startup_stop(&tunnel, &ntp_supervisor).await?;
            meowz_common::logbook::engine_stopped(meowz_common::logbook::Stop::Requested(
                "SIGTERM",
            ));
            return Ok(None);
        }
    }

    info!("MeowZ is running");
    if let Some(ref reclaimer) = reclaimer {
        reclaimer.reclaim_current_thread_and_c_heap();
    }

    // Wait for shutdown signal
    #[cfg(all(feature = "listener-tun", target_os = "linux"))]
    let by = match startup_sigterm {
        Some(mut sigterm) => tokio::select! {
            _ = tokio::signal::ctrl_c() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        },
        None => shutdown.wait().await?,
    };
    #[cfg(not(all(feature = "listener-tun", target_os = "linux")))]
    let by = shutdown.wait().await?;
    info!("Shutting down ({by})...");
    meowz_api::routes::begin_shutdown();
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    let tun_cleanup_failure = linux_final_tun_cleanup(
        &tunnel,
        meowz_listener::tun::begin_linux_tun_process_shutdown,
    )
    .await;
    ntp_supervisor.shutdown().await;
    // Serialize with config reloads, stop accepting DNS queries, and drain
    // active query tasks before freezing fake-IP persistence. If a reload is
    // wedged (e.g. cold TUN startup), bound the wait and rely on the shutdown
    // fence to prevent a late resolver/DNS publish.
    let mutation = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        meowz_api::routes::CONFIG_MUTATION.lock(),
    )
    .await
    {
        Ok(guard) => Some(guard),
        Err(_) => {
            warn!(
                "shutdown: timed out waiting for config mutation lane; proceeding with DNS stop and final fake-IP persist"
            );
            None
        }
    };
    {
        let old_dns = dns_server_handle.write().take();
        if let Some(mut handle) = old_dns {
            if let Some(stop) = &handle.shutdown {
                stop.stop();
            } else {
                handle.task.abort();
            }
            const DNS_SHUTDOWN_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
            if tokio::time::timeout(DNS_SHUTDOWN_WAIT, &mut handle.task)
                .await
                .is_err()
            {
                warn!(
                    "DNS server did not finish graceful stop within {}s; aborting",
                    DNS_SHUTDOWN_WAIT.as_secs()
                );
                handle.task.abort();
            }
        }
    }
    meowz_api::routes::tailscale::shutdown_tailscale_runtime(&tunnel).await;

    // Global host-resolver hook holds an Arc to this resolver, so FileStore
    // Drop would not run before process exit. Freeze + persist explicitly on
    // the blocking pool and surface write failures.
    let resolver = tunnel.resolver();
    match tokio::task::spawn_blocking(move || resolver.shutdown_fake_ip()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("fakeip: final shutdown persist failed: {e}"),
        Err(e) => error!("fakeip: final shutdown persist task failed: {e}"),
    }
    meowz_common::clear_host_resolver();
    #[cfg(all(target_os = "linux", feature = "listener-tun"))]
    if let Some(proof) = tun_cleanup_failure {
        meowz_common::traffic_ledger::uninstall();
        drop(controller_file);
        anyhow::bail!("Linux TUN cleanup {proof:?} at process shutdown");
    }
    meowz_common::logbook::engine_stopped(meowz_common::logbook::Stop::Requested(by));
    meowz_common::traffic_ledger::uninstall();
    drop(controller_file);

    // Caller keeps this guard until the runtime itself is dropped (None when
    // the bounded lane wait timed out under the shutdown fence).
    Ok(mutation)
}

/// Post-Ready process shutdown is distinct from an API config change.
/// Top-level and named owners both retire from the exact stored slot.
/// A missing slot is not clean while setup may still own it.
#[cfg(all(target_os = "linux", feature = "listener-tun"))]
async fn linux_final_tun_cleanup(
    tunnel: &Tunnel,
    fence: impl Fn() -> bool,
) -> Option<meowz_tunnel::tun_retirement::CleanupProof> {
    use meowz_tunnel::tun_retirement::CleanupProof;
    let provisional = tunnel.fence_starting_linux_tuns();
    let unowned_at_fence = fence();
    let mut provisional_failure = None;
    let had_provisional = !provisional.is_empty();
    for owner in provisional {
        let initial = owner.quiesce(std::time::Duration::from_secs(10)).await;
        let proof = if initial == CleanupProof::Pending {
            warn!("provisional TUN cleanup pending; retaining the runtime");
            owner.wait_for_terminal().await
        } else {
            initial
        };
        if !proof.allows_replacement() {
            provisional_failure = Some(proof);
        }
    }
    let proof = match tunnel.retire_linux_tun_at_process_exit().await {
        CleanupProof::NoResource if !unowned_at_fence && !(had_provisional && fence()) => {
            CleanupProof::Unconfirmed
        }
        CleanupProof::Restored if !fence() => CleanupProof::Unconfirmed,
        observed => observed,
    };
    provisional_failure.or_else(|| (!proof.allows_replacement()).then_some(proof))
}

/// Holds the previously-after-TUN listeners' exact sockets without
/// launching accept tasks. A startup failure drops the closures and sockets.
#[derive(Default)]
struct NamedListenerActivation {
    defer: bool,
    pending: Vec<Box<dyn FnOnce() + Send>>,
    active: Arc<RwLock<NamedListenerTasks>>,
}

#[derive(Default)]
struct NamedListenerTasks {
    ready: bool,
    by_index: std::collections::HashMap<usize, Vec<tokio::task::AbortHandle>>,
}

impl NamedListenerActivation {
    #[allow(dead_code, reason = "no-feature builds have no accept loops")]
    fn launch(&mut self, launch: impl FnOnce() + Send + 'static) {
        if self.defer {
            self.pending.push(Box::new(launch));
        } else {
            launch();
        }
    }

    fn status(&self) -> meowz_api::ListenerStatus {
        let active = Arc::clone(&self.active);
        Arc::new(move |index| {
            let active = active.read();
            // A multi-address listener reports the complete address set.
            active.ready
                && active
                    .by_index
                    .get(&index)
                    .is_some_and(|tasks| tasks.iter().all(|task| !task.is_finished()))
        })
    }

    #[cfg(feature = "listener-tun")]
    fn track(&self, index: usize, task: tokio::task::AbortHandle) {
        self.active
            .write()
            .by_index
            .entry(index)
            .or_default()
            .push(task);
    }

    #[allow(dead_code, reason = "no-feature builds have no accept loops")]
    fn launch_tracked(
        &mut self,
        index: usize,
        launch: impl FnOnce() -> Option<tokio::task::JoinHandle<()>> + Send + 'static,
    ) {
        let active = Arc::clone(&self.active);
        self.launch(move || {
            if let Some(task) = launch() {
                active
                    .write()
                    .by_index
                    .entry(index)
                    .or_default()
                    .push(task.abort_handle());
            }
        });
    }

    fn release(self) {
        for launch in self.pending {
            launch();
        }
        self.active.write().ready = true;
    }
}

#[cfg(test)]
#[tokio::test]
async fn named_listener_status_tracks_only_running_tasks() {
    let mut activation = NamedListenerActivation {
        defer: true,
        ..Default::default()
    };
    let status = activation.status();
    let (stop, wait) = tokio::sync::oneshot::channel();
    activation.launch_tracked(0, move || {
        Some(tokio::spawn(async move {
            let _ = wait.await;
        }))
    });
    activation.launch_tracked(1, || None);
    assert!(!status(0));
    activation.release();
    assert!(status(0));
    assert!(!status(1));
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while status(0) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn prepare_external_ui(api: &meowz_config::ApiConfig, _tunnel: &Tunnel) {
    if let (Some(url), Some(dir)) = (&api.external_ui_url, &api.external_ui) {
        let download_dir = match api.external_ui_name.as_deref() {
            Some(name) => dir.join(name),
            None => dir.clone(),
        };
        if external_ui_needs_download(&download_dir) {
            // Auto-download is gated behind `external-ui-download` AND is
            // force-disabled on iOS/Android (mobile ships its own UI).
            #[cfg(all(
                feature = "external-ui-download",
                not(any(target_os = "ios", target_os = "android"))
            ))]
            {
                let routed =
                    match meowz_api::external_ui::resolve_download_proxy(_tunnel, url).await {
                        Ok(routed) => routed,
                        Err(e) => {
                            warn!("failed to route external-ui download from {url}: {e:#}");
                            return;
                        }
                    };
                let proxy = routed.as_ref().map(|(p, _)| p);
                if let Err(e) = meowz_config::external_ui::download_external_ui_with_proxy(
                    url,
                    &download_dir,
                    proxy,
                )
                .await
                {
                    warn!("failed to download external-ui from {url}: {e:#}");
                }
            }
            #[cfg(not(all(
                feature = "external-ui-download",
                not(any(target_os = "ios", target_os = "android"))
            )))]
            {
                warn!(
                    "external-ui-url ({url}) is set but auto-download is unavailable in this \
                     build; download and extract the UI into {} manually",
                    download_dir.display()
                );
            }
        }
    }
}

#[cfg(unix)]
fn launch_unix_controller(
    endpoint: meowz_api::endpoint::UnixEndpoint,
    guard: meowz_api::endpoint::UnixSocketGuard,
    server: Arc<ApiServer>,
) -> meowz_api::endpoint::UnixSocketGuard {
    info!("REST API listening on unix://{}", guard.path().display());
    tokio::spawn(async move {
        if let Err(e) = server.serve_on(endpoint).await {
            error!("API unix server error: {e}");
        }
    });
    guard
}

fn launch_tcp_controller(
    socket: tokio::net::TcpListener,
    server: Arc<ApiServer>,
    secret: Option<&str>,
    config_path: Option<&str>,
) -> Option<meowz_common::controller_file::Published> {
    let published = publish_controller(&socket, secret, config_path);
    tokio::spawn(async move {
        if let Err(e) = server.run_on(socket).await {
            error!("API server error: {}", e);
        }
    });
    published
}

#[cfg(all(target_os = "linux", feature = "listener-tun"))]
fn startup_sigterm_receiver(
    slot: &mut Option<tokio::signal::unix::Signal>,
) -> std::io::Result<&mut tokio::signal::unix::Signal> {
    match slot {
        Some(signal) => Ok(signal),
        slot @ None => Ok(slot.insert(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )?)),
    }
}

#[cfg(all(target_os = "linux", feature = "listener-tun"))]
async fn receive_startup_sigterm(sigterm: &mut tokio::signal::unix::Signal) {
    let _ = sigterm.recv().await;
}

#[cfg(all(target_os = "linux", feature = "listener-tun"))]
async fn release_api_tun_after_boot(
    tunnel: &Tunnel,
    stop: impl std::future::Future<Output = ()>,
) -> Result<bool> {
    if startup_readiness_or_shutdown(std::future::ready(()), stop)
        .await
        .is_none()
    {
        return Ok(false);
    }
    if !tunnel.release_linux_tun_app_boot() {
        anyhow::bail!("Linux TUN admission closed before the controller became ready");
    }
    Ok(true)
}

#[cfg(all(target_os = "linux", feature = "listener-tun"))]
async fn finish_tun_startup_stop(tunnel: &Tunnel, ntp: &ntp::NtpSupervisor) -> Result<()> {
    use meowz_tunnel::tun_retirement::CleanupProof;
    let proof = loop {
        match linux_final_tun_cleanup(
            tunnel,
            meowz_listener::tun::begin_linux_tun_process_shutdown,
        )
        .await
        {
            Some(CleanupProof::Pending) => {
                warn!("TUN startup cancellation cleanup pending; retaining the runtime");
            }
            terminal => break terminal,
        }
    };
    ntp.shutdown().await;
    meowz_common::traffic_ledger::uninstall();
    if let Some(proof) = proof {
        anyhow::bail!("Linux TUN cleanup {proof:?} for startup cancellation");
    }
    info!("Shutting down (SIGTERM during TUN application startup)...");
    Ok(())
}

async fn bind_tcp_controller(
    addr: std::net::SocketAddr,
) -> anyhow::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("external-controller {addr}: {e}"))
}

#[cfg(all(feature = "listener-tun", target_os = "linux"))]
async fn prepare_named_tun_startup<T>(
    prebind: impl std::future::Future<Output = anyhow::Result<T>>,
    start: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<T> {
    let bound = prebind.await?;
    start.await?;
    Ok(bound)
}

/// Tell `meowz-cli` where this meowz's API is, in a file only this user can
/// read (`meowz_common::controller_file`); it stays until the returned
/// guard drops. Failing costs meowz-cli only its lookup without options.
fn publish_controller(
    socket: &tokio::net::TcpListener,
    secret: Option<&str>,
    config_path: Option<&str>,
) -> Option<meowz_common::controller_file::Published> {
    let published = socket.local_addr().and_then(|addr| {
        meowz_common::controller_file::publish(addr, secret, config_path.map(std::path::Path::new))
    });
    match published {
        Ok(published) => published,
        Err(e) => {
            warn!("cannot publish the external-controller for meowz-cli: {e}");
            None
        }
    }
}

/// A listener that did not start: logged, recorded in the logbook, and
/// skipped — the rest of the engine runs without it.
#[allow(
    dead_code,
    reason = "needed whenever ANY listener feature or the linux mark \
              path compiles — --no-default-features makes every call site \
              cfg'd out"
)]
fn listener_failed(name: &str, message: &str) {
    error!("listener '{name}': {message}");
    meowz_common::logbook::event(
        meowz_common::logbook::kind::LISTENER_START,
        meowz_common::logbook::Level::Error,
        format!("Listener '{name}' did not start: {message}"),
    )
    .subject(name)
    .record();
}

/// `listeners[].routing-mark` — `SO_MARK` on the listener's own socket
/// (ingress; upstream `InboundOption.RoutingMark`). Linux only — the
/// config layer already warned and ignored the key elsewhere, so the
/// non-Linux arm is a silent no-op. A failed `setsockopt` (missing
/// `CAP_NET_ADMIN`) is a listener startup failure like a bind error: a
/// silently unmarked socket would evade the policy routing the mark was
/// declared for. Returns `false` when the listener must be skipped.
#[cfg(unix)]
#[allow(
    dead_code,
    reason = "every call site sits inside a `listener-*`-gated arm — \
              --no-default-features compiles them all out"
)]
fn apply_listener_mark<F: std::os::fd::AsRawFd>(name: &str, sock: &F, mark: Option<u32>) -> bool {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    if let Some(mark) = mark {
        if let Err(e) = meowz_common::set_listener_socket_mark(sock.as_raw_fd(), mark) {
            listener_failed(
                name,
                &format!("routing-mark {mark}: {e} (SO_MARK needs CAP_NET_ADMIN)"),
            );
            return false;
        }
    }
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    let _ = (name, sock, mark);
    true
}

/// Windows has no `AsRawFd` (its socket handle type differs); the
/// `routing-mark` key is Linux-only anyway and already warned off at
/// parse time.
#[cfg(not(unix))]
#[allow(
    dead_code,
    reason = "every call site sits inside a `listener-*`-gated arm — \
              --no-default-features compiles them all out"
)]
fn apply_listener_mark<F>(_name: &str, _sock: &F, _mark: Option<u32>) -> bool {
    true
}

/// #625: roll the committed `tun.enable` back to false after an initial
/// startup failure — mirrors the PUT-path rollback in
/// `swap_config_and_reconcile_tun` so the stored config never claims TUN
/// is up when nothing runs, and a later same-config PUT retries off→on
/// instead of early-returning on an unchanged diff.
///
/// Skips the write when a listener is already stored+running: while the
/// lane is held no sibling spawn can be in flight, so a live handle can
/// only belong to a `PUT /configs` that committed its own `tun:` section
/// during our bring-up — that mutation owns the outcome, and clobbering
/// its `enable` would re-create the very divergence this fix removes
/// (a live device the committed config claims is off).
#[cfg(feature = "listener-tun")]
async fn rollback_tun_enable(tunnel: &Tunnel, raw_config: &RwLock<meowz_config::raw::RawConfig>) {
    let _mutation = meowz_api::routes::CONFIG_MUTATION.lock().await;
    rollback_committed_enable(tunnel, raw_config);
}

/// The lane-held core of [`rollback_tun_enable`], shared with
/// [`publish_tun_if_committed`]'s died-before-publish arm (the lane is
/// already held there — re-locking would deadlock).
#[cfg(feature = "listener-tun")]
fn rollback_committed_enable(tunnel: &Tunnel, raw_config: &RwLock<meowz_config::raw::RawConfig>) {
    if tunnel.has_tun() {
        return;
    }
    if let Some(ref mut tun) = raw_config.write().tun {
        tun.enable = false;
        warn!("tun.enable rolled back to false (startup failed)");
    }
}

/// #625: publish a freshly-ready TUN handle only when the *committed*
/// config still asks for exactly the TunConfig this generation was built
/// from. A `PUT /configs` during bring-up commits before this runs — its
/// `stop_tun` no-ops on the empty slot, and a committed `enable: false`
/// (or a different `tun:` section whose own reconcile already spawned a
/// replacement) would end up shadowed by this stale generation. The
/// re-check runs inside the CONFIG_MUTATION lane; on mismatch the stale
/// handle is torn down without touching the stored slot. A listener that
/// sent `Ready` but already exited is likewise torn down and rolled back
/// rather than stored dead. The `TunConfig` compare is section-only, but
/// that is sufficient: a same-config PUT restart (e.g. fake-IP change)
/// serializes through this lane and the listener's single-core gate, so
/// a survivor here can't silently embed different resolver-era inputs.
#[cfg(feature = "listener-tun")]
async fn publish_tun_if_committed(
    tunnel: &Tunnel,
    raw_config: &RwLock<meowz_config::raw::RawConfig>,
    startup_tun: &meowz_config::TunConfig,
    tun_handle: meowz_tunnel::TunHandle,
) {
    let _mutation = meowz_api::routes::CONFIG_MUTATION.lock().await;
    let still_current = {
        let committed = raw_config.read();
        committed.tun.as_ref().is_some_and(|t| t.enable)
            && meowz_config::parse_tun_config(
                committed.tun.as_ref(),
                committed.max_connections,
                committed.fake_ip_range(),
            )
            .is_ok_and(|c| c == *startup_tun)
    };
    if !still_current {
        warn!(
            "TUN startup finished after the committed config \
             moved on — tearing down the stale device"
        );
        tunnel.teardown_tun_handle(tun_handle).await;
        return;
    }
    if tun_handle.task.is_finished() {
        // The listener sent `Ready` then died before we could publish it
        // (pump/device failure post-ready, or a long lane wait). Storing
        // it would commit `enable: true` over a dead handle and the next
        // same-config PUT would early-return on the unchanged diff —
        // treat it exactly like a startup failure.
        warn!("TUN listener reported ready then exited before its handle was stored");
        tunnel.teardown_tun_handle(tun_handle).await;
        rollback_committed_enable(tunnel, raw_config);
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let previous = match tunnel.begin_linux_tun_commit(tun_handle.retirement.as_ref()) {
            Some(mut permit) => {
                let previous = tunnel.install_tun_handle(tun_handle);
                tunnel.confirm_linux_tun_publication(&mut permit);
                previous
            }
            None => Some(tun_handle),
        };
        if let Some(previous) = previous {
            tunnel.teardown_tun_handle(previous).await;
        }
    }
    #[cfg(not(target_os = "linux"))]
    tunnel.set_tun_handle(tun_handle).await;
}

#[cfg(feature = "listener-tun")]
enum NamedTunStartupOutcome {
    Ready(tokio::task::AbortHandle),
    #[cfg(target_os = "linux")]
    Stopped,
}

#[cfg(all(feature = "listener-tun", target_os = "linux"))]
async fn startup_readiness_or_shutdown<T>(
    readiness: impl std::future::Future<Output = T>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = shutdown => None,
        result = readiness => Some(result),
    }
}

/// Spawn a named `listeners: type: tun` device and publish it as the
/// effective TUN ([`meowz_tunnel::TunOwner::Named`]). Unlike the top-level
/// section's spawn there is no committed-config re-validation and no
/// `tun.enable` rollback — a named device is a startup-snapshot object no
/// PUT can restart or roll back, so any failure here is returned to the
/// caller, which fails startup instead of logging-and-continuing.
/// `binding` is the early global-route binding installed before the
/// config build ([`preinstall_global_route_binding`], issue #695) —
/// adopted by this listener or given up with it on failure.
#[cfg(feature = "listener-tun")]
async fn spawn_named_tun(
    tunnel: &Tunnel,
    cfg: &meowz_config::TunConfig,
    name: &str,
    route_override: Option<meowz_common::InboundRouteOverride>,
    sniffer: Arc<SnifferRuntime>,
    binding: Option<meowz_listener::OutboundBinding>,
    #[cfg(target_os = "linux")] sigterm: &mut tokio::signal::unix::Signal,
) -> Result<NamedTunStartupOutcome, String> {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut listener = TunListener::new(
        tunnel.clone(),
        tun_config_to_listener_config(cfg),
        name.to_string(),
    )
    .with_readiness_signal(ready_tx)
    .with_sniffer(sniffer)
    .with_route_override(route_override);
    if let Some(binding) = binding {
        listener = listener.with_outbound_binding(binding);
    }
    #[cfg(target_os = "linux")]
    let (listener, Some(startup_owner)) = listener.with_startup_retirement() else {
        return Err("named Linux TUN startup has no retirement owner".into());
    };
    let task_name = name.to_string();
    let handle = tokio::spawn(async move {
        if let Err(e) = listener.run().await {
            error!("TUN listener '{task_name}' error: {e}");
        }
    });

    let readiness = tokio::time::timeout(meowz_api::TUN_STARTUP_TIMEOUT, ready_rx);
    #[cfg(target_os = "linux")]
    let Some(result) =
        startup_readiness_or_shutdown(readiness, receive_startup_sigterm(sigterm)).await
    else {
        // Make process exit irreversible before quiescing the exact owner.
        meowz_listener::tun::begin_linux_tun_process_shutdown();
        let proof =
            drain_failed_named_tun(handle, &startup_owner, std::time::Duration::from_secs(10))
                .await;
        if !proof.allows_replacement() {
            return Err(format!(
                "SIGTERM during named TUN startup: cleanup {proof:?}"
            ));
        }
        if !meowz_listener::tun::begin_linux_tun_process_shutdown() {
            return Err(
                "SIGTERM during named TUN startup: Linux TUN admission is not clean".into(),
            );
        }
        return Ok(NamedTunStartupOutcome::Stopped);
    };
    #[cfg(not(target_os = "linux"))]
    let result = readiness.await;
    let (core_done, udp_flows, retirement) = match result {
        Ok(Ok(meowz_listener::TunReady::Ready {
            core_done,
            udp_flows,
            retirement,
        })) => (core_done, udp_flows, retirement),
        Ok(Ok(meowz_listener::TunReady::Failed(msg))) => {
            #[cfg(target_os = "linux")]
            drain_failed_named_tun(handle, &startup_owner, std::time::Duration::from_secs(10))
                .await;
            #[cfg(not(target_os = "linux"))]
            {
                handle.abort();
                let _ = handle.await;
            }
            return Err(msg);
        }
        Ok(Err(_)) => {
            #[cfg(target_os = "linux")]
            drain_failed_named_tun(handle, &startup_owner, std::time::Duration::from_secs(10))
                .await;
            #[cfg(not(target_os = "linux"))]
            {
                handle.abort();
                let _ = handle.await;
            }
            return Err("TUN readiness signal dropped unexpectedly".into());
        }
        Err(_) => {
            #[cfg(target_os = "linux")]
            drain_failed_named_tun(handle, &startup_owner, std::time::Duration::from_secs(10))
                .await;
            #[cfg(not(target_os = "linux"))]
            {
                handle.abort();
                let _ = handle.await;
            }
            return Err(format!(
                "TUN startup timed out after {} s",
                meowz_api::TUN_STARTUP_TIMEOUT.as_secs()
            ));
        }
    };

    let tun_handle = meowz_tunnel::TunHandle {
        task: handle,
        owner: meowz_tunnel::TunOwner::Named(name.to_string()),
        core_done: Some(core_done),
        retirement,
        udp_flows,
    };
    if tun_handle.task.is_finished() {
        // Reported ready, then exited before the handle could publish —
        // the same dead-handle refusal the top-level publish applies.
        tunnel.teardown_tun_handle(tun_handle).await;
        return Err("TUN listener exited after reporting ready".into());
    }
    let task = tun_handle.task.abort_handle();
    tunnel.set_tun_handle(tun_handle).await;
    Ok(NamedTunStartupOutcome::Ready(task))
}

/// Named startup is fatal. In contrast with top-level startup, returning
/// while the worker is Pending would tear down the only Tokio runtime that
/// can complete its owned cleanup. The budget is for reporting, not abort.
#[cfg(all(feature = "listener-tun", target_os = "linux"))]
async fn drain_failed_named_tun(
    task: tokio::task::JoinHandle<()>,
    owner: &meowz_tunnel::tun_retirement::InstalledTunRetirement,
    report_after: std::time::Duration,
) -> meowz_tunnel::tun_retirement::CleanupProof {
    use meowz_tunnel::tun_retirement::CleanupProof;

    let initial = owner.quiesce(report_after).await;
    let proof = if initial == CleanupProof::Pending {
        warn!("named TUN startup failed; cleanup is pending, retaining the runtime");
        owner.wait_for_terminal().await
    } else {
        initial
    };
    if !proof.allows_replacement() {
        warn!(?proof, "named TUN startup cleanup remains unconfirmed");
    }
    // A terminal report does not substitute for task exit; do not detach
    // the owner as the last action of this fatal runtime.
    if let Err(error) = task.await {
        warn!(%error, "named TUN startup cleanup task did not exit normally");
        return CleanupProof::Unconfirmed;
    }
    proof
}

#[cfg(test)]
mod main_tests;
