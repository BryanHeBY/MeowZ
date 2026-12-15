use std::{
    fs,
    future::{poll_fn, Future},
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use meowz_common::{
    AdapterType, DelayHistory, DnsMode, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn,
};
use meowz_config::raw::RawConfig;
use meowz_tunnel::Tunnel;
use parking_lot::RwLock;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    sync::Notify,
    task::JoinHandle,
};

const BODY: &str =
    "proxies:\n  - {name: scheduled-node, type: socks5, server: 192.0.2.20, port: 1080}\n";
const PRIOR_BACKUP: &str = "# previous backup\nmode: global\n";
const CONFLICT: &str = "Configuration changed on disk. Reload and try again.";

struct MemoryStream(DuplexStream);

impl AsyncRead for MemoryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, dst)
    }
}

impl AsyncWrite for MemoryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, src)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ProxyConn for MemoryStream {}

#[derive(Default)]
struct Signals {
    accepted: AtomicUsize,
    request_arrived: Notify,
    release: Notify,
}

#[derive(Default)]
struct Feed {
    health: ProxyHealth,
    signals: Arc<Signals>,
}

#[async_trait::async_trait]
impl ProxyAdapter for Feed {
    fn name(&self) -> &str {
        "fixture-feed"
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Direct
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    async fn dial_tcp(&self, _: &Metadata) -> meowz_common::Result<Box<dyn ProxyConn>> {
        let (client, mut server) = tokio::io::duplex(4096);
        let signals = Arc::clone(&self.signals);
        tokio::spawn(async move {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(server.read_u8().await.unwrap());
                assert!(request.len() < 4096);
            }
            let body = if request.starts_with(b"GET /broken HTTP/1.1\r\n") {
                "proxies: {broken: true}\n"
            } else {
                assert!(request.starts_with(b"GET /scheduled HTTP/1.1\r\n"));
                BODY
            };
            signals.accepted.fetch_add(1, Ordering::SeqCst);
            signals.request_arrived.notify_one();
            signals.release.notified().await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            server.write_all(header.as_bytes()).await.unwrap();
            server.write_all(body.as_bytes()).await.unwrap();
        });
        Ok(Box::new(MemoryStream(client)))
    }
    async fn dial_udp(&self, _: &Metadata) -> meowz_common::Result<Box<dyn ProxyPacketConn>> {
        panic!("only the in-memory HTTP feed is supported")
    }
}

impl Proxy for Feed {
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
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

struct Case {
    path: PathBuf,
    raw: Arc<RwLock<RawConfig>>,
    feed: Arc<Feed>,
    tunnel: Tunnel,
    provider_registry: meowz_proxy::dialer::ProxyRegistry,
    loop_task: JoinHandle<()>,
}

fn install_input(root: &Path, label: &str) -> (PathBuf, String) {
    let path = root.join(format!("{label}.yaml"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let initial = format!(
        "strict: true\nmode: rule\nx-loaded: {{keep: [left, right]}}\nlisteners: null\n\
         subscriptions:\n  - {{name: {label}, url: 'http://subscription.fixture.invalid/scheduled', proxy: fixture-feed, interval: 3600, last-updated: {now}}}\n\
         rules: ['MATCH,DIRECT']\n"
    );
    fs::write(&path, &initial).unwrap();
    fs::write(path.with_extension("yaml.bak"), PRIOR_BACKUP).unwrap();
    (path, initial)
}

async fn arm(path: PathBuf, loaded: (RawConfig, meowz_config::ConfigFileRevision)) -> Case {
    let (raw, revision) = loaded;
    let raw = Arc::new(RwLock::new(raw));
    let feed = Arc::new(Feed::default());
    let provider_registry = meowz_proxy::dialer::ProxyRegistry::default();
    provider_registry.publish(Arc::new(
        [(
            "fixture-feed".into(),
            Arc::<Feed>::clone(&feed) as Arc<dyn Proxy>,
        )]
        .into(),
    ));
    let resolver = Arc::new(meowz_dns::Resolver::new(
        Vec::new(),
        Vec::new(),
        DnsMode::Normal,
        Default::default(),
        false,
        false,
    ));
    let tunnel = Tunnel::new(resolver);
    let mut loop_future = Box::pin(meowz::subscription_refresh::run_loop_with_revision(
        Arc::clone(&raw),
        tunnel.clone(),
        Some(path.to_str().unwrap().into()),
        Some(Arc::new(revision)),
        Default::default(),
        Default::default(),
        Default::default(),
        provider_registry.clone(),
        Default::default(),
        Default::default(),
        Vec::new(),
    ));
    poll_fn(|cx| {
        assert!(loop_future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(feed.signals.accepted.load(Ordering::SeqCst), 0);
    let loop_task = tokio::spawn(loop_future);
    let case = Case {
        path,
        raw,
        feed,
        tunnel,
        provider_registry,
        loop_task,
    };
    mark_due(&case);
    case
}

fn mark_due(case: &Case) {
    case.raw.write().subscriptions.as_mut().unwrap()[0].last_updated = Some(0);
}

async fn until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "fixture stage timed out"
        );
        tokio::task::yield_now().await;
    }
}

async fn finish(case: &Case) {
    until(|| {
        let raw = case.raw.read();
        raw.subscriptions.as_ref().unwrap()[0]
            .last_updated
            .is_some_and(|n| n > 0)
    })
    .await;
    // Wait past the file operation and the structured event, under the same lane.
    drop(meowz_api::routes::CONFIG_MUTATION.lock().await);
    assert!(case.tunnel.proxy("scheduled-node").is_some());
}

async fn stop(case: Case) {
    case.loop_task.abort();
    assert!(case.loop_task.await.unwrap_err().is_cancelled());
}

async fn load(path: &Path) -> (RawConfig, meowz_config::ConfigFileRevision) {
    meowz_config::load_raw_config_with_revision(path.to_str().unwrap())
        .await
        .unwrap()
}

fn query(subject: &str) -> meowz_common::logbook::Query {
    use meowz_common::logbook::{kind, Query};
    Query {
        kind: Some(kind::SUBSCRIPTION_UPDATE.into()),
        subject: Some(subject.into()),
        ..Query::default()
    }
}

fn entries(subject: &str) -> Vec<meowz_common::logbook::Entry> {
    meowz_common::logbook::query(&query(subject))
        .unwrap()
        .unwrap()
        .entries
}

fn assert_fields(entry: &meowz_common::logbook::Entry, persisted: bool) {
    use meowz_common::logbook::Level;
    assert_eq!(entry.fields["runtime_applied"].as_bool(), Some(true));
    assert_eq!(entry.fields["persisted"].as_bool(), Some(persisted));
    assert_eq!(
        entry.level,
        if persisted { Level::Info } else { Level::Error }
    );
    if !persisted {
        assert_eq!(entry.fields["error"].as_str(), Some(CONFLICT));
    }
}

#[tokio::test]
async fn scheduled_refresh_reports_persistence_conflict_and_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let db = root.join("logbook");
    meowz_common::logbook::install(&db, Default::default()).unwrap();
    let (good_path, good_initial) = install_input(root, "scheduled-success");
    let (stale_path, stale_initial) = install_input(root, "scheduled-conflict");
    let good_raw = load(&good_path).await;
    let stale_raw = load(&stale_path).await;

    tokio::time::pause();
    let good = arm(good_path, good_raw).await;
    let stale = arm(stale_path, stale_raw).await;
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert_eq!(good.feed.signals.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(stale.feed.signals.accepted.load(Ordering::SeqCst), 0);
    tokio::time::advance(Duration::from_millis(1_005)).await;
    // The production one-minute timer is the only trigger.
    until(|| {
        good.feed.signals.accepted.load(Ordering::SeqCst) == 1
            && stale.feed.signals.accepted.load(Ordering::SeqCst) == 1
    })
    .await;

    let external = stale_initial.replace(
        "listeners: null",
        "x-external: {keep: [1, 2]}\nlisteners:\n  - {name: external-listener, type: http, listen: 127.0.0.1, port: 19084}",
    );
    let pending = stale.path.with_extension("external");
    fs::write(&pending, &external).unwrap();
    fs::rename(pending, &stale.path).unwrap();
    good.feed.signals.release.notify_one();
    stale.feed.signals.release.notify_one();
    finish(&good).await;
    finish(&stale).await;

    assert!(fs::read_to_string(&good.path)
        .unwrap()
        .contains("scheduled-node"));
    assert_eq!(
        fs::read(good.path.with_extension("yaml.bak")).unwrap(),
        good_initial.as_bytes()
    );
    let saved = entries("scheduled-success");
    assert_eq!(saved.len(), 1);
    assert_fields(&saved[0], true);

    let failed = entries("scheduled-conflict");
    assert_eq!(failed.len(), 1);
    assert_fields(&failed[0], false);
    assert_eq!(fs::read(&stale.path).unwrap(), external.as_bytes());
    assert_eq!(
        fs::read(stale.path.with_extension("yaml.bak")).unwrap(),
        PRIOR_BACKUP.as_bytes()
    );

    let prior_nodes = stale.raw.read().proxies.clone();
    let previous_good = fs::read(&good.path).unwrap();
    // A rebuild can republish the provider registry from the YAML. Restore
    // the same in-memory feed before testing the next real timer tick.
    for case in [&good, &stale] {
        case.provider_registry.publish(Arc::new(
            [(
                "fixture-feed".into(),
                Arc::<Feed>::clone(&case.feed) as Arc<dyn Proxy>,
            )]
            .into(),
        ));
        mark_due(case);
    }
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    until(|| {
        good.feed.signals.accepted.load(Ordering::SeqCst) == 2
            && stale.feed.signals.accepted.load(Ordering::SeqCst) == 2
    })
    .await;
    good.feed.signals.release.notify_one();
    stale.feed.signals.release.notify_one();
    finish(&good).await;
    finish(&stale).await;
    assert_eq!(
        fs::read(good.path.with_extension("yaml.bak")).unwrap(),
        previous_good,
        "the same running scheduler must accept its previous save"
    );
    assert_eq!(entries("scheduled-success").len(), 1);
    assert_eq!(stale.raw.read().proxies, prior_nodes);
    let repeated = entries("scheduled-conflict");
    assert_eq!(repeated.len(), 1);
    assert_fields(&repeated[0], false);
    assert_eq!(repeated[0].count, 2);
    assert_eq!(fs::read(&stale.path).unwrap(), external.as_bytes());
    assert_eq!(
        fs::read(stale.path.with_extension("yaml.bak")).unwrap(),
        PRIOR_BACKUP.as_bytes()
    );

    let reload_path = stale.path.clone();
    stop(good).await;
    stop(stale).await;
    let reloaded = load(&reload_path).await;
    assert!(reloaded.0.extra.contains_key("x-loaded"));
    assert!(reloaded.0.extra.contains_key("x-external"));
    let recovered = arm(reload_path, reloaded).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    until(|| recovered.feed.signals.accepted.load(Ordering::SeqCst) == 1).await;
    recovered.feed.signals.release.notify_one();
    finish(&recovered).await;
    let recovered_disk = fs::read_to_string(&recovered.path).unwrap();
    for field in [
        "x-loaded",
        "x-external",
        "external-listener",
        "scheduled-node",
    ] {
        assert!(recovered_disk.contains(field));
    }
    assert_eq!(
        fs::read(recovered.path.with_extension("yaml.bak")).unwrap(),
        external.as_bytes()
    );
    let recovered_events = entries("scheduled-conflict");
    assert_eq!(recovered_events.len(), 2);
    assert_fields(&recovered_events[0], true);
    assert_fields(&recovered_events[1], false);
    stop(recovered).await;

    meowz_common::logbook::uninstall();
    let readback = meowz_common::logbook::read(&db, &query("scheduled-conflict")).unwrap();
    assert_eq!(readback.entries.len(), 2);
    assert_fields(&readback.entries[0], true);
    assert_fields(&readback.entries[1], false);
    assert_eq!(readback.entries[1].count, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn retired_subscription_failure_does_not_skip_the_new_source() {
    let dir = tempfile::tempdir().unwrap();
    let (path, initial) = install_input(dir.path(), "source-replaced");
    let initial = initial.replace("/scheduled", "/broken");
    fs::write(&path, initial).unwrap();
    let loaded = load(&path).await;
    tokio::time::pause();
    let case = arm(path, loaded).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    until(|| case.feed.signals.accepted.load(Ordering::SeqCst) == 1).await;
    {
        let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
        let mut raw = case.raw.write();
        let current = &mut raw.subscriptions.as_mut().unwrap()[0];
        current.url = current.url.replace("/broken", "/scheduled");
        current.interval = None;
        current.last_updated = None;
    }
    case.feed.signals.release.notify_one();
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        case.raw.read().subscriptions.as_ref().unwrap()[0].last_updated,
        None
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    until(|| case.feed.signals.accepted.load(Ordering::SeqCst) == 2).await;
    case.feed.signals.release.notify_one();
    finish(&case).await;
    stop(case).await;
}
