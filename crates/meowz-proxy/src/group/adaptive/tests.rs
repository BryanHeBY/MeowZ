use super::dial::blame;
use super::state::{Sample, EARLY_FAILURE_COOLDOWN_THRESHOLD, MIN_BACKUP_DELAY, SAMPLE_TTL};
use super::*;
use crate::group::test_support::MockProxy;
use meowz_common::{AdapterType, MeowZError};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicUsize, Ordering};

fn leaf(name: &str) -> Arc<dyn Proxy> {
    MockProxy::new_failing(name, AdapterType::Shadowsocks, "fixture")
}

#[test]
fn weights_are_proportional_and_preferences_change_selection() {
    let mut options = AdaptiveOptions::default();
    options.member_weights.insert("A".into(), 2);
    let balance = AdaptiveBalancer::new(options).unwrap();
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    let count_a = (0..300)
        .filter(|i| balance.pick(&paths, Network::Tcp, (f64::from(*i) + 0.5) / 300.0) == Some(0))
        .count();
    assert_eq!(count_a, 200);
    let paths = vec![Arc::clone(&paths[0].proxy), Arc::clone(&paths[1].proxy)];
    for (latency, bandwidth, expected) in [(70, 30, 0), (30, 70, 1)] {
        let balance = AdaptiveBalancer::new(AdaptiveOptions {
            latency_weight: latency,
            bandwidth_weight: bandwidth,
            ..Default::default()
        })
        .unwrap();
        let routes = balance.candidates(paths.clone());
        let now = Instant::now();
        for (route, (ms, mbps)) in routes.iter().zip([(30, 60.), (90, 240.)]) {
            let mut path = route.path.lock();
            path.tcp.success(now, Duration::from_millis(ms), true);
            path.throughput = Some(Sample {
                value: mbps,
                at: now,
            });
        }
        assert_eq!(balance.pick(&routes, Network::Tcp, 0.5), Some(expected));
    }
}

#[test]
fn relative_baselines_keep_distinguishing_high_latency_cross_ocean_paths() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions {
        latency_weight: 70,
        bandwidth_weight: 30,
        ..Default::default()
    })
    .unwrap();
    let members = vec![leaf("LA-HY2"), leaf("LA-Trojan"), leaf("LA-NB")];
    let routes = balance.candidates(members.clone());
    let now = Instant::now();
    for (route, (ms, mbps)) in routes.iter().zip([(650, 28.0), (1100, 29.0), (1600, 21.0)]) {
        let mut path = route.path.lock();
        path.tcp.success(now, Duration::from_millis(ms), true);
        path.throughput = Some(Sample {
            value: mbps,
            at: now,
        });
    }
    let snap = balance.snapshot(members);
    assert!(
        snap.members[0].score > snap.members[1].score * 1.25,
        "650ms path should clearly outscore 1100ms path: {:?}",
        snap.members
    );
    assert!(
        snap.members[1].score > snap.members[2].score * 1.25,
        "1100ms path should clearly outscore 1600ms path: {:?}",
        snap.members
    );
}

#[test]
fn warm_stream_open_does_not_overwrite_latency_and_ttfb_with_jitter_differentiates() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions {
        latency_weight: 100,
        bandwidth_weight: 0,
        ..Default::default()
    })
    .unwrap();
    let members = vec![leaf("Steady"), leaf("Jittery")];
    let routes = balance.candidates(members.clone());
    let now = Instant::now();
    routes[0]
        .path
        .lock()
        .tcp
        .success(now, Duration::from_millis(200), true);
    routes[1]
        .path
        .lock()
        .tcp
        .success(now, Duration::from_millis(200), true);
    for _ in 0..20 {
        routes[1]
            .path
            .lock()
            .tcp
            .success(now, Duration::from_millis(1), false);
    }
    assert!(
        routes[1].path.lock().tcp.latency.unwrap().value >= 199.0,
        "warm pool opens must not overwrite latency"
    );
    for ms in [198, 202, 199, 201, 200, 200] {
        routes[0]
            .path
            .lock()
            .tcp
            .verified_reply(now, Some(Duration::from_millis(ms)));
    }
    for ms in [50, 350, 50, 350, 50, 350] {
        routes[1]
            .path
            .lock()
            .tcp
            .verified_reply(now, Some(Duration::from_millis(ms)));
    }
    let snap = balance.snapshot(members);
    assert!(
        snap.members[0].score > snap.members[1].score,
        "steady path should outscore high-jitter path: {:?}",
        snap.members
    );
}

#[tokio::test(start_paused = true)]
async fn recent_stability_penalizes_flapping_and_slow_starts_recovery() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let members = vec![leaf("Stable"), leaf("Flapping")];
    let routes = balance.candidates(members.clone());
    let now = Instant::now();
    for _ in 0..4 {
        routes[1].path.lock().tcp.failure(now, true);
    }
    tokio::time::advance(Duration::from_secs(40)).await;
    let recovered = Instant::now();
    routes[1]
        .path
        .lock()
        .tcp
        .success(recovered, Duration::from_millis(100), true);
    routes[0]
        .path
        .lock()
        .tcp
        .success(recovered, Duration::from_millis(100), true);
    let snap = balance.snapshot(members.clone());
    assert!(
        snap.members[1].share < 0.25,
        "single recovery after repeated failures must slow-start: {:?}",
        snap.members
    );

    tokio::time::advance(Duration::from_secs(900)).await;
    let decayed = balance.snapshot(members);
    assert!(
        decayed.members[1].reliability > 0.85,
        "old failures should decay over time: {:?}",
        decayed.members
    );
}

#[tokio::test(start_paused = true)]
async fn early_zero_reply_failures_degrade_and_cool_blackholed_path_with_revision_fence() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let members = vec![leaf("Blackhole"), leaf("Good")];
    let routes = balance.candidates(members.clone());
    let mut pre_cooldown_flows = Vec::new();
    for _ in 0..6 {
        let trial = routes[0].claim(Network::Tcp).unwrap();
        trial.success(false);
        pre_cooldown_flows.push(trial.flow(true));
    }
    let rst = std::io::Error::new(ErrorKind::ConnectionReset, "rst");
    // First 3 flows trigger cooldown (level 1 = 2s, bumping revision).
    for flow in &pre_cooldown_flows[..usize::from(EARLY_FAILURE_COOLDOWN_THRESHOLD)] {
        assert!(flow.record_early_relay_error(&rst));
    }
    let snap = balance.snapshot(members.clone());
    assert!(!snap.members[0].available);
    assert_eq!(snap.members[0].cooldown_remaining_ms, 2_000);
    assert!(snap.members[0].reliability < 0.6);
    assert_eq!(balance.pick(&routes, Network::Tcp, 0.0), Some(1));

    // Remaining pre-cooldown flows from the same burst must be fenced by
    // revision and must NOT cascade cooldown_level or corrupt a recovery.
    for flow in &pre_cooldown_flows[usize::from(EARLY_FAILURE_COOLDOWN_THRESHOLD)..] {
        assert!(!flow.record_early_relay_error(&rst));
    }
    let after_burst = balance.snapshot(members);
    assert_eq!(after_burst.members[0].cooldown_remaining_ms, 2_000);
    // A late verified_reply from a pre-cooldown flow must also be ignored.
    pre_cooldown_flows[0].record_verified_reply(Some(Duration::from_millis(50)));
    assert!(routes[0].path.lock().tcp.latency.is_none());
}

#[test]
fn snapshot_reports_udp_available_only_for_udp_capable_members() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let tcp_only: Arc<dyn Proxy> = MockProxy::new("tcp-only");
    let udp_ok: Arc<dyn Proxy> = MockProxy::new_udp("udp-ok");
    let snap = balance.snapshot(vec![tcp_only, udp_ok]);
    assert!(!snap.members[0].udp_available);
    assert!(snap.members[1].udp_available);
}

#[test]
fn blame_covers_protocol_and_dns_errors_while_exempting_direct_and_local_limits() {
    let hy2 = MockProxy::new_failing("hy2", AdapterType::Hysteria2, "fixture");
    let direct = MockProxy::new_failing("direct", AdapterType::Direct, "fixture");
    assert_eq!(
        blame(hy2.as_ref(), &MeowZError::Proxy("quic: closed".into())),
        Some(false)
    );
    assert_eq!(
        blame(hy2.as_ref(), &MeowZError::Dns("no records".into())),
        Some(false)
    );
    assert_eq!(
        blame(hy2.as_ref(), &MeowZError::HttpConnectFailed(407)),
        Some(true)
    );
    assert_eq!(
        blame(hy2.as_ref(), &MeowZError::HttpConnectFailed(502)),
        Some(false)
    );
    assert_eq!(
        blame(hy2.as_ref(), &MeowZError::HttpConnectFailed(403)),
        None
    );
    assert_eq!(
        blame(direct.as_ref(), &MeowZError::Proxy("anything".into())),
        None
    );
    assert_eq!(
        blame(
            hy2.as_ref(),
            &MeowZError::Io(meowz_common::local_resource_limit("pool full"))
        ),
        None
    );
}

#[test]
fn pick_handles_draw_at_upper_float_boundary() {
    let mut options = AdaptiveOptions::default();
    options.member_weights.insert("A".into(), 10_000);
    options.member_weights.insert("B".into(), 1);
    let balance = AdaptiveBalancer::new(options).unwrap();
    let routes = balance.candidates(vec![leaf("A"), leaf("B")]);
    assert!(balance.pick(&routes, Network::Tcp, 1.0).is_some());
    assert!(balance
        .pick(&routes, Network::Tcp, 0.999_999_999_999_999_9)
        .is_some());
}

#[tokio::test(start_paused = true)]
async fn cooling_is_per_path_and_transport_and_has_one_recovery_trial() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    let concurrent = paths[0].claim(Network::Tcp).unwrap();
    let failed = paths[0].claim(Network::Tcp).unwrap();
    failed.failure(true);
    concurrent.success(true); // A dial started before cooling cannot retire it.
    drop((failed, concurrent));
    assert_eq!(balance.pick(&paths, Network::Tcp, 0.0), Some(1));
    assert_eq!(balance.pick(&paths, Network::Udp, 0.0), Some(0));
    tokio::time::advance(Duration::from_secs(2)).await;
    let trial = paths[0].claim(Network::Tcp).unwrap();
    assert!(paths[0].claim(Network::Tcp).is_none());
    trial.success(true);
    drop(trial);
    assert_eq!(balance.pick(&paths, Network::Tcp, 0.0), Some(0));
}

#[tokio::test(start_paused = true)]
async fn all_cooled_paths_admit_one_emergency_recovery_trial() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    paths[0].path.lock().tcp.failure(Instant::now(), true);
    tokio::time::advance(Duration::from_millis(500)).await;
    paths[1].path.lock().tcp.failure(Instant::now(), true);
    assert_eq!(balance.pick(&paths, Network::Tcp, 0.5), None);
    let winner = balance
        .dial(paths, Network::Tcp, |member| async move {
            Ok(member.name().to_owned())
        })
        .await
        .unwrap();
    assert_eq!(winner, "A");
}

#[tokio::test(start_paused = true)]
async fn dial_probe_fails_over_past_one_dead_member_and_gives_sole_available_full_budget() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let paths = balance.candidates(vec![leaf("Dead"), leaf("Alive")]);
    let winner = balance
        .dial_probe(paths.clone(), Network::Tcp, |member| async move {
            if member.name() == "Dead" {
                return Err(MeowZError::Proxy("dead".into()));
            }
            Ok(member.name().to_owned())
        })
        .await
        .unwrap();
    assert_eq!(winner, "Alive");
    assert!(paths[0].path.lock().tcp.failures.raw_count() >= 1);

    // 1 available + 3 cooled: the sole available member must get the full
    // dial deadline instead of being cut to 1/4 (1.25s).
    let four = balance.candidates(vec![leaf("A"), leaf("B"), leaf("C"), leaf("D")]);
    for cooled in &four[1..] {
        cooled.path.lock().tcp.failure(Instant::now(), true);
    }
    let winner = balance
        .dial_probe(four, Network::Tcp, |member| async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            Ok(member.name().to_owned())
        })
        .await
        .unwrap();
    assert_eq!(winner, "A");
}

#[tokio::test(start_paused = true)]
async fn hedged_backup_reserves_budget_for_third_attempt() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions {
        max_attempts: 3,
        hedge: true,
        ..Default::default()
    })
    .unwrap();
    balance.set_network(AdaptiveNetwork::Unmetered);
    let paths = balance.candidates(vec![leaf("A"), leaf("B"), leaf("C")]);
    let calls = AtomicUsize::new(0);
    let winner = balance
        .dial(paths, Network::Tcp, |member| {
            let calls = &calls;
            async move {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                if n < 2 {
                    // Both primary and hedged backup blackhole.
                    std::future::pending::<()>().await;
                }
                Ok(member.name().to_owned())
            }
        })
        .await
        .unwrap();
    assert!(matches!(winner.as_str(), "A" | "B" | "C"));
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[tokio::test(start_paused = true)]
async fn blackhole_falls_back_within_the_same_dial_budget() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    let attempts = AtomicUsize::new(0);
    let started = Instant::now();
    let winner = balance
        .dial(paths, Network::Tcp, |member| {
            let attempts = &attempts;
            async move {
                if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(member.name().to_owned())
            }
        })
        .await
        .unwrap();
    assert!(matches!(winner.as_str(), "A" | "B"));
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(started.elapsed(), meowz_common::dial::DIAL_TIMEOUT / 2);
}

#[tokio::test(start_paused = true)]
async fn refused_path_is_replaced_without_waiting_and_duplicates_are_not_retried() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let first = leaf("A");
    let paths = balance.candidates(vec![Arc::clone(&first), first, leaf("B")]);
    assert_eq!(paths.len(), 2);
    let attempts = Mutex::new(Vec::new());
    let started = Instant::now();
    let selected = balance
        .dial(paths.clone(), Network::Tcp, |member| {
            let attempts = &attempts;
            async move {
                let mut calls = attempts.lock();
                calls.push(member.name().to_owned());
                if calls.len() == 1 {
                    return Err(std::io::Error::from(ErrorKind::ConnectionRefused).into());
                }
                Ok(member.name().to_owned())
            }
        })
        .await
        .unwrap();
    let calls = attempts.lock();
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0], calls[1]);
    assert_eq!(calls[1], selected);
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(
        paths[balance.pick(&paths, Network::Tcp, 0.0).unwrap()]
            .proxy
            .name(),
        selected
    );
}

#[tokio::test(start_paused = true)]
async fn warm_pool_samples_leave_the_cold_backup_delay_intact() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let route = balance.candidates(vec![leaf("A")]).pop().unwrap();
    let now = Instant::now();
    route
        .path
        .lock()
        .tcp
        .success(now, Duration::from_millis(450), true);
    let delay = route.backup_delay();
    for _ in 0..30 {
        route
            .path
            .lock()
            .tcp
            .success(now, Duration::from_millis(1), false);
    }
    assert_eq!(route.backup_delay(), delay);
    tokio::time::advance(SAMPLE_TTL + Duration::from_secs(1)).await;
    assert_eq!(route.backup_delay(), MIN_BACKUP_DELAY);
}

#[tokio::test(start_paused = true)]
async fn unmetered_hedge_wins_early_without_charging_the_cancelled_dial() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    balance.set_network(AdaptiveNetwork::Unmetered);
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    let attempts = AtomicUsize::new(0);
    let started = Instant::now();
    let (result, observed) = crate::group::observe_connection_dial(balance.dial(
        paths.clone(),
        Network::Tcp,
        |member| {
            let attempts = &attempts;
            async move {
                if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(member.name().to_owned())
            }
        },
    ))
    .await;
    assert_eq!(observed.member.unwrap().name(), result.unwrap());
    assert_eq!(started.elapsed(), MIN_BACKUP_DELAY);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    for route in paths {
        assert_eq!(route.path.lock().tcp.pending, 0);
        assert_eq!(route.path.lock().tcp.failures.raw_count(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn failure_and_cancellation_stay_bounded() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
    let started = Instant::now();
    assert!(balance
        .dial(paths.clone(), Network::Udp, |_| {
            std::future::pending::<meowz_common::Result<()>>()
        })
        .await
        .is_err());
    assert_eq!(started.elapsed(), meowz_common::dial::DIAL_TIMEOUT);
    assert!(paths.iter().all(|path| path.path.lock().udp.pending == 0));
    assert!(paths
        .iter()
        .all(|path| path.path.lock().tcp.failures.raw_count() == 0));
}

#[tokio::test(start_paused = true)]
async fn meter_policy_and_cancelled_light_probes() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let members = vec![leaf("A"), leaf("B")];
    let period = Duration::from_secs(600);
    balance.set_network(AdaptiveNetwork::Metered);
    assert!(balance.probe(members.clone(), period).is_none());
    balance.set_network(AdaptiveNetwork::Suspended);
    assert!(balance.probe(members.clone(), period).is_none());
    balance.set_network(AdaptiveNetwork::Unmetered);
    let first = balance.probe(members.clone(), period).unwrap();
    assert_eq!(first.member.name(), "A");
    drop(first);
    let second = balance.probe(members.clone(), period).unwrap();
    assert_eq!(second.member.name(), "B");
    (second.complete)(Some(42));
    assert!(balance.probe(members, period).is_none());
}

#[test]
fn late_throughput_cannot_reach_replaced_or_reset_path() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let old = leaf("same");
    let retired = balance.measurement(Arc::clone(&old)).unwrap();
    let replacement = balance.candidates(vec![leaf("same")]).pop().unwrap();
    assert!(!retired.record_transfer(200, 200, Duration::from_secs(1)));
    assert!(retired.record_transfer(0, 2_000_000, Duration::from_secs(1)));
    assert!(replacement.path.lock().throughput.is_none());
    balance.reset();
    let fresh = balance.candidates(vec![old]).pop().unwrap();
    assert!(retired.record_transfer(0, 2_000_000, Duration::from_secs(1)));
    assert!(fresh.path.lock().throughput.is_none());
}

#[tokio::test]
async fn speed_test_cancels_and_releases_its_slot() {
    let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
    let mut test = balance.begin_speed_test().unwrap();
    assert!(balance.begin_speed_test().is_none());
    balance.reset();
    test.cancelled().await;
    drop(test);
    assert!(!balance.cancel_speed_test());
    assert!(balance.begin_speed_test().is_some());
}

#[test]
fn weight_patches_transactional_commit_noop_rollback_and_telemetry_preservation() {
    let mut options = AdaptiveOptions::default();
    options.member_weights.insert("Tokyo-HY".into(), 2);
    options.member_weights.insert("Tokyo-Trojan".into(), 1);
    let balance = AdaptiveBalancer::new(options).unwrap();
    let hy = leaf("Tokyo-HY");
    let trojan = leaf("Tokyo-Trojan");
    let members = vec![Arc::clone(&hy), Arc::clone(&trojan)];

    // Seed latency, throughput, active flow, and cooldown telemetry before patching.
    let routes = balance.candidates(members.clone());
    let now = Instant::now();
    {
        let mut path = routes[0].path.lock();
        path.tcp.success(now, Duration::from_millis(80), true);
        path.throughput = Some(Sample {
            value: 120.0,
            at: now,
        });
    }
    routes[1].path.lock().tcp.failure(now, true); // enters cooldown
    let trial = routes[0].claim(Network::Tcp).unwrap();
    trial.success(true);
    let active_flow = trial.flow(true);

    let snap0 = balance.snapshot(members.clone());
    let rev0 = snap0.weights_revision.clone();
    assert_eq!(snap0.members[0].weight, 2);
    assert_eq!(snap0.members[0].baseline_weight, 2);
    assert_eq!(snap0.members[0].weight_source, AdaptiveWeightSource::Yaml);
    assert_eq!(snap0.members[1].weight, 1);
    assert_eq!(snap0.members[1].baseline_weight, 1);
    assert_eq!(snap0.members[1].weight_source, AdaptiveWeightSource::Yaml);
    assert!(!snap0.members[1].available);
    assert_eq!(snap0.members[0].active_flows, 1);
    assert!(snap0.members[0].latency_age_ms.is_some());
    assert!(snap0.members[0].throughput_age_ms.is_some());
    assert!(snap0.members[0].probe_delay_age_ms.is_none());

    // Multi-member batch (including a cooled member): advances revision once.
    let commit1 = balance
        .apply_weight_patches(
            &members,
            &rev0,
            &[
                AdaptiveWeightPatch {
                    member: "Tokyo-Trojan".into(),
                    weight: Some(4),
                },
                AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: Some(6),
                },
            ],
        )
        .unwrap();
    assert_ne!(commit1.weights_revision, rev0);
    assert_eq!(
        commit1.members,
        vec![
            AdaptiveMemberWeight {
                member: "Tokyo-Trojan".into(),
                weight: 4,
            },
            AdaptiveMemberWeight {
                member: "Tokyo-HY".into(),
                weight: 6,
            },
        ]
    );

    // Telemetry, cooldown, and active flow counts are preserved intact.
    let snap1 = balance.snapshot(members.clone());
    assert_eq!(snap1.weights_revision, commit1.weights_revision);
    assert_eq!(snap1.members[0].weight, 6);
    assert_eq!(snap1.members[0].baseline_weight, 2);
    assert_eq!(
        snap1.members[0].weight_source,
        AdaptiveWeightSource::Runtime
    );
    assert_eq!(snap1.members[1].weight, 4);
    assert_eq!(snap1.members[1].baseline_weight, 1);
    assert_eq!(
        snap1.members[1].weight_source,
        AdaptiveWeightSource::Runtime
    );
    assert!(snap1.members[0].latency_ms.is_some());
    assert!(snap1.members[0].latency_age_ms.is_some());
    assert!(snap1.members[0].throughput_mbps.is_some());
    assert!(snap1.members[0].throughput_age_ms.is_some());
    assert_eq!(snap1.members[0].active_flows, 1);
    assert!(!snap1.members[1].available);
    assert!(snap1.members[1].cooldown_remaining_ms > 0);

    // No-op batch succeeds and reuses the current revision without incrementing.
    let noop = balance
        .apply_weight_patches(
            &members,
            &commit1.weights_revision,
            &[AdaptiveWeightPatch {
                member: "Tokyo-HY".into(),
                weight: Some(6),
            }],
        )
        .unwrap();
    assert_eq!(noop.weights_revision, commit1.weights_revision);

    // Invalid second item rolls back the entire batch; weights and revision stay untouched.
    assert!(matches!(
        balance.apply_weight_patches(
            &members,
            &commit1.weights_revision,
            &[
                AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: Some(9),
                },
                AdaptiveWeightPatch {
                    member: "Missing".into(),
                    weight: Some(2),
                },
            ],
        ),
        Err(AdaptiveWeightError::UnknownMember(_))
    ));
    assert_eq!(balance.weights_revision(), commit1.weights_revision);
    assert_eq!(balance.snapshot(members.clone()).members[0].weight, 6);

    // Same Arc appearing twice deduplicates cleanly; distinct Arcs with same name conflict.
    let dedup_members = vec![Arc::clone(&hy), Arc::clone(&hy), Arc::clone(&trojan)];
    let commit2 = balance
        .apply_weight_patches(
            &dedup_members,
            &commit1.weights_revision,
            &[
                AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: None, // restores YAML baseline 2
                },
                AdaptiveWeightPatch {
                    member: "Tokyo-Trojan".into(),
                    weight: None, // restores YAML baseline 1
                },
            ],
        )
        .unwrap();
    assert_ne!(commit2.weights_revision, commit1.weights_revision);
    assert_eq!(commit2.members[0].weight, 2);
    assert_eq!(commit2.members[1].weight, 1);

    let ambiguous_members = vec![Arc::clone(&hy), leaf("Tokyo-HY"), Arc::clone(&trojan)];
    assert!(matches!(
        balance.apply_weight_patches(
            &ambiguous_members,
            &commit2.weights_revision,
            &[AdaptiveWeightPatch {
                member: "Tokyo-HY".into(),
                weight: Some(5),
            }],
        ),
        Err(AdaptiveWeightError::Conflict(_))
    ));
    assert_eq!(balance.weights_revision(), commit2.weights_revision);

    drop(active_flow);
}

#[tokio::test]
async fn in_flight_dial_keeps_initial_weight_snapshot_while_new_dial_sees_commit() {
    let mut options = AdaptiveOptions {
        max_attempts: 3,
        ..Default::default()
    };
    options.member_weights.insert("A".into(), 100);
    options.member_weights.insert("B".into(), 10);
    options.member_weights.insert("C".into(), 1);
    let balance = Arc::new(AdaptiveBalancer::new(options).unwrap());
    let members = vec![leaf("A"), leaf("B"), leaf("C")];

    // Deterministic pick check on old vs new candidate snapshots.
    let old_candidates = balance.candidates(members.clone());
    let rev0 = balance.weights_revision();
    let gate_entered = Arc::new(tokio::sync::Notify::new());
    let gate_release = Arc::new(tokio::sync::Notify::new());

    // Pause a probe dial on candidate A (highest initial score = 100).
    let balance_for_dial = Arc::clone(&balance);
    let entered = Arc::clone(&gate_entered);
    let release = Arc::clone(&gate_release);
    let old_dial = tokio::spawn(async move {
        balance_for_dial
            .dial_probe(old_candidates, Network::Tcp, |member| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                async move {
                    if member.name() == "A" {
                        entered.notify_one();
                        release.notified().await;
                        return Err(MeowZError::Io(std::io::Error::new(
                            ErrorKind::TimedOut,
                            "stalled",
                        )));
                    }
                    Ok(member.name().to_owned())
                }
            })
            .await
    });

    gate_entered.notified().await;

    // While old_dial is paused between attempt 1 and failover, flip B and C weights.
    balance
        .apply_weight_patches(
            &members,
            &rev0,
            &[
                AdaptiveWeightPatch {
                    member: "B".into(),
                    weight: Some(1),
                },
                AdaptiveWeightPatch {
                    member: "C".into(),
                    weight: Some(50),
                },
            ],
        )
        .unwrap();

    // A brand-new candidate snapshot sees the updated weights immediately (C > B).
    let new_candidates = balance.candidates(members.clone());
    assert_eq!(new_candidates[1].weight, 1);
    assert_eq!(new_candidates[2].weight, 50);
    // Deterministic draw at 0.5 on [B=1, C=50] picks C.
    assert_eq!(
        balance.pick(&new_candidates[1..], Network::Tcp, 0.5),
        Some(1)
    );

    // Release the paused dial: its failover uses its original snapshot (B=10 > C=1), so B wins.
    gate_release.notify_one();
    assert_eq!(old_dial.await.unwrap().unwrap(), "B");
}

#[test]
fn concurrent_status_snapshot_never_observes_torn_weight_batch() {
    use std::sync::atomic::AtomicBool;

    let mut options = AdaptiveOptions::default();
    options.member_weights.insert("A".into(), 1);
    options.member_weights.insert("B".into(), 9);
    let balance = Arc::new(AdaptiveBalancer::new(options).unwrap());
    let members = vec![leaf("A"), leaf("B")];
    let done = Arc::new(AtomicBool::new(false));

    let writer_balance = Arc::clone(&balance);
    let writer_members = members.clone();
    let writer_done = Arc::clone(&done);
    let writer = std::thread::spawn(move || {
        let mut rev = writer_balance.weights_revision();
        for i in 0..400 {
            let (wa, wb) = if i % 2 == 0 { (9, 1) } else { (1, 9) };
            let commit = writer_balance
                .apply_weight_patches(
                    &writer_members,
                    &rev,
                    &[
                        AdaptiveWeightPatch {
                            member: "A".into(),
                            weight: Some(wa),
                        },
                        AdaptiveWeightPatch {
                            member: "B".into(),
                            weight: Some(wb),
                        },
                    ],
                )
                .unwrap();
            rev = commit.weights_revision;
        }
        writer_done.store(true, Ordering::Release);
    });

    let mut reads = 0usize;
    while !done.load(Ordering::Acquire) || reads < 50 {
        let snap = balance.snapshot(members.clone());
        let wa = snap.members[0].weight;
        let wb = snap.members[1].weight;
        assert!(
            (wa, wb) == (1, 9) || (wa, wb) == (9, 1),
            "observed torn batch weights ({wa}, {wb})"
        );
        let expected_share_a = f64::from(wa) / f64::from(wa + wb);
        assert!(
            (snap.members[0].share - expected_share_a).abs() < 1e-9,
            "snapshot share {} did not match weights ({wa}, {wb})",
            snap.members[0].share
        );
        reads += 1;
    }
    writer.join().unwrap();
}

#[test]
fn provider_refresh_and_warm_rebuild_weight_inheritance() {
    use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
    use meowz_common::ProviderSlot;

    let slot: ProviderSlot = Arc::new(parking_lot::RwLock::new(vec![
        leaf("Tokyo-HY"),
        leaf("Tokyo-Trojan"),
    ]));
    let mut old_opts = AdaptiveOptions::default();
    old_opts.member_weights.insert("Tokyo-HY".into(), 1);
    old_opts.member_weights.insert("Tokyo-Trojan".into(), 2);
    let old_group = LoadBalanceGroup::new_with_providers(
        "Japan",
        vec![],
        LbStrategy::adaptive(old_opts).unwrap(),
        vec![Arc::clone(&slot)],
    );

    let rev0 = old_group.adaptive_snapshot().unwrap().weights_revision;
    let commit = old_group
        .adaptive_patch_weights(
            &rev0,
            &[
                AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: Some(5),
                },
                AdaptiveWeightPatch {
                    member: "Tokyo-Trojan".into(),
                    weight: Some(4),
                },
            ],
        )
        .unwrap()
        .unwrap();

    // Provider refreshes with brand-new adapter instances: overrides follow logical names.
    *slot.write() = vec![leaf("Tokyo-HY"), leaf("Tokyo-Trojan")];
    let after_refresh = old_group.adaptive_snapshot().unwrap();
    assert_eq!(after_refresh.members[0].weight, 5);
    assert_eq!(after_refresh.members[1].weight, 4);

    // Member disappears from provider: patching it returns 404 UnknownMember.
    *slot.write() = vec![leaf("Tokyo-Trojan")];
    assert!(matches!(
        old_group
            .adaptive_patch_weights(
                &commit.weights_revision,
                &[AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: Some(6),
                }],
            )
            .unwrap(),
        Err(AdaptiveWeightError::UnknownMember(_))
    ));

    // When the same member returns on the same group instance, its override still applies.
    *slot.write() = vec![leaf("Tokyo-HY"), leaf("Tokyo-Trojan")];
    assert_eq!(old_group.adaptive_snapshot().unwrap().members[0].weight, 5);

    // Warm rebuild: Tokyo-HY keeps baseline 1 (inherits 5), Tokyo-Trojan changes YAML
    // baseline 2 -> 3 (uses new YAML 3), and new group mints a fresh instance revision.
    let mut new_opts = AdaptiveOptions::default();
    new_opts.member_weights.insert("Tokyo-HY".into(), 1);
    new_opts.member_weights.insert("Tokyo-Trojan".into(), 3);
    let new_group = LoadBalanceGroup::new_with_providers(
        "Japan",
        vec![],
        LbStrategy::adaptive(new_opts).unwrap(),
        vec![Arc::clone(&slot)],
    );
    new_group.inherit_adaptive_weights_from(&old_group);
    let new_snap = new_group.adaptive_snapshot().unwrap();
    assert_eq!(new_snap.members[0].weight, 5);
    assert_eq!(new_snap.members[1].weight, 3);
    assert_ne!(new_snap.weights_revision, commit.weights_revision);
    assert!(matches!(
        new_group
            .adaptive_patch_weights(
                &commit.weights_revision,
                &[AdaptiveWeightPatch {
                    member: "Tokyo-HY".into(),
                    weight: Some(2),
                }],
            )
            .unwrap(),
        Err(AdaptiveWeightError::Conflict(_))
    ));
}
