//! Controller endpoints for inspecting, measuring, and setting the runtime
//! network policy of an adaptive load-balance group.
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use meowz_proxy::group::adaptive::{
    AdaptiveBalancer, AdaptiveMemberSnapshot, AdaptiveNetwork, AdaptiveSnapshot,
};
use meowz_proxy::health::bandwidth::{self, Direction};
use meowz_proxy::LoadBalanceGroup;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

use crate::routes::AppState;

type Error = (StatusCode, String);

fn resolve_adaptive_group<'a>(
    route: &'a meowz_tunnel::tunnel::RouteTable,
    name: &str,
) -> Result<(&'a LoadBalanceGroup, &'a AdaptiveBalancer), Error> {
    let proxy = route
        .proxies
        .get(name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "unknown proxy group".into()))?;
    let group = proxy
        .as_any()
        .and_then(|proxy| proxy.downcast_ref::<LoadBalanceGroup>())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "group is not adaptive".into()))?;
    let adaptive = group
        .adaptive()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "group is not adaptive".into()))?;
    Ok((group, adaptive))
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Network {
    Unknown,
    Unmetered,
    Metered,
    Suspended,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkRequest {
    network: Network,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StatusResponse {
    network: &'static str,
    latency_weight: u16,
    bandwidth_weight: u16,
    max_attempts: u8,
    hedge: bool,
    metered_probes: bool,
    members: Vec<MemberStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MemberStatus {
    name: String,
    weight: u16,
    available: bool,
    score: f64,
    share: f64,
    latency_ms: Option<f64>,
    jitter_ms: Option<f64>,
    probe_delay_ms: Option<f64>,
    throughput_mbps: Option<f64>,
    reliability: f64,
    failures: u8,
    pending: u32,
    active_flows: u32,
    cooldown_remaining_ms: u64,
    udp_available: bool,
    udp_reliability: f64,
    udp_cooldown_remaining_ms: u64,
}

impl From<AdaptiveMemberSnapshot> for MemberStatus {
    fn from(m: AdaptiveMemberSnapshot) -> Self {
        Self {
            name: m.name,
            weight: m.weight,
            available: m.available,
            score: m.score,
            share: m.share,
            latency_ms: m.latency_ms,
            jitter_ms: m.jitter_ms,
            probe_delay_ms: m.probe_delay_ms,
            throughput_mbps: m.throughput_mbps,
            reliability: m.reliability,
            failures: m.failures,
            pending: m.pending,
            active_flows: m.active_flows,
            cooldown_remaining_ms: m.cooldown_remaining_ms,
            udp_available: m.udp_available,
            udp_reliability: m.udp_reliability,
            udp_cooldown_remaining_ms: m.udp_cooldown_remaining_ms,
        }
    }
}

impl From<AdaptiveSnapshot> for StatusResponse {
    fn from(s: AdaptiveSnapshot) -> Self {
        Self {
            network: s.network.as_str(),
            latency_weight: s.latency_weight,
            bandwidth_weight: s.bandwidth_weight,
            max_attempts: s.max_attempts,
            hedge: s.hedge,
            metered_probes: s.metered_probes,
            members: s.members.into_iter().map(MemberStatus::from).collect(),
        }
    }
}

pub(crate) async fn get_status(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
) -> Result<Json<StatusResponse>, Error> {
    let route = state.tunnel.route_snapshot();
    let (group, _) = resolve_adaptive_group(&route, &group)?;
    let snapshot = group
        .adaptive_snapshot()
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "group is not adaptive".into()))?;
    Ok(Json(StatusResponse::from(snapshot)))
}

pub(crate) async fn set_network(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
    Json(request): Json<NetworkRequest>,
) -> Result<StatusCode, Error> {
    let route = state.tunnel.route_snapshot();
    let (_, adaptive) = resolve_adaptive_group(&route, &group)?;
    adaptive.set_network(match request.network {
        Network::Unknown => AdaptiveNetwork::Unknown,
        Network::Unmetered => AdaptiveNetwork::Unmetered,
        Network::Metered => AdaptiveNetwork::Metered,
        Network::Suspended => AdaptiveNetwork::Suspended,
    });
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SpeedDirection {
    Download,
    Upload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpeedRequest {
    member: String,
    url: String,
    direction: SpeedDirection,
    max_bytes: Option<usize>,
    timeout_ms: Option<u64>,
    #[serde(default)]
    apply: bool,
}

pub(crate) async fn speed_test(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
    Json(request): Json<SpeedRequest>,
) -> Result<Json<Value>, Error> {
    use meowz_common::Proxy as _;
    let route = state.tunnel.route_snapshot();
    let (group, adaptive) = resolve_adaptive_group(&route, &group)?;
    let member = group
        .member_proxies()
        .unwrap_or_default()
        .into_iter()
        .find(|proxy| proxy.name() == request.member)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "unknown adaptive group member".into(),
            )
        })?;
    let max_bytes = request.max_bytes.unwrap_or(1024 * 1024);
    let time = Duration::from_millis(request.timeout_ms.unwrap_or(5000));
    if !(1..=bandwidth::MAX_BYTES).contains(&max_bytes)
        || time.is_zero()
        || time > bandwidth::MAX_TIME
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "speed test limits are out of range".into(),
        ));
    }
    // Global concurrency cap of 1 across all adaptive groups; per-group
    // `begin_speed_test()` separately wires cancellation and reset fencing.
    static SPEED_TESTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _permit = SPEED_TESTS
        .try_acquire()
        .map_err(|_| (StatusCode::CONFLICT, "another speed test is active".into()))?;
    let mut test = adaptive
        .begin_speed_test()
        .ok_or_else(|| (StatusCode::CONFLICT, "another speed test is active".into()))?;
    let direction = match request.direction {
        SpeedDirection::Download => Direction::Download,
        SpeedDirection::Upload => Direction::Upload,
    };
    // Capture this member instance now, so a network reset cannot publish
    // a completed sample into the new scheduler state.
    let sample = if request.apply {
        adaptive.measurement(Arc::clone(&member))
    } else {
        None
    };
    let result = tokio::select! {
        biased;
        () = test.cancelled() => return Err((StatusCode::CONFLICT, "speed test cancelled".into())),
        result = bandwidth::measure(member.as_ref(), &request.url, direction, max_bytes, time) => result,
    }
    .map_err(|error| (StatusCode::BAD_GATEWAY, error))?;
    let applied = sample.is_some_and(|sample| {
        let bytes = result.bytes as u64;
        let (up, down) = match direction {
            Direction::Upload => (bytes, 0),
            Direction::Download => (0, bytes),
        };
        sample.record_transfer(up, down, result.elapsed)
    });
    let elapsed_secs = result.elapsed.as_secs_f64();
    let mbps = if elapsed_secs > 0.0 {
        result.bytes as f64 * 8.0 / elapsed_secs / 1_000_000.0
    } else {
        0.0
    };
    Ok(Json(json!({
        "member": request.member,
        "bytes": result.bytes,
        "elapsedMs": elapsed_secs * 1000.0,
        "setupMs": result.setup.as_secs_f64() * 1000.0,
        "mbps": mbps,
        "timeLimited": result.time_limited,
        "applied": applied
    })))
}

pub(crate) async fn cancel_speed_test(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
) -> Result<StatusCode, Error> {
    let route = state.tunnel.route_snapshot();
    let (_, adaptive) = resolve_adaptive_group(&route, &group)?;
    if !adaptive.cancel_speed_test() {
        return Err((StatusCode::NOT_FOUND, "no speed test is active".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
