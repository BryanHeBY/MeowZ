//! Controller endpoints for measuring and setting the runtime network policy
//! of an adaptive load-balance group.
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use meowz_proxy::group::adaptive::AdaptiveNetwork;
use meowz_proxy::health::bandwidth::{self, Direction};
use meowz_proxy::LoadBalanceGroup;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

use crate::routes::AppState;

type Error = (StatusCode, String);

fn adaptive_group(proxy: &dyn meowz_common::Proxy) -> Result<&LoadBalanceGroup, Error> {
    proxy
        .as_any()
        .and_then(|proxy| proxy.downcast_ref::<LoadBalanceGroup>())
        .filter(|group| group.adaptive().is_some())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "group is not adaptive".into()))
}

fn missing_group() -> Error {
    (StatusCode::NOT_FOUND, "unknown proxy group".into())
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

pub(crate) async fn set_network(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
    Json(request): Json<NetworkRequest>,
) -> Result<StatusCode, Error> {
    let route = state.tunnel.route_snapshot();
    let group = adaptive_group(
        route
            .proxies
            .get(group.as_str())
            .ok_or_else(missing_group)?
            .as_ref(),
    )?;
    group
        .adaptive()
        .expect("validated adaptive group")
        .set_network(match request.network {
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
    let group = adaptive_group(
        route
            .proxies
            .get(group.as_str())
            .ok_or_else(missing_group)?
            .as_ref(),
    )?;
    let adaptive = group.adaptive().expect("validated adaptive group");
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
    }.map_err(|error| (StatusCode::BAD_GATEWAY, error))?;
    let applied = sample.is_some_and(|sample| {
        let bytes = result.bytes as u64;
        let (up, down) = match direction {
            Direction::Upload => (bytes, 0),
            Direction::Download => (0, bytes),
        };
        sample.record_transfer(up, down, result.elapsed)
    });
    Ok(Json(json!({
        "member": request.member,
        "bytes": result.bytes,
        "elapsedMs": result.elapsed.as_secs_f64() * 1000.0,
        "setupMs": result.setup.as_secs_f64() * 1000.0,
        "mbps": result.bytes as f64 * 8.0 / result.elapsed.as_secs_f64() / 1_000_000.0,
        "timeLimited": result.time_limited,
        "applied": applied
    })))
}

pub(crate) async fn cancel_speed_test(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
) -> Result<StatusCode, Error> {
    let route = state.tunnel.route_snapshot();
    let group = adaptive_group(
        route
            .proxies
            .get(group.as_str())
            .ok_or_else(missing_group)?
            .as_ref(),
    )?;
    if !group
        .adaptive()
        .expect("validated adaptive group")
        .cancel_speed_test()
    {
        return Err((StatusCode::NOT_FOUND, "no speed test is active".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
