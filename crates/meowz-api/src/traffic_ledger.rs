//! `GET /traffic/ledger` and `DELETE /traffic/ledger` (meowz extension, no
//! mihomo equivalent): the per-day traffic by host, app, policy and
//! interface kept by [`meowz_common::traffic_ledger`].

use axum::{
    extract::Query,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use meowz_common::traffic_ledger::{self, GroupBy, Report};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(crate) struct LedgerParams {
    from: Option<String>,
    to: Option<String>,
    by: Option<String>,
    host: Option<String>,
    app: Option<String>,
    policy: Option<String>,
    interface: Option<String>,
    #[serde(default)]
    sort: traffic_ledger::Sort,
    #[serde(default)]
    order: traffic_ledger::Order,
    limit: Option<u32>,
    #[serde(default)]
    offset: u32,
}

#[derive(Serialize)]
struct LedgerResponse {
    /// `traffic-ledger.enable`. Off, or built without the `traffic-ledger`
    /// feature, nothing is recorded and `rows` is empty.
    enabled: bool,
    #[serde(flatten)]
    report: Report,
}

fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "message": message })),
    )
        .into_response()
}

/// `GET /traffic/ledger?from=&to=&by=&host=&app=&policy=&interface=`: the
/// traffic of the local days `from` to `to` (`YYYY-MM-DD`, both included,
/// today by default), grouped `by` `host` (the default), `app`, `policy`
/// or `interface`. Optional sort=bytes|requests|name|lastSeen and order=asc|desc
/// default to descending bytes. Pagination uses offset/limit after grouping.
/// lastSeen is UTC epoch milliseconds, unknown values always sort last. `host`, `app`, `policy` and `interface`
/// keep the rows matching them, to drill into one group.
pub(crate) async fn get_ledger(Query(params): Query<LedgerParams>) -> Response {
    let today = traffic_ledger::today();
    let day = |date: Option<&str>| match date {
        None => Ok(today),
        Some(date) => traffic_ledger::day_of_date(date)
            .ok_or_else(|| format!("invalid date {date:?}: expected YYYY-MM-DD")),
    };
    let (from, to) = match (day(params.from.as_deref()), day(params.to.as_deref())) {
        (Ok(from), Ok(to)) => (from, to),
        (Err(message), _) | (_, Err(message)) => return bad_request(&message),
    };
    if from > to {
        return bad_request(&format!(
            "from {} is after to {}",
            traffic_ledger::date_of_day(from),
            traffic_ledger::date_of_day(to)
        ));
    }
    let by = match params.by.as_deref().map(str::parse::<GroupBy>).transpose() {
        Ok(by) => by.unwrap_or_default(),
        Err(message) => return bad_request(&message),
    };
    let query = traffic_ledger::Query {
        from,
        to,
        by,
        host: params.host,
        app: params.app,
        policy: params.policy,
        interface: params.interface,
        sort: params.sort,
        order: params.order,
        limit: params.limit,
        offset: params.offset,
    };
    // A query writes out what the tunnel counted first, then reads the
    // database.
    let blocking = query.clone();
    match tokio::task::spawn_blocking(move || traffic_ledger::query(&blocking)).await {
        Ok(Some(Ok(report))) => Json(LedgerResponse {
            enabled: true,
            report,
        })
        .into_response(),
        Ok(None) => {
            if let Some(message) = traffic_ledger::init_error() {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "message": message })),
                )
                    .into_response();
            }
            Json(LedgerResponse {
                enabled: false,
                report: Report {
                    from: traffic_ledger::date_of_day(query.from),
                    to: traffic_ledger::date_of_day(query.to),
                    by: query.by,
                    sort: query.sort,
                    order: query.order,
                    offset: query.offset,
                    ..Report::default()
                },
            })
            .into_response()
        }
        Ok(Some(Err(e))) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": format!("traffic ledger query failed: {e}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "message": format!("traffic ledger query failed: {e}") })),
        )
            .into_response(),
    }
}

/// `DELETE /traffic/ledger`: delete everything the ledger holds, on disk
/// too while `traffic-ledger.enable` is off.
pub(crate) async fn clear_ledger() -> Response {
    let failed = |e: &dyn std::fmt::Display| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": format!("traffic ledger clear failed: {e}") })),
        )
            .into_response()
    };
    // A failed initialization is distinct from an intentionally disabled
    // ledger. Never fall through to the offline clear in that case.
    if let Some(message) = traffic_ledger::init_error() {
        return failed(&message);
    }
    match tokio::task::spawn_blocking(traffic_ledger::clear).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) => failed(&e),
        Err(e) => failed(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clear_after_init_failure_preserves_ledger_until_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let today = traffic_ledger::today();
        let query = traffic_ledger::Query {
            from: today - 1,
            to: today + 1,
            policy: Some("test-ledger-recovery".into()),
            ..Default::default()
        };
        traffic_ledger::install(dir.path(), Default::default()).unwrap();
        traffic_ledger::add(
            &"".into(),
            &"".into(),
            &traffic_ledger::Route::from("test-ledger-recovery"),
            17,
            51,
            1,
        );
        traffic_ledger::uninstall();

        let lock = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("traffic.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        traffic_ledger::apply_dir(dir.path(), true, Default::default());
        assert!(traffic_ledger::init_error().is_some());
        assert_eq!(
            clear_ledger().await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let saved = traffic_ledger::read(dir.path(), &query).unwrap();
        assert_eq!((saved.upload, saved.download), (17, 51));

        drop(lock);
        traffic_ledger::apply_dir(dir.path(), true, Default::default());
        assert!(traffic_ledger::init_error().is_none());
        assert_eq!(traffic_ledger::query(&query).unwrap().unwrap(), saved);
        assert_eq!(clear_ledger().await.status(), StatusCode::NO_CONTENT);
        traffic_ledger::uninstall();
        assert!(traffic_ledger::read(dir.path(), &query)
            .unwrap()
            .rows
            .is_empty());
    }
}
