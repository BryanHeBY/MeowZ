//! `GET /logbook` and `DELETE /logbook` (meowz extension, no mihomo
//! equivalent): the persistent record of notable engine events kept by
//! [`meowz_common::logbook`].

use axum::{
    extract::Query,
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use meowz_common::logbook::{self, Level, Page};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(crate) struct LogbookParams {
    limit: Option<usize>,
    before: Option<u64>,
    since: Option<u64>,
    level: Option<String>,
    kind: Option<String>,
    subject: Option<String>,
}

#[derive(Serialize)]
struct LogbookResponse {
    /// `logbook.enable`. Off, or built without the `logbook` feature,
    /// nothing is recorded and `entries` is empty.
    enabled: bool,
    #[serde(flatten)]
    page: Page,
}

/// `GET /logbook?limit=&before=&since=&level=&kind=&subject=`: entries,
/// newest first. `level` is the lowest level returned, `kind` a kind or its
/// area (`config` matches `config.reload`). Page back with `before=<id>` of
/// the last entry while `more` is true; poll with `since=<rev>` of the last
/// page for the entries written after it, folded repeats included.
pub(crate) async fn get_logbook(Query(params): Query<LogbookParams>) -> Response {
    let level = match params.level.as_deref().map(str::parse::<Level>).transpose() {
        Ok(level) => level,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "message": message })),
            )
                .into_response();
        }
    };
    let query = logbook::Query {
        limit: params.limit,
        before: params.before,
        since: params.since,
        level,
        kind: params.kind,
        subject: params.subject,
    };
    // Paging back past the entries kept in memory reads the database.
    match tokio::task::spawn_blocking(move || logbook::query(&query)).await {
        Ok(Some(Ok(page))) => Json(LogbookResponse {
            enabled: true,
            page,
        })
        .into_response(),
        Ok(None) => {
            if let Some(message) = logbook::init_error() {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "message": message })),
                )
                    .into_response();
            }
            Json(LogbookResponse {
                enabled: false,
                page: Page::default(),
            })
            .into_response()
        }
        // The database cannot answer for now: another process holds its
        // lock, or the disk fails.
        Ok(Some(Err(e))) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": format!("logbook query failed: {e}") })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "message": format!("logbook query failed: {e}") })),
        )
            .into_response(),
    }
}

/// `DELETE /logbook`: delete every entry. One `logbook.cleared` entry
/// remains; entries with a lower `id` are gone.
pub(crate) async fn clear_logbook() -> Response {
    match tokio::task::spawn_blocking(logbook::try_clear).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "message": format!("logbook clear failed: {error}") })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "message": format!("logbook clear failed: {error}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn clear_after_init_failure_preserves_logbook_until_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let query = logbook::Query {
            kind: Some("test.logbook-recovery".into()),
            ..Default::default()
        };
        logbook::install(dir.path(), Default::default()).unwrap();
        logbook::event("test.logbook-recovery", Level::Info, "preserve me").record();
        logbook::uninstall();

        let lock = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("logbook.lock"))
            .unwrap();
        lock.try_lock().unwrap();
        logbook::apply_dir(dir.path(), true);
        assert!(logbook::init_error().is_some());
        assert_eq!(
            clear_logbook().await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(logbook::read(dir.path(), &query).unwrap().entries.len(), 1);

        drop(lock);
        logbook::apply_dir(dir.path(), true);
        assert!(logbook::init_error().is_none());
        assert_eq!(logbook::query(&query).unwrap().unwrap().entries.len(), 1);
        assert_eq!(clear_logbook().await.status(), StatusCode::NO_CONTENT);
        logbook::uninstall();
        assert!(logbook::read(dir.path(), &query)
            .unwrap()
            .entries
            .is_empty());
    }
}
