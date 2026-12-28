use std::sync::LazyLock;

use axum::response::Html;

// Decode only on the first dashboard request. Serve identical HTML even to
// clients that do not support compressed responses, including the SPA fallback.
static UI_HTML: LazyLock<String> = LazyLock::new(|| {
    let data = include_bytes!(concat!(env!("OUT_DIR"), "/index.html.zst"));
    let html = zstd::stream::decode_all(&data[..]).expect("embedded dashboard frame");
    String::from_utf8(html).expect("embedded dashboard is UTF-8")
});

pub async fn serve_ui() -> Html<&'static str> {
    Html(UI_HTML.as_str())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn embedded_dashboard_round_trips_without_content_negotiation() {
        let served = super::serve_ui().await;
        assert_eq!(served.0, include_str!("../static/index.html"));
        assert!(std::ptr::eq(served.0, super::serve_ui().await.0));
    }
}
