use super::*;

// ── Subscriptions ────────────────────────────────────────────────────
// Subscriptions merge their payload in as a tracked contribution —
// `applied-*` bookkeeping on the entry records which proxies/groups/rules
// it added, so local content and sibling subscriptions survive
// add/refresh/delete (issue #640).

#[derive(Serialize)]
pub(super) struct SubscriptionInfo {
    pub(super) name: String,
    pub(super) url: String,
    pub(super) interval: Option<u64>,
    pub(super) last_updated: Option<i64>,
    pub(super) proxy: Option<String>,
    #[serde(rename = "prepend-rules")]
    pub(super) prepend_rules: bool,
    pub(super) proxy_count: usize,
    pub(super) group_count: usize,
    pub(super) rule_count: usize,
}

pub(super) async fn get_subscriptions(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<SubscriptionInfo>> {
    let raw = state.raw_config.read();
    let subs = raw.subscriptions.as_deref().unwrap_or(&[]);
    let result: Vec<SubscriptionInfo> = subs
        .iter()
        .map(|s| SubscriptionInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            interval: s.interval,
            last_updated: s.last_updated,
            proxy: s.proxy.clone(),
            prepend_rules: s.prepend_rules.unwrap_or(true),
            // Per-subscription contribution counts (issue #640) — the
            // entries this subscription last applied, not merged section
            // totals (those are identical on every row and in the
            // add/refresh response).
            proxy_count: s.applied_proxies.len(),
            group_count: s.applied_groups.len(),
            rule_count: s.applied_rules.len(),
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
pub(super) struct AddSubscriptionRequest {
    pub(super) name: String,
    pub(super) url: String,
    pub(super) interval: Option<u64>,
    pub(super) proxy: Option<String>,
    #[serde(default, rename = "prepend-rules", alias = "prepend_rules")]
    pub(super) prepend_rules: Option<bool>,
}

pub(super) async fn add_subscription(
    State(state): State<Arc<AppState>>,
    revision: ConfigRevision,
    Json(body): Json<AddSubscriptionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    // `strict` follows the daemon's live config — the subscription payload
    // doesn't carry the flag (issue #533).
    let (strict, download_proxy, lane) = {
        let lane = CONFIG_MUTATION.lock().await;
        let strict = state.raw_config.read().strict.unwrap_or(false);
        let proxy = meowz_config::internal_http::resolve_download_proxy(
            &state.provider_dialer_registry,
            body.proxy.as_deref(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        (strict, proxy, lane)
    };
    let mut fetched = dispatch_subscription_fetch(
        lane,
        meowz_config::subscription::fetch_subscription(&body.url, strict, download_proxy.as_ref()),
    )
    .await
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("fetch failed: {e}")))?;
    // Resolve DNS-sourced ECH configs BEFORE the mutation lane — this is
    // async network I/O and must not serialize other config commits; the
    // stored snapshot then carries inline `ech-opts.config` so the in-lane
    // preresolve in `apply_raw_to_tunnel` is a no-op scan (issue #533).
    meowz_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("{e} (strict mode)")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        if body.name.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "subscription name must not be empty".into(),
            ));
        }
        let active_proxy = meowz_config::internal_http::resolve_download_proxy(
            &state.provider_dialer_registry,
            body.proxy.as_deref(),
        );
        let same_proxy = match (&download_proxy, &active_proxy) {
            (None, Ok(None)) => true,
            (Some(previous), Ok(Some(current))) => Arc::ptr_eq(previous, current),
            _ => false,
        };
        if strict != raw.strict.unwrap_or(false) || !same_proxy {
            return Err((
                StatusCode::CONFLICT,
                "subscription download policy changed while the request was in flight".into(),
            ));
        }
        if let Some(ref subs) = raw.subscriptions {
            if subs.iter().any(|s| s.name == body.name) {
                return Err((
                    StatusCode::CONFLICT,
                    "subscription name already exists".into(),
                ));
            }
        }

        let sub = RawSubscription {
            name: body.name.clone(),
            url: body.url.clone(),
            interval: body.interval,
            last_updated: Some(now),
            proxy: body
                .proxy
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            prepend_rules: body.prepend_rules,
            applied_proxies: Vec::new(),
            applied_groups: Vec::new(),
            applied_rules: Vec::new(),
            extra: Default::default(),
        };
        raw.subscriptions.get_or_insert_with(Vec::new).push(sub);

        // Contribution merge (issue #640): the payload replaces only this
        // subscription's tracked entries — local proxies/groups/rules and
        // other subscriptions' content survive.
        let counts =
            meowz_config::subscription::try_apply_subscription(&mut raw, &body.name, fetched)
                .map_err(|error| (StatusCode::CONFLICT, error.into()))?
                .expect("the subscription entry was just pushed");

        (raw, counts)
    };
    check_subscription_revision(&state, &revision).await?;
    let change = subscription_event(logbook::kind::CONFIG_CHANGE, "Added", &snapshot, &body.name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_subscription(&state, &snapshot, &revision, &body.name).await;

    Ok(Json(serde_json::json!({
        "message": "subscription added",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

pub(super) async fn delete_subscription(
    State(state): State<Arc<AppState>>,
    revision: ConfigRevision,
    Path(name): Path<String>,
) -> Result<Response, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();

        if raw
            .subscriptions
            .as_ref()
            .is_none_or(|subs| !subs.iter().any(|s| s.name == name))
        {
            return Err((StatusCode::NOT_FOUND, "subscription not found".into()));
        }

        // Drop only what this subscription contributed (issue #640) —
        // local proxies/groups/rules and sibling subscriptions' content
        // stay. A subscription written before contribution tracking
        // existed removes nothing.
        meowz_config::subscription::try_remove_subscription_contribution(&mut raw, &name)
            .map_err(|error| (StatusCode::CONFLICT, error.into()))?;
        if let Some(ref mut subs) = raw.subscriptions {
            subs.retain(|s| s.name != name);
            if subs.is_empty() {
                raw.subscriptions = None;
            }
        }

        raw
    };
    let change = config_change(format!("Removed subscription '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), change, mutation).await?;
    let persisted = persist_subscription(&state, &snapshot, &revision, &name).await;
    let mut response = StatusCode::NO_CONTENT.into_response();
    // Deletion has already committed. Callers can retry POST /api/config/save
    // for the current document without replaying the deletion itself.
    if !persisted {
        response.headers_mut().insert(
            "x-meowz-config-persisted",
            axum::http::HeaderValue::from_static("false"),
        );
    }
    Ok(response)
}

/// Hand a fetch to the transport before releasing the admission lane.
/// In-flight work can finish outside the lane. Publication still requires
/// the instance and refresh ticket to be current.
pub async fn dispatch_subscription_fetch<F: std::future::Future>(
    lane: tokio::sync::MutexGuard<'static, ()>,
    fetch: F,
) -> F::Output {
    use std::task::Poll;

    let mut fetch = std::pin::pin!(fetch);
    let first = std::future::poll_fn(|cx| Poll::Ready(fetch.as_mut().poll(cx))).await;
    drop(lane);
    match first {
        Poll::Ready(result) => result,
        Poll::Pending => fetch.await,
    }
}

pub(super) async fn refresh_subscription(
    State(state): State<Arc<AppState>>,
    revision: ConfigRevision,
    Path(name): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let (url, proxy_name, strict, refresh, lane) = {
        let lane = CONFIG_MUTATION.lock().await;
        let raw = state.raw_config.read();
        let (url, proxy_name) = raw
            .subscriptions
            .as_ref()
            .and_then(|subs| subs.iter().find(|s| s.name == name))
            .map(|s| (s.url.clone(), s.proxy.clone()))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        let refresh = state.tunnel.subscription_instance(&name).begin();
        (url, proxy_name, raw.strict.unwrap_or(false), refresh, lane)
    };

    let fetched = dispatch_subscription_fetch(lane, async {
        let download_proxy = meowz_config::internal_http::resolve_download_proxy(
            &state.provider_dialer_registry,
            proxy_name.as_deref(),
        )
        .map_err(|error| error.to_string())?;
        let mut fetched =
            meowz_config::subscription::fetch_subscription(&url, strict, download_proxy.as_ref())
                .await
                .map_err(|error| format!("fetch failed: {error}"))?;
        // Same pre-lane ECH resolution as `add_subscription` (issue #533).
        meowz_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict)
            .await
            .map_err(|error| format!("{error} (strict mode)"))?;
        Ok::<_, String>(fetched)
    })
    .await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mutation = CONFIG_MUTATION.lock().await;
    let (snapshot, counts) = {
        let mut raw = state.raw_config.read().clone();

        let sub = raw
            .subscriptions
            .as_mut()
            .and_then(|subs| subs.iter_mut().find(|s| s.name == name))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;
        // The same name and URL can belong to a different instance. A
        // newer refresh of this instance also supersedes this request.
        if !refresh.is_current() || sub.url != url || sub.proxy != proxy_name {
            return Err((
                StatusCode::CONFLICT,
                "subscription changed while refresh was in flight".into(),
            ));
        }
        let fetched = fetched.map_err(|message| {
            subscription_failed(&name, &message);
            (StatusCode::BAD_REQUEST, message)
        })?;
        sub.last_updated = Some(now);

        // Contribution merge (issue #640): local content and sibling
        // subscriptions' entries survive; only this subscription's tracked
        // contribution is replaced.
        let counts = meowz_config::subscription::try_apply_subscription(&mut raw, &name, fetched)
            .map_err(|error| (StatusCode::CONFLICT, error.into()))?
            .ok_or_else(|| (StatusCode::NOT_FOUND, "subscription not found".into()))?;

        (raw, counts)
    };
    check_subscription_revision(&state, &revision).await?;
    let update = subscription_update(&state.raw_config.read(), &snapshot, &name);
    let _mutation = commit_raw_candidate(&state, snapshot.clone(), update, mutation)
        .await
        .inspect_err(|(_, message)| subscription_failed(&name, message))?;

    // Auto-save so subscription data is cached on disk — skipped (with a
    // warning and `persisted: false`) when the daemon was started via
    // `--config-string` and has no backing file (issue #717).
    let persisted = persist_subscription(&state, &snapshot, &revision, &name).await;

    Ok(Json(serde_json::json!({
        "message": "subscription refreshed",
        "proxy_count": counts.proxies,
        "group_count": counts.proxy_groups,
        "rule_count": counts.rules,
        "persisted": persisted,
    })))
}

async fn check_subscription_revision(
    state: &AppState,
    revision: &ConfigRevision,
) -> Result<(), (StatusCode, String)> {
    if let (Ok(path), Some(revision)) = (backing_config_path(state), revision.as_deref()) {
        meowz_config::check_raw_config_revision(path, revision)
            .await
            .map_err(|error| config_save_error(&error))?;
    }
    Ok(())
}

/// This runs after the subscription mutation committed. A late disk conflict
/// or write error changes the persistence receipt, not the applied verdict.
async fn persist_subscription(
    state: &AppState,
    snapshot: &RawConfig,
    revision: &ConfigRevision,
    name: &str,
) -> bool {
    let Ok(path) = backing_config_path(state) else {
        warn!(subscription = %name, "subscription applied without a backing config file");
        return false;
    };
    match meowz_config::save_raw_config_checked_async(
        path,
        snapshot,
        revision.as_deref().map(Arc::as_ref),
    )
    .await
    {
        Ok(()) => true,
        Err(error) => {
            warn!(subscription = %name, %error, "subscription applied but saving failed");
            false
        }
    }
}

// ── Proxy Groups ─────────────────────────────────────────────────────

#[derive(Serialize)]
pub(super) struct ProxyGroupInfo {
    pub(super) name: String,
    #[serde(rename = "type")]
    pub(super) group_type: String,
    pub(super) proxies: Vec<String>,
    pub(super) now: Option<String>,
    pub(super) url: Option<String>,
    pub(super) interval: Option<u64>,
    pub(super) tolerance: Option<u16>,
}

pub(super) async fn get_proxy_groups(
    State(state): State<Arc<AppState>>,
) -> Json<Vec<ProxyGroupInfo>> {
    let raw = state.raw_config.read();
    let groups = raw.proxy_groups.as_deref().unwrap_or(&[]);
    let route = state.tunnel.route_snapshot();
    let tunnel_proxies = &route.proxies;

    let result: Vec<ProxyGroupInfo> = groups
        .iter()
        .map(|g| {
            let runtime = tunnel_proxies.get(g.name.as_str());
            let now = runtime.and_then(|p| p.current());
            let proxies = runtime
                .and_then(|p| p.members())
                .unwrap_or_else(|| g.proxies.clone().unwrap_or_default());
            ProxyGroupInfo {
                name: g.name.clone(),
                group_type: g.group_type.clone(),
                proxies,
                now,
                url: g.url.clone(),
                interval: g.interval,
                tolerance: g.tolerance,
            }
        })
        .collect();
    Json(result)
}

#[derive(Deserialize)]
pub(super) struct CreateProxyGroupRequest {
    pub(super) name: String,
    #[serde(rename = "type")]
    pub(super) group_type: String,
    pub(super) proxies: Vec<String>,
    pub(super) url: Option<String>,
    pub(super) interval: Option<u64>,
    pub(super) tolerance: Option<u16>,
}

pub(super) async fn create_proxy_group(
    State(state): State<Arc<AppState>>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let group_name = body.name.clone();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref groups) = raw.proxy_groups {
            if groups.iter().any(|g| g.name == body.name) {
                return Err((StatusCode::CONFLICT, "group name already exists".into()));
            }
        }
        let group = RawProxyGroup {
            name: body.name,
            group_type: body.group_type,
            proxies: Some(body.proxies),
            url: body.url,
            interval: body.interval,
            tolerance: body.tolerance,
            ..Default::default()
        };
        raw.proxy_groups.get_or_insert_with(Vec::new).push(group);
        raw
    };
    let change =
        config_change(format!("Created proxy group '{group_name}'")).subject(group_name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(Json(
        serde_json::json!({"message": "group created", "name": group_name}),
    ))
}

pub(super) async fn update_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(body): Json<CreateProxyGroupRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let group = raw
            .proxy_groups
            .as_mut()
            .and_then(|groups| groups.iter_mut().find(|g| g.name == name))
            .ok_or_else(|| (StatusCode::NOT_FOUND, "group not found".into()))?;
        group.group_type = body.group_type;
        group.proxies = Some(body.proxies);
        group.url = body.url;
        group.interval = body.interval;
        group.tolerance = body.tolerance;
        raw
    };
    let change = config_change(format!("Changed proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn delete_proxy_group(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        if let Some(ref mut groups) = raw.proxy_groups {
            let before = groups.len();
            groups.retain(|g| g.name != name);
            if groups.len() == before {
                return Err((StatusCode::NOT_FOUND, "group not found".into()));
            }
        } else {
            return Err((StatusCode::NOT_FOUND, "no groups".into()));
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        if let Some(ref mut rules) = raw.rules {
            rules.retain(|r| {
                let parts: Vec<&str> = r.split(',').collect();
                parts.last().is_none_or(|target| target.trim() != name)
            });
        }
        // The deletion can orphan a subscription's `applied-*` claim on
        // this group or the pruned rules — release stale claims so a
        // later refresh/`DELETE` cannot eat a user re-created entry
        // (issue #640 review).
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted proxy group '{name}'")).subject(name.as_str());
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct SelectProxyRequest {
    pub(super) name: String,
}

pub(super) async fn select_proxy_in_group(
    State(state): State<Arc<AppState>>,
    Path(group_name): Path<String>,
    Json(body): Json<SelectProxyRequest>,
) -> StatusCode {
    let route = state.tunnel.route_snapshot();
    let Some(proxy) = route.proxies.get(group_name.as_str()).cloned() else {
        return StatusCode::NOT_FOUND;
    };
    let Some(selection) = proxy.selection() else {
        return StatusCode::BAD_REQUEST;
    };
    match selection.set(&body.name).await {
        Ok(()) => {
            info!("Proxy group '{}' switched to '{}'", group_name, body.name);
            StatusCode::NO_CONTENT
        }
        Err(_) => StatusCode::BAD_REQUEST,
    }
}

// ── Rules CRUD ───────────────────────────────────────────────────────

#[derive(Deserialize)]
pub(super) struct ReplaceRulesRequest {
    pub(super) rules: Vec<String>,
}

pub(super) async fn replace_rules(
    State(state): State<Arc<AppState>>,
    Json(body): Json<ReplaceRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let count = body.rules.len();
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here — first bad line wins, all-or-nothing.
        for line in &body.rules {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("rule '{trimmed}' failed to parse: {e}"),
                    ));
                }
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        raw.rules = Some(body.rules);
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Replaced the rules ({count})")).field("rules", count);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct UpdateRuleRequest {
    pub(super) index: usize,
    pub(super) rule: String,
}

pub(super) async fn update_rule_at_index(
    State(state): State<Arc<AppState>>,
    headers: header::HeaderMap,
    Json(body): Json<UpdateRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // Same contract as `append_rule`: a line the reload would warn
        // and skip fails here instead of answering 204 to a no-op.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let index = body
            .index
            .checked_sub(raw.module_rule_count())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "edit module rules in their source".to_string(),
                )
            })?;
        let indices = editable_rule_indices(&state, &raw, &headers)?;
        let Some(&position) = indices.get(index) else {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        };
        let rules = raw.rules.get_or_insert_with(Vec::new);
        rules[position] = body.rule;
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Changed rule {}", body.index)).field("index", body.index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Placement for `POST /rules/append`. Omitted defaults to `Bottom` so legacy
/// callers keep unchanged append semantics; the built-in UI defaults to
/// `BeforeMatch` so new rules land ahead of a terminal `MATCH,...` catch-all.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RuleInsertPosition {
    Top,
    BeforeMatch,
    #[default]
    Bottom,
}

#[derive(Deserialize)]
pub(super) struct AppendRuleRequest {
    pub(super) rule: String,
    #[serde(default)]
    pub(super) position: RuleInsertPosition,
}

fn is_match_rule_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let Some((head, _)) = trimmed.split_once(',') else {
        return false;
    };
    let head = head.trim();
    head.eq_ignore_ascii_case("MATCH")
        || matches!(
            meowz_common::RuleType::from_mihomo_name(head),
            Some(meowz_common::RuleType::Match)
        )
}

/// `POST /rules/append` (meow): add one line to the config's rules at the
/// requested [`RuleInsertPosition`] (default `bottom`).
pub(super) async fn append_rule(
    State(state): State<Arc<AppState>>,
    Json(body): Json<AppendRuleRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        // `parse_rules_full` warns and skips a line that fails — an append
        // would answer 204 while the rule never lands (a logic rule's
        // display payload, e.g. `((T,p) && (T,p))`, is one such line).
        // Dry-parse first so the caller hears about it; comments and blank
        // lines parse as nothing by config-file convention and pass.
        let trimmed = body.rule.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Err(e) = dry_parse_rule_line(&state, &raw, trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("rule '{trimmed}' failed to parse: {e}"),
                ));
            }
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        match body.position {
            RuleInsertPosition::Top => rules.insert(0, body.rule),
            RuleInsertPosition::BeforeMatch => {
                match rules.iter().position(|r| is_match_rule_line(r)) {
                    Some(idx) => rules.insert(idx, body.rule),
                    None => rules.push(body.rule),
                }
            }
            RuleInsertPosition::Bottom => rules.push(body.rule),
        }
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let _mutation = commit_raw_candidate(
        &state,
        snapshot,
        config_change("Appended a rule".into()),
        mutation,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

type ParsedRuleLine = Result<Box<dyn meowz_common::Rule>, String>;

/// Dry-run one `rules:` line through [`meowz_config::rule_parser`]'s
/// per-line path against the inputs the commit's rebuild will use — the
/// live rule-provider sets and the config's sub-rule blocks. The geo
/// context carries empty indexes, the same stand-in the offline `-t`
/// validation uses: a GEOIP/IP-ASN line still parses, and were the real
/// MMDB unreadable the rebuild's own context load would fail the commit
/// anyway.
fn rule_line_parser(
    state: &AppState,
    raw: &RawConfig,
) -> Result<impl Fn(&str) -> ParsedRuleLine, String> {
    let providers = meowz_config::rule_provider::live_ruleset_map(&state.rule_providers.read());
    let ctx = meowz_rules::ParserContext {
        geoip: Some(Arc::new(meowz_rules::country_index::CountryIndex::default())),
        asn: Some(Arc::new(meowz_rules::asn_index::AsnIndex::default())),
        geosite: None,
    };
    let sub_rules = match raw.sub_rules.as_ref() {
        // A committed `sub-rules:` section always parses — but when it
        // does not, the parse error is the real defect the caller needs,
        // not a phantom "block not defined" under an empty map.
        Some(map) if !map.is_empty() => {
            meowz_config::sub_rules_parser::parse_sub_rules(map, &providers, &ctx, false)
                .map_err(|e| format!("sub-rules: {e}"))?
        }
        _ => Default::default(),
    };
    Ok(move |line: &str| {
        meowz_config::rule_parser::parse_one_rule_or_subrule(line, &providers, &ctx, &sub_rules)
    })
}

pub(super) fn dry_parse_rule_line(
    state: &AppState,
    raw: &RawConfig,
    line: &str,
) -> Result<(), String> {
    rule_line_parser(state, raw)?(line).map(|_| ())
}

/// Called under CONFIG_MUTATION. GET /rules enumerates compiled rules, not
/// YAML list positions. Never use that index to overwrite a skipped line.
fn editable_rule_indices(
    state: &AppState,
    raw: &RawConfig,
    headers: &header::HeaderMap,
) -> Result<Vec<usize>, (StatusCode, String)> {
    let conflict = || {
        (
            StatusCode::CONFLICT,
            "rules changed, reload before editing".to_string(),
        )
    };
    let lines = raw.rules.as_deref().unwrap_or_default();
    if let Some(revision) = headers.get(RULES_REVISION) {
        if revision.as_bytes() != meowz_config::subscription::rule_revision(lines).as_bytes() {
            return Err(conflict());
        }
    }
    let route = state.tunnel.route_snapshot();
    let parse = rule_line_parser(state, raw).map_err(|_| conflict())?;
    // Module rules are visible but never writable through the base YAML.
    let prefix = raw.module_rule_count();
    if prefix > route.rules.len() {
        return Err(conflict());
    }
    let mut indices = Vec::with_capacity(route.rules.len() - prefix);
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Ok(rule) = parse(line) else { continue };
        let current = route
            .rules
            .get(prefix + indices.len())
            .ok_or_else(conflict)?;
        if rule.rule_type() != current.rule_type()
            || rule.payload() != current.payload()
            || rule.adapter() != current.adapter()
        {
            return Err(conflict());
        }
        indices.push(i);
    }
    if prefix + indices.len() != route.rules.len() {
        return Err(conflict());
    }
    Ok(indices)
}

pub(super) async fn delete_rule(
    State(state): State<Arc<AppState>>,
    headers: header::HeaderMap,
    Path(index): Path<usize>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let index = index.checked_sub(raw.module_rule_count()).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "edit module rules in their source".to_string(),
            )
        })?;
        let indices = editable_rule_indices(&state, &raw, &headers)?;
        let Some(&position) = indices.get(index) else {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        };
        let rules = raw.rules.get_or_insert_with(Vec::new);
        rules.remove(position);
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Deleted rule {index}")).field("index", index);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(super) struct ReorderRulesRequest {
    pub(super) from: usize,
    pub(super) to: usize,
}

pub(super) async fn reorder_rules(
    State(state): State<Arc<AppState>>,
    headers: header::HeaderMap,
    Json(body): Json<ReorderRulesRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let mutation = CONFIG_MUTATION.lock().await;
    let snapshot = {
        let mut raw = state.raw_config.read().clone();
        let from = body
            .from
            .checked_sub(raw.module_rule_count())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "edit module rules in their source".to_string(),
                )
            })?;
        let to = body
            .to
            .checked_sub(raw.module_rule_count())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "edit module rules in their source".to_string(),
                )
            })?;
        let indices = editable_rule_indices(&state, &raw, &headers)?;
        if from >= indices.len() || to >= indices.len() {
            return Err((StatusCode::BAD_REQUEST, "index out of range".into()));
        }
        let prior_rules = raw.rules.clone().unwrap_or_default();
        let rules = raw.rules.get_or_insert_with(Vec::new);
        // Rotate visible slots only. Comments and skipped lines stay put.
        let mut cursor = from;
        while cursor != to {
            let next = if cursor < to { cursor + 1 } else { cursor - 1 };
            rules.swap(indices[cursor], indices[next]);
            cursor = next;
        }
        meowz_config::subscription::reconcile_contribution_claims(&mut raw, &prior_rules);
        raw
    };
    let change = config_change(format!("Moved rule {} to {}", body.from, body.to))
        .field("from", body.from)
        .field("to", body.to);
    let _mutation = commit_raw_candidate(&state, snapshot, change, mutation).await?;
    Ok(StatusCode::NO_CONTENT)
}
