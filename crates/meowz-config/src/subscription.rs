use crate::raw::{RawConfig, RawProxyGroup, RawSubscription, UnknownYamlValue};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

/// Result of parsing a subscription YAML.
pub struct SubscriptionData {
    pub proxies: Vec<HashMap<String, Value>>,
    pub proxy_groups: Vec<RawProxyGroup>,
    pub rules: Vec<String>,
}

/// Section totals after a subscription apply.
#[derive(Debug, Default, Clone, Copy)]
pub struct SubscriptionCounts {
    pub proxies: usize,
    pub proxy_groups: usize,
    pub rules: usize,
}

fn proxy_entry_name(entry: &HashMap<String, Value>) -> Option<&str> {
    entry.get("name").and_then(Value::as_str)
}

/// Internal persisted metadata in the existing extension map, so old
/// documents and Rust callers keep the same public struct shape.
pub const RULE_PLACEMENT: &str = "x-meowz-rule-placement";
const AMBIGUOUS_RULES: &str =
    "subscription rule ownership is ambiguous; configuration was not changed";

/// Stable identity of the exact ordered list of rule strings. The byte
/// length before each rule disambiguates boundaries, including empty rules.
pub fn rule_revision(rules: &[String]) -> String {
    let mut digest = Sha256::new();
    for rule in rules {
        digest.update((rule.len() as u64).to_be_bytes());
        digest.update(rule.as_bytes());
    }
    format!("{:x}", digest.finalize())
}

fn recorded_placements(
    rules: &[String],
    subscriptions: &[RawSubscription],
    occupied: &mut [bool],
) -> Result<Vec<Option<Range<usize>>>, &'static str> {
    let revision = rule_revision(rules);
    let mut placements = vec![None; subscriptions.len()];
    for (subscription, placement) in subscriptions.iter().zip(&mut placements) {
        let Some((saved_revision, start)) = subscription
            .extra
            .get(RULE_PLACEMENT)
            .and_then(|entry| entry.0.as_str())
            .and_then(|entry| entry.split_once(':'))
        else {
            continue;
        };
        if saved_revision != revision || subscription.applied_rules.is_empty() {
            continue;
        }
        let start = start.parse::<usize>().map_err(|_| AMBIGUOUS_RULES)?;
        let end = start
            .checked_add(subscription.applied_rules.len())
            .ok_or(AMBIGUOUS_RULES)?;
        if rules.get(start..end) != Some(subscription.applied_rules.as_slice())
            || occupied[start..end].iter().any(|used| *used)
        {
            return Err(AMBIGUOUS_RULES);
        }
        occupied[start..end].fill(true);
        *placement = Some(start..end);
    }
    Ok(placements)
}

fn rule_placements(
    rules: &[String],
    subscriptions: &[RawSubscription],
) -> Result<Vec<Option<Range<usize>>>, &'static str> {
    let mut occupied = vec![false; rules.len()];
    let mut placements = recorded_placements(rules, subscriptions, &mut occupied)?;
    // Legacy files have strings but no locations. Claim only an exact
    // contiguous occurrence that can be proven unique against other feeds.
    loop {
        let mut progress = false;
        let mut unresolved = false;
        for (subscription, placement) in subscriptions.iter().zip(&mut placements) {
            let applied = &subscription.applied_rules;
            if applied.is_empty() || placement.is_some() {
                continue;
            }
            let mut candidates =
                rules
                    .windows(applied.len())
                    .enumerate()
                    .filter(|(start, window)| {
                        *window == applied.as_slice()
                            && !occupied[*start..*start + applied.len()]
                                .iter()
                                .any(|used| *used)
                    });
            let Some((start, _)) = candidates.next() else {
                return Err(AMBIGUOUS_RULES);
            };
            if candidates.next().is_some() {
                unresolved = true;
                continue;
            }
            let end = start + applied.len();
            occupied[start..end].fill(true);
            *placement = Some(start..end);
            progress = true;
        }
        if !unresolved {
            return Ok(placements);
        }
        if !progress {
            return Err(AMBIGUOUS_RULES);
        }
    }
}

fn set_placement(subscription: &mut RawSubscription, revision: &str, offset: usize) {
    subscription.extra.insert(
        RULE_PLACEMENT.into(),
        UnknownYamlValue(Value::String(format!("{revision}:{offset}"))),
    );
}

fn is_top_level_match_rule(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let head = trimmed.split_once(',').map_or(trimmed, |(h, _)| h).trim();
    head.eq_ignore_ascii_case("MATCH")
        || matches!(
            meowz_common::RuleType::from_mihomo_name(head),
            Some(meowz_common::RuleType::Match)
        )
}

fn replace_rules(
    raw: &mut RawConfig,
    subject: &str,
    replacement: Vec<String>,
) -> Result<(), &'static str> {
    let Some(subscriptions) = raw.subscriptions.as_mut() else {
        return Ok(());
    };
    let Some(target) = subscriptions
        .iter()
        .position(|source| source.name == subject)
    else {
        return Ok(());
    };
    if replacement.is_empty() && subscriptions[target].applied_rules.is_empty() {
        return Ok(());
    }
    let current = raw.rules.as_deref().unwrap_or_default();
    let placements = rule_placements(current, subscriptions)?;
    // Refresh in place. For a new append-mode block keep local guards ahead
    // of it, but never hide it behind a sibling subscription's MATCH.
    // Use recorded block positions, not string equality with local rules.
    let range = placements[target].clone().unwrap_or_else(|| {
        let position = if subscriptions[target].prepend_rules.unwrap_or(true) {
            0
        } else {
            let first_append = subscriptions
                .iter()
                .zip(&placements)
                .filter(|(sub, _)| sub.prepend_rules == Some(false))
                .filter_map(|(_, range)| range.as_ref().map(|r| r.start))
                .min()
                .unwrap_or(current.len());
            current[..first_append]
                .iter()
                .enumerate()
                .find(|(index, line)| {
                    is_top_level_match_rule(line)
                        && !placements
                            .iter()
                            .flatten()
                            .any(|block| block.contains(index))
                })
                .map_or(first_append, |(index, _)| index)
        };
        position..position
    });
    let mut rules = raw.rules.take().unwrap_or_default();
    let replacement_count = replacement.len();
    rules.splice(range.clone(), replacement.iter().cloned());
    subscriptions[target].applied_rules = replacement;
    let revision = rule_revision(&rules);
    for (index, (subscription, position)) in subscriptions.iter_mut().zip(placements).enumerate() {
        let offset = if index == target {
            (!subscription.applied_rules.is_empty()).then_some(range.start)
        } else {
            position.map(|position| {
                if position.start >= range.end {
                    position.start - range.len() + replacement_count
                } else {
                    position.start
                }
            })
        };
        if let Some(offset) = offset {
            set_placement(subscription, &revision, offset);
        } else {
            subscription.extra.remove(RULE_PLACEMENT);
        }
    }
    raw.rules = Some(rules);
    Ok(())
}

/// Merge a fetched payload into `raw` as subscription `name`'s
/// contribution, replacing only the entries that subscription contributed
/// on its previous apply (tracked in its `applied-*` fields). Local
/// `proxies:`/`proxy-groups:`/`rules:` and sibling subscriptions' content
/// survive (issue #640); entries the remote stopped shipping are removed
/// via the tracked set, so upstream deletions still propagate.
///
/// `proxies`/`proxy-groups` merge by name — a remote name shadows the
/// kept entry (remote wins). `rules` has no key to merge on, so the
/// first contribution is prepended ahead of the local rules, even when
/// they end in a `MATCH,` rule. A refresh replaces the previous block at
/// its recorded location. An empty refresh removes the old block.
///
/// Must run on the candidate inside the `CONFIG_MUTATION` lane — it reads
/// and rewrites `raw.subscriptions` (the apply also releases names a
/// sibling subscription now claims, so `DELETE` of that sibling does not
/// remove this subscription's nodes).
pub fn apply_subscription(
    raw: &mut RawConfig,
    name: &str,
    fetched: SubscriptionData,
) -> Option<SubscriptionCounts> {
    try_apply_subscription(raw, name, fetched).ok().flatten()
}

pub fn try_apply_subscription(
    raw: &mut RawConfig,
    name: &str,
    mut fetched: SubscriptionData,
) -> Result<Option<SubscriptionCounts>, &'static str> {
    let Some(idx) = raw
        .subscriptions
        .as_ref()
        .and_then(|subs| subs.iter().position(|source| source.name == name))
    else {
        return Ok(None);
    };
    replace_rules(raw, name, std::mem::take(&mut fetched.rules))?;
    let remote_proxies: HashSet<String> = fetched
        .proxies
        .iter()
        .filter_map(|p| proxy_entry_name(p).map(str::to_string))
        .collect();
    let remote_groups: HashSet<String> = fetched
        .proxy_groups
        .iter()
        .map(|g| g.name.clone())
        .collect();

    let subs = raw.subscriptions.get_or_insert_with(Vec::new);
    // Locate the entry first so a missing name exits before any sibling
    // tracking is released.
    // Names tracked by ANY subscription — snapshot before the sibling
    // release below, so a remote name in this union is either this
    // subscription's own previous contribution or a sibling's (an
    // ownership transfer), NOT a genuinely-local entry. Only names
    // outside the union shadow local content and deserve a warning
    // (issue #640 review).
    let mut tracked_proxies: HashSet<String> = HashSet::new();
    let mut tracked_groups: HashSet<String> = HashSet::new();
    for s in subs.iter() {
        tracked_proxies.extend(s.applied_proxies.iter().cloned());
        tracked_groups.extend(s.applied_groups.iter().cloned());
    }
    // Ownership transfer for the name-keyed sections: a proxy/group name
    // the refreshed payload ships now belongs to this subscription —
    // release it from every sibling's applied set so the sibling's
    // delete does not remove this subscription's fresh node. Rules are
    // NOT transferred. The ordered replacement above owns each occurrence.
    for s in subs
        .iter_mut()
        .enumerate()
        .filter_map(|(i, s)| (i != idx).then_some(s))
    {
        s.applied_proxies.retain(|n| !remote_proxies.contains(n));
        s.applied_groups.retain(|n| !remote_groups.contains(n));
    }
    let sub = &mut subs[idx];

    let prev_proxies: HashSet<String> = std::mem::take(&mut sub.applied_proxies)
        .into_iter()
        .collect();
    let prev_groups: HashSet<String> = std::mem::take(&mut sub.applied_groups)
        .into_iter()
        .collect();

    // Proxies: keep entries neither contributed by this subscription last
    // time nor shadowed by the fresh payload; append the remote nodes.
    let mut proxies: Vec<HashMap<String, Value>> = raw.proxies.take().unwrap_or_default();
    proxies.retain(|p| {
        let Some(n) = proxy_entry_name(p) else {
            return true;
        };
        if remote_proxies.contains(n) && !tracked_proxies.contains(n) {
            tracing::warn!(
                "subscription '{name}': remote node '{n}' replaces a local \
                 proxy of the same name — the local definition is not \
                 restored when the remote drops it"
            );
        }
        !prev_proxies.contains(n) && !remote_proxies.contains(n)
    });
    proxies.extend(fetched.proxies);
    raw.proxies = Some(proxies);

    let mut groups: Vec<RawProxyGroup> = raw.proxy_groups.take().unwrap_or_default();
    groups.retain(|g| {
        if remote_groups.contains(&g.name) && !tracked_groups.contains(&g.name) {
            tracing::warn!(
                "subscription '{name}': remote group '{}' replaces a local \
                 proxy-group of the same name — the local definition is not \
                 restored when the remote drops it",
                g.name
            );
        }
        !prev_groups.contains(&g.name) && !remote_groups.contains(&g.name)
    });
    groups.extend(fetched.proxy_groups);
    raw.proxy_groups = Some(groups);

    // Sorted for deterministic written-back YAML — the sets iterate in
    // arbitrary order otherwise and churn the save file every refresh.
    sub.applied_proxies = remote_proxies.into_iter().collect();
    sub.applied_proxies.sort();
    sub.applied_groups = remote_groups.into_iter().collect();
    sub.applied_groups.sort();

    Ok(Some(SubscriptionCounts {
        proxies: raw.proxies.as_ref().map_or(0, Vec::len),
        proxy_groups: raw.proxy_groups.as_ref().map_or(0, Vec::len),
        rules: raw.rules.as_ref().map_or(0, Vec::len),
    }))
}

/// Remove `name`'s tracked contribution from `raw` — the inverse of
/// [`apply_subscription`], run by `DELETE /api/subscriptions/{name}`.
/// Only entries the subscription actually applied are dropped; local
/// proxies, groups, and rules it never declared stay (issue #640). The
/// `subscriptions` entry itself is retained for the caller to remove.
pub fn remove_subscription_contribution(raw: &mut RawConfig, name: &str) {
    let _ = try_remove_subscription_contribution(raw, name);
}

pub fn try_remove_subscription_contribution(
    raw: &mut RawConfig,
    name: &str,
) -> Result<(), &'static str> {
    replace_rules(raw, name, Vec::new())?;
    let Some(sub) = raw
        .subscriptions
        .as_ref()
        .and_then(|subs| subs.iter().find(|s| s.name == name))
    else {
        return Ok(());
    };
    let prev_proxies: HashSet<String> = sub.applied_proxies.iter().cloned().collect();
    let prev_groups: HashSet<String> = sub.applied_groups.iter().cloned().collect();

    if let Some(proxies) = raw.proxies.as_mut() {
        proxies.retain(|p| !proxy_entry_name(p).is_some_and(|n| prev_proxies.contains(n)));
    }
    if let Some(groups) = raw.proxy_groups.as_mut() {
        groups.retain(|g| !prev_groups.contains(&g.name));
    }

    // Clear the entry's tracking too: the sole caller deletes the entry
    // next, but a future caller that keeps it must not let stale sets
    // claim same-named local entries on the next apply.
    if let Some(sub) = raw
        .subscriptions
        .as_mut()
        .and_then(|subs| subs.iter_mut().find(|s| s.name == name))
    {
        sub.applied_proxies.clear();
        sub.applied_groups.clear();
        sub.applied_rules.clear();
    }
    Ok(())
}

/// Reconcile `applied-*` claims against physical presence after a
/// non-subscription edit of the sections (`PUT /configs`, rule/group
/// CRUD). Claims must never outlive the entries they name — a stale
/// claim would otherwise let a later apply/`DELETE` eat a user-owned
/// entry re-created under the same name (issue #640 review). Rules are
/// clamped as a multiset: each subscription keeps at most as many
/// claims on a string as physical copies remain.
///
/// `prior_rules` is the rules list as it was BEFORE the edit. Count-based
/// clamping alone cannot distinguish identical strings (issue #1062
/// review): with a feed copy and an operator copy of one rule string
/// coexisting, deleting either occurrence leaves the same post-edit
/// document, but only the deletion of the *feed* copy would strand the
/// operator's own rule under feed leniency/bookkeeping. Provenance of
/// the survivors is indistinguishable, so the claims are invalidated
/// outright — strict, never lenient — whenever BOTH:
///
/// - unclaimed copies of the string existed pre-edit (`claims < prior`)
///   — pure feed-owned duplicates are unambiguous and keep their claims,
///   since every survivor is genuinely feed-contributed, and
/// - the edit reduced the string's physical count (`post < prior`) —
///   additions and count-preserving rewrites keep the ownership counts
///   fungible-consistent, and leniency can never activate while
///   physical copies outnumber claims.
///
/// The cost of invalidation is deliberately fail-closed: a genuinely
/// feed-owned survivor loses its leniency and its subtraction tracking
/// (it is adopted as local content) rather than an operator-authored
/// copy ever inheriting feed leniency.
pub fn reconcile_contribution_claims(raw: &mut RawConfig, prior_rules: &[String]) {
    let Some(subs) = raw.subscriptions.as_mut() else {
        return;
    };
    if subs.is_empty() {
        return;
    }
    let present_proxies: HashSet<String> = raw
        .proxies
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| proxy_entry_name(p).map(str::to_string))
        .collect();
    let present_groups: HashSet<&str> = raw
        .proxy_groups
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|g| g.name.as_str())
        .collect();
    let rules = raw.rules.as_deref().unwrap_or_default();
    let changed = rules != prior_rules;
    // A tail append leaves every old offset intact. Only carry forward
    // disjoint placements verified against the old bytes. A new local
    // rule must never make a stale or out-of-range claim look valid.
    let preserved = if changed && rules.starts_with(prior_rules) {
        recorded_placements(prior_rules, subs, &mut vec![false; prior_rules.len()])
            .ok()
            .map(|placements| (rule_revision(rules), placements))
    } else {
        None
    };
    let mut available_rules: HashMap<&str, usize> = HashMap::new();
    for r in rules {
        *available_rules.entry(r.as_str()).or_default() += 1;
    }
    // Conservative invalidation (see the doc comment): claims are
    // pre-edit state — the edit sections never rewrite `applied_rules` —
    // and the aggregate across subscriptions is what leniency arithmetic
    // compares against physical copies.
    let mut prior_physical: HashMap<&str, usize> = HashMap::new();
    for r in prior_rules {
        *prior_physical.entry(r.as_str()).or_default() += 1;
    }
    let mut aggregate_claims: HashMap<&str, usize> = HashMap::new();
    for s in subs.iter() {
        for r in &s.applied_rules {
            *aggregate_claims.entry(r.as_str()).or_default() += 1;
        }
    }
    // Owned strings: the claim keys borrow the subscription entries the
    // mutation loop below rewrites.
    let mut invalidated: HashSet<String> = HashSet::new();
    for (rule, claimed) in &aggregate_claims {
        let prior = prior_physical.get(rule).copied().unwrap_or(0);
        let post = available_rules.get(rule).copied().unwrap_or(0);
        if *claimed < prior && post < prior {
            invalidated.insert((*rule).to_string());
        }
    }
    for (index, s) in subs.iter_mut().enumerate() {
        s.applied_proxies.retain(|n| present_proxies.contains(n));
        s.applied_groups
            .retain(|n| present_groups.contains(n.as_str()));
        s.applied_rules.retain(|r| {
            if invalidated.contains(r.as_str()) {
                return false;
            }
            match available_rules.get_mut(r.as_str()) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    true
                }
                _ => false,
            }
        });
        if !changed {
            continue;
        }
        s.extra.remove(RULE_PLACEMENT);
        let Some((revision, placements)) = &preserved else {
            continue;
        };
        if let Some(range) = &placements[index] {
            if range.len() == s.applied_rules.len() {
                set_placement(s, revision, range.start);
            }
        }
    }
}

/// Fetch a Clash YAML subscription and extract proxies, groups, and rules.
/// `strict` (issue #533) turns payload shape defects — a `proxy-groups`
/// section that fails to deserialize, a `proxies` entry that isn't a
/// mapping — into [`PayloadDefect`] errors instead of warn-and-skip, so a
/// garbled subscription cannot silently empty every group under
/// `strict: true`. Those defects are *remote-payload* class: the caller
/// degrades — stamps `last_updated`, retains the previously applied
/// contribution, retries at `interval` — rather than aborting boot or a
/// config commit over third-party bytes. `download_proxy` routes the
/// fetch through a resolved proxy/group — the subscription's `proxy:`
/// field, resolved by the caller against the live route map (issue #625).
pub async fn fetch_subscription(
    url: &str,
    strict: bool,
    download_proxy: Option<&Arc<dyn meowz_common::Proxy>>,
) -> Result<SubscriptionData, anyhow::Error> {
    let bytes = crate::internal_http::fetch(url, download_proxy, &[]).await?;
    let text = String::from_utf8(bytes)
        .map_err(|e| PayloadDefect(anyhow::anyhow!("subscription body is not UTF-8: {e}")))?;
    parse_subscription_yaml(&text, strict)
        .map_err(PayloadDefect)
        .map_err(Into::into)
}

/// Marks a subscription *payload* defect (UTF-8/YAML/shape, incl. strict
/// mode) as opposed to a transport failure — re-fetching the same URL
/// reproduces the same error, so periodic refreshers stamp `last_updated`
/// and honor `interval` instead of retrying every pass (issue #533 review).
/// The payload is remote-origin content: `strict` keeps it parseable-or-
/// rejected inside this function, but the *consequence* belongs to the
/// caller — degrade and retry at the configured cadence, never a
/// daemon-wide kill switch on bytes the operator cannot edit.
/// Reachable via `err.downcast_ref::<PayloadDefect>()` on the
/// `anyhow::Error` [`fetch_subscription`] returns.
#[derive(Debug)]
pub struct PayloadDefect(pub anyhow::Error);

impl std::fmt::Display for PayloadDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for PayloadDefect {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// Parse a Clash YAML string and extract proxies, proxy-groups, and rules.
pub fn parse_subscription_yaml(
    text: &str,
    strict: bool,
) -> Result<SubscriptionData, anyhow::Error> {
    // `<<: *anchor` merge keys expand under `MergeKeyPolicy::Merge` (the
    // shared ingest-options default) so subscriptions that share anchor
    // blocks (rule-anchor patterns, common in upstream mihomo configs)
    // parse.
    let root: Value =
        crate::parse_yaml_value(text).map_err(|e| anyhow::anyhow!("YAML parse error: {e}"))?;
    let Value::Object(mut mapping) = root else {
        return Err(anyhow::anyhow!("subscription root is not a mapping"));
    };

    // Extract proxies
    let proxies_val = mapping.remove("proxies").ok_or_else(|| {
        let keys: Vec<String> = mapping.keys().cloned().collect();
        anyhow::anyhow!("subscription missing 'proxies' key; found keys: {keys:?}")
    })?;
    let Value::Array(proxies_seq) = proxies_val else {
        return Err(anyhow::anyhow!("'proxies' is not a sequence"));
    };

    let mut proxies = Vec::with_capacity(proxies_seq.len());
    for (idx, proxy) in proxies_seq.into_iter().enumerate() {
        if let Value::Object(map) = proxy {
            let hm: HashMap<String, Value> = map.into_iter().collect();
            // Subscription content is remote-controlled and lands in the
            // trusted `proxies:` list, where an `ss` node's `plugin:` would
            // reach `Command::new` — drop external-SIP003 nodes here
            // (issue #513). No opt-in: a local plugin belongs in local
            // config.
            if crate::proxy_parser::node_selects_external_plugin(&hm) {
                let name = hm.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let plugin = hm.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
                tracing::warn!(
                    "subscription node '{name}': dropping external SIP003 plugin \
                     '{plugin}' (would spawn a local executable selected by \
                     remote content); declare the node in local config if \
                     intended"
                );
                continue;
            }
            if crate::proxy_parser::node_has_plugin_cert_path(&hm) {
                let name = hm.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                tracing::warn!(
                    "subscription node '{name}': dropping ss node with file-path \
                     plugin certificate/private-key (remote subscriptions may only \
                     supply inline PEM)"
                );
                continue;
            }
            // A proxy entry without a string `name` cannot be keyed,
            // tracked in `applied-proxies`, or removed on refresh/delete —
            // it would re-append on every apply and accumulate forever
            // (issue #640 review). Same shape-defect gating as below.
            if !hm.get("name").is_some_and(|v| v.as_str().is_some()) {
                if strict {
                    let kind = hm.get("type").and_then(|v| v.as_str()).unwrap_or("unknown");
                    return Err(anyhow::anyhow!(
                        "subscription 'proxies[{idx}]' (type={kind}) has no string 'name' (strict mode)"
                    ));
                }
                tracing::warn!("subscription 'proxies' entry has no string 'name'; skipping");
                continue;
            }
            proxies.push(hm);
        } else {
            // A non-mapping `proxies:` entry is a payload shape defect — it
            // cannot be interpreted as a node. Silent-skip under strict would
            // let a garbled subscription drop nodes unnoticed (issue #533).
            if strict {
                return Err(anyhow::anyhow!(
                    "subscription 'proxies[{idx}]' is not a mapping (strict mode)"
                ));
            }
            tracing::warn!("subscription 'proxies' entry is not a mapping; skipping");
        }
    }

    // Extract proxy-groups. Deserialize per entry so one malformed group
    // doesn't wipe the whole list: strict fails the subscription, lenient
    // warn-skips the entry — a whole-section `from_value` failure used to
    // silently yield `[]`, emptying every group on commit (issue #533).
    let mut proxy_groups: Vec<RawProxyGroup> = Vec::new();
    match mapping.get("proxy-groups") {
        None => {}
        Some(v) => {
            let Some(seq) = v.as_array() else {
                return Err(anyhow::anyhow!(
                    "subscription 'proxy-groups' is not a sequence"
                ));
            };
            for entry in seq {
                match serde_json::from_value::<RawProxyGroup>(entry.clone()) {
                    Ok(group) => proxy_groups.push(group),
                    Err(e) if strict => {
                        return Err(anyhow::anyhow!(
                            "subscription 'proxy-groups' entry failed to parse \
                             (strict mode): {e}"
                        ));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "subscription 'proxy-groups' entry failed to parse; \
                             skipping: {e}"
                        );
                    }
                }
            }
        }
    }

    // Extract rules — same shape-defect gating as proxies/groups: a
    // non-sequence `rules:` or a non-string entry is a payload defect, not a
    // transient condition (issue #533).
    let mut rules: Vec<String> = Vec::new();
    match mapping.get("rules") {
        None => {}
        Some(v) => {
            let Some(seq) = v.as_array() else {
                return Err(anyhow::anyhow!("subscription 'rules' is not a sequence"));
            };
            for entry in seq {
                match entry.as_str() {
                    Some(rule) => rules.push(rule.to_string()),
                    None if strict => {
                        return Err(anyhow::anyhow!(
                            "subscription 'rules' entry is not a string \
                             (strict mode): {entry:?}"
                        ));
                    }
                    None => {
                        tracing::warn!("subscription 'rules' entry is not a string; skipping");
                    }
                }
            }
        }
    }

    Ok(SubscriptionData {
        proxies,
        proxy_groups,
        rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::RawSubscription;
    use std::sync::Mutex;

    fn proxy_entry(name: &str) -> HashMap<String, Value> {
        HashMap::from([
            ("name".to_string(), Value::String(name.to_string())),
            ("type".to_string(), Value::String("http".to_string())),
        ])
    }

    fn group(name: &str) -> RawProxyGroup {
        serde_saphyr::from_str(&format!("name: {name}\ntype: select\n")).unwrap()
    }

    fn sub(name: &str) -> RawSubscription {
        RawSubscription {
            prepend_rules: None,
            name: name.to_string(),
            url: "http://x/sub".to_string(),
            interval: None,
            last_updated: None,
            proxy: None,
            applied_proxies: Vec::new(),
            applied_groups: Vec::new(),
            applied_rules: Vec::new(),
            extra: Default::default(),
        }
    }

    fn raw_with_sub(sub: RawSubscription) -> RawConfig {
        RawConfig {
            subscriptions: Some(vec![sub]),
            ..Default::default()
        }
    }

    fn proxy_names(raw: &RawConfig) -> Vec<String> {
        raw.proxies
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(|p| proxy_entry_name(p).map(str::to_string))
            .collect()
    }

    /// Issue #640: a proxies-only payload must not wipe the local helper
    /// proxy, groups, or rule table — the remote node joins alongside.
    #[test]
    fn apply_proxies_only_payload_keeps_local_sections() {
        let mut raw = raw_with_sub(sub("s"));
        raw.proxies = Some(vec![proxy_entry("selfhop")]);
        raw.proxy_groups = Some(vec![group("local-g")]);
        raw.rules = Some(vec!["DOMAIN,x.test,REJECT".into(), "MATCH,selfhop".into()]);

        let counts = apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: vec![proxy_entry("node-1")],
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();

        assert_eq!(proxy_names(&raw), vec!["selfhop", "node-1"]);
        assert_eq!(raw.proxy_groups.as_deref().unwrap()[0].name, "local-g");
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN,x.test,REJECT".to_string(),
                "MATCH,selfhop".to_string()
            ]
        );
        assert_eq!(counts.proxies, 2);
        assert_eq!(counts.proxy_groups, 1);
        assert_eq!(counts.rules, 2);

        let s = &raw.subscriptions.as_ref().unwrap()[0];
        assert_eq!(s.applied_proxies, vec!["node-1".to_string()]);
        assert!(s.applied_groups.is_empty());
        assert!(s.applied_rules.is_empty());
    }

    /// A refresh replaces only the subscription's own contribution:
    /// remote nodes that vanished are dropped, fresh ones join, local
    /// entries are untouched — and a remote name shadowing a local entry
    /// wins.
    #[test]
    fn apply_replaces_only_tracked_contribution() {
        let mut raw = raw_with_sub(sub("s"));
        raw.proxies = Some(vec![proxy_entry("selfhop")]);
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: vec![proxy_entry("node-1")],
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(proxy_names(&raw), vec!["selfhop", "node-1"]);

        // Refresh: remote dropped node-1, ships node-2 instead.
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: vec![proxy_entry("node-2")],
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            proxy_names(&raw),
            vec!["selfhop", "node-2"],
            "the stale remote node must be removed via the tracked set"
        );
        assert_eq!(
            raw.subscriptions.as_ref().unwrap()[0].applied_proxies,
            vec!["node-2".to_string()]
        );
    }

    /// Remote rules prepend ahead of the kept local table so the
    /// subscription's routing still works next to a local `MATCH,` tail;
    /// a later payload without rules vacates the remote contribution
    /// while leaving the local table intact.
    #[test]
    fn apply_prepends_remote_rules_then_vacates() {
        let mut raw = raw_with_sub(sub("s"));
        raw.rules = Some(vec!["MATCH,selfhop".into()]);

        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["DOMAIN,sub.example,node-1".into(), "MATCH,node-1".into()],
            },
        )
        .unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN,sub.example,node-1".to_string(),
                "MATCH,node-1".to_string(),
                "MATCH,selfhop".to_string(),
            ]
        );

        // Next payload ships no rules: the remote table vacates, the
        // local rule survives.
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["MATCH,selfhop".to_string()]
        );
        assert!(raw.subscriptions.as_ref().unwrap()[0]
            .applied_rules
            .is_empty());
    }

    /// A local rule string identical to a remote one keeps ONE copy: the
    /// multiset subtraction removes only the subscription's contribution,
    /// not the user's own.
    #[test]
    fn apply_rules_multiset_subtraction_keeps_user_duplicate() {
        let mut raw = raw_with_sub(sub("s"));
        raw.rules = Some(vec!["MATCH,DIRECT".into()]);
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["MATCH,DIRECT".into()],
            },
        )
        .unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["MATCH,DIRECT".to_string(), "MATCH,DIRECT".to_string()]
        );

        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["MATCH,DIRECT".to_string()],
            "the user's own duplicate must survive the contribution removal"
        );
    }

    /// Two subscriptions share the config: a refresh claiming a name the
    /// sibling contributed transfers ownership, so deleting the sibling
    /// does not remove the now-shared node.
    #[test]
    fn apply_transfers_ownership_of_sibling_names() {
        let mut raw = raw_with_sub(sub("a"));
        raw.subscriptions.as_mut().unwrap().push(sub("b"));
        apply_subscription(
            &mut raw,
            "a",
            SubscriptionData {
                proxies: vec![proxy_entry("shared")],
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();
        apply_subscription(
            &mut raw,
            "b",
            SubscriptionData {
                proxies: vec![proxy_entry("shared"), proxy_entry("b-only")],
                proxy_groups: Vec::new(),
                rules: Vec::new(),
            },
        )
        .unwrap();

        let subs = raw.subscriptions.as_ref().unwrap();
        assert!(
            subs.iter()
                .find(|s| s.name == "a")
                .unwrap()
                .applied_proxies
                .is_empty(),
            "b's claim must release the name from a's applied set"
        );
        let mut b_applied = subs
            .iter()
            .find(|s| s.name == "b")
            .unwrap()
            .applied_proxies
            .clone();
        b_applied.sort();
        assert_eq!(b_applied, vec!["b-only".to_string(), "shared".to_string()]);
        assert_eq!(proxy_names(&raw), vec!["shared", "b-only"]);

        remove_subscription_contribution(&mut raw, "a");
        assert_eq!(proxy_names(&raw), vec!["shared", "b-only"]);
        remove_subscription_contribution(&mut raw, "b");
        assert!(proxy_names(&raw).is_empty());
    }

    /// Two subscriptions shipping the same rule string both track their
    /// own copy — rule strings are a multiset, so ownership stays shared
    /// (no transfer): each delete removes exactly one copy.
    #[test]
    fn shared_rule_string_stays_tracked_by_both_subs() {
        let mut raw = raw_with_sub(sub("a"));
        raw.subscriptions.as_mut().unwrap().push(sub("b"));
        let payload = || SubscriptionData {
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            rules: vec!["DOMAIN,x.test,REJECT".into()],
        };
        apply_subscription(&mut raw, "a", payload()).unwrap();
        apply_subscription(&mut raw, "b", payload()).unwrap();

        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN,x.test,REJECT".to_string(),
                "DOMAIN,x.test,REJECT".to_string()
            ]
        );
        for name in ["a", "b"] {
            let s = raw
                .subscriptions
                .as_ref()
                .unwrap()
                .iter()
                .find(|s| s.name == name)
                .unwrap();
            assert_eq!(
                s.applied_rules,
                vec!["DOMAIN,x.test,REJECT".to_string()],
                "{name} must keep tracking its own copy — a transfer would \
                 leak the sibling's string on delete"
            );
        }

        remove_subscription_contribution(&mut raw, "a");
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["DOMAIN,x.test,REJECT".to_string()]
        );
        remove_subscription_contribution(&mut raw, "b");
        assert!(raw.rules.as_deref().unwrap_or_default().is_empty());
    }

    #[test]
    fn withdrawal_keeps_sibling_precedence_after_reload() {
        let exact = "DOMAIN,x.test,REJECT";
        let broad = "DOMAIN-SUFFIX,test,DIRECT";
        let local = "MATCH,REJECT";
        for refresh in [false, true] {
            let mut raw = raw_with_sub(sub("a"));
            raw.subscriptions.as_mut().unwrap().push(sub("b"));
            raw.rules = Some(vec![local.into()]);
            let data = |rules: &[&str]| SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
            };
            apply_subscription(&mut raw, "a", data(&[exact])).unwrap();
            apply_subscription(&mut raw, "b", data(&[exact, broad])).unwrap();
            let bytes = serde_saphyr::to_string(&raw).unwrap();
            let mut reloaded: RawConfig = serde_saphyr::from_str(&bytes).unwrap();
            if refresh {
                try_apply_subscription(&mut reloaded, "a", data(&[]))
                    .unwrap()
                    .unwrap();
            } else {
                try_remove_subscription_contribution(&mut reloaded, "a").unwrap();
            }
            assert_eq!(reloaded.rules.unwrap(), [exact, broad, local]);
        }
    }

    #[test]
    fn tail_append_preserves_recorded_ownership_but_reorder_does_not_guess() {
        let shared = "DOMAIN,shared.test,DIRECT";
        let unique = "DOMAIN,only-c.test,REJECT";
        let local = "MATCH,REJECT";
        let mut raw = raw_with_sub(sub("a"));
        raw.subscriptions
            .as_mut()
            .unwrap()
            .extend([sub("b"), sub("c")]);
        for (name, rule) in [("a", shared), ("b", shared), ("c", unique)] {
            try_apply_subscription(
                &mut raw,
                name,
                SubscriptionData {
                    proxies: Vec::new(),
                    proxy_groups: Vec::new(),
                    rules: vec![rule.into()],
                },
            )
            .unwrap()
            .unwrap();
        }
        let prior = raw.rules.clone().unwrap();
        assert_eq!(prior, [unique, shared, shared]);

        let mut reordered = raw.clone();
        reordered.rules.as_mut().unwrap().swap(0, 2);
        reconcile_contribution_claims(&mut reordered, &prior);
        let before = reordered.rules.clone();
        assert!(try_remove_subscription_contribution(&mut reordered, "c").is_err());
        assert_eq!(reordered.rules, before);

        raw.rules.as_mut().unwrap().push(local.into());
        reconcile_contribution_claims(&mut raw, &prior);
        let bytes = serde_saphyr::to_string(&raw).unwrap();
        let mut restored: RawConfig = serde_saphyr::from_str(&bytes).unwrap();
        try_remove_subscription_contribution(&mut restored, "c").unwrap();
        assert_eq!(
            restored.rules.as_ref().unwrap().as_slice(),
            [shared, shared, local]
        );
        try_remove_subscription_contribution(&mut restored, "a").unwrap();
        assert_eq!(restored.rules.as_ref().unwrap().as_slice(), [shared, local]);
        try_remove_subscription_contribution(&mut restored, "b").unwrap();
        assert_eq!(restored.rules.unwrap(), [local]);
    }

    #[test]
    fn ambiguous_legacy_occurrences_are_left_intact() {
        let mut raw = raw_with_sub(sub("a"));
        raw.rules = Some(vec![
            "DOMAIN,x.test,REJECT".into(),
            "DOMAIN-SUFFIX,test,DIRECT".into(),
            "DOMAIN,x.test,REJECT".into(),
        ]);
        raw.subscriptions.as_mut().unwrap()[0].applied_rules = vec!["DOMAIN,x.test,REJECT".into()];
        let before = serde_saphyr::to_string(&raw).unwrap();
        assert!(try_remove_subscription_contribution(&mut raw, "a").is_err());
        assert_eq!(serde_saphyr::to_string(&raw).unwrap(), before);
    }

    /// `proxies:` entries without a string `name` cannot be tracked or
    /// removed — the parser must drop them instead of letting them
    /// accumulate on every apply.
    #[test]
    fn parse_drops_nameless_proxy_entries() {
        let yaml = "proxies:\n  - {type: http, server: 127.0.0.1, port: 1}\n  - {name: ok, type: http, server: 127.0.0.1, port: 2}\n  - {name: 123, type: http, server: 127.0.0.1, port: 3}\n";
        let data = parse_subscription_yaml(yaml, false).expect("lenient");
        let names: Vec<&str> = data
            .proxies
            .iter()
            .filter_map(|p| p.get("name").and_then(|v| v.as_str()))
            .collect();
        assert_eq!(names, vec!["ok"]);

        assert!(
            parse_subscription_yaml(yaml, true).is_err(),
            "strict must hard-error on a nameless proxies entry"
        );
    }

    /// `reconcile_contribution_claims` clamps `applied-*` to physical
    /// presence after a non-subscription edit — claims must not outlive
    /// the entries they name or a later apply/`DELETE` would eat a
    /// user-owned entry re-created under the same name.
    #[test]
    fn reconcile_clamps_claims_to_physical_presence() {
        let mut raw = raw_with_sub(sub("s"));
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: vec![proxy_entry("n1")],
                proxy_groups: vec![RawProxyGroup {
                    name: "g1".into(),
                    group_type: "select".into(),
                    proxies: Some(vec!["n1".into()]),
                    ..Default::default()
                }],
                rules: vec!["R1".into(), "R1".into()],
            },
        )
        .unwrap();
        raw.proxies.as_mut().unwrap().push(proxy_entry("local"));
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["R1".to_string(), "R1".to_string()]
        );

        // An admin deletes the group and one `R1` copy — the claim must
        // shrink to what physically remains. Both copies are feed-owned
        // here, so the survivor's provenance is unambiguous and the
        // claim survives clamped rather than invalidated.
        let prior = raw.rules.clone().unwrap();
        raw.proxy_groups.as_mut().unwrap().clear();
        raw.rules.as_mut().unwrap().remove(0);
        reconcile_contribution_claims(&mut raw, &prior);

        let s = &raw.subscriptions.as_ref().unwrap()[0];
        assert!(s.applied_groups.is_empty());
        assert_eq!(
            s.applied_rules,
            vec!["R1".to_string()],
            "1 copy remains → the claim keeps 1"
        );
        assert_eq!(s.applied_proxies, vec!["n1".to_string()]);

        // Deleting the remaining copy releases the claim entirely.
        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().clear();
        raw.proxies.as_mut().unwrap().clear();
        reconcile_contribution_claims(&mut raw, &prior);
        let s = &raw.subscriptions.as_ref().unwrap()[0];
        assert!(s.applied_rules.is_empty());
        assert!(s.applied_proxies.is_empty());
    }

    /// Issue #1062 review: count-based reconciliation cannot tell a
    /// feed-contributed copy of a string apart from an identical
    /// operator-authored one. When unclaimed copies existed before the
    /// edit, deleting an occurrence leaves survivors of indistinguishable
    /// provenance — the operator's copy would inherit feed leniency
    /// (and the feed's subtraction tracking) if the claim survived.
    /// The claims on that string must be invalidated outright instead.
    #[test]
    fn reconcile_invalidates_claims_when_mixed_copies_shrink() {
        let mut raw = raw_with_sub(sub("s"));
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["R1".into()],
            },
        )
        .unwrap();
        // The operator duplicates the feed rule verbatim: one claim,
        // two physical copies — mixed provenance.
        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().push("R1".into());
        // The append itself reduces nothing: the claim survives.
        reconcile_contribution_claims(&mut raw, &prior);
        assert_eq!(
            raw.subscriptions.as_ref().unwrap()[0].applied_rules,
            vec!["R1".to_string()],
            "appending a copy never activates leniency — the claim clamps on"
        );

        // Delete ONE occurrence — indistinguishable whether the feed's
        // or the operator's copy went away. The survivor must not
        // inherit the feed claim: invalidate, never transfer.
        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().remove(0);
        reconcile_contribution_claims(&mut raw, &prior);
        assert!(
            raw.subscriptions.as_ref().unwrap()[0]
                .applied_rules
                .is_empty(),
            "the ambiguous survivor must be adopted as local content"
        );
        // The string itself is still in the ruleset — only the claim
        // was released, so a later subscription DELETE cannot eat what
        // may be the operator's own copy.
        assert_eq!(raw.rules.as_deref().unwrap(), &["R1".to_string()]);
    }

    /// The invalidation is precise, not blanket: claims on strings the
    /// edit never touched survive, and a pure feed-owned duplicate keeps
    /// its claim on the survivor of a deletion — provenance there is
    /// certain (every copy is feed-contributed), so leniency and
    /// subtraction tracking both stay correct.
    #[test]
    fn reconcile_keeps_claims_with_certain_provenance() {
        let mut raw = raw_with_sub(sub("s"));
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["FEEDONLY".into(), "FEEDONLY".into(), "SINGLE".into()],
            },
        )
        .unwrap();
        // An edit that only touches an unrelated string: both claims
        // survive — the unedited-duplicates leniency regression guard.
        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().push("LOCAL".into());
        reconcile_contribution_claims(&mut raw, &prior);
        assert_eq!(
            raw.subscriptions.as_ref().unwrap()[0].applied_rules,
            vec![
                "FEEDONLY".to_string(),
                "FEEDONLY".to_string(),
                "SINGLE".to_string()
            ],
            "untouched strings keep their claims"
        );

        // Delete one copy of the pure feed-owned duplicate: the survivor
        // is certainly feed-contributed, so the claim clamps to it.
        let prior = raw.rules.clone().unwrap();
        let pos = raw
            .rules
            .as_ref()
            .unwrap()
            .iter()
            .position(|r| r == "FEEDONLY")
            .unwrap();
        raw.rules.as_mut().unwrap().remove(pos);
        reconcile_contribution_claims(&mut raw, &prior);
        assert_eq!(
            raw.subscriptions.as_ref().unwrap()[0].applied_rules,
            vec!["FEEDONLY".to_string(), "SINGLE".to_string()],
            "a pure feed duplicate's survivor keeps exactly one claim"
        );
    }

    /// `DELETE` drops only the tracked contribution — a subscription that
    /// never applied (legacy config) removes nothing.
    #[test]
    fn remove_contribution_is_surgical() {
        let mut raw = raw_with_sub(sub("s"));
        raw.proxies = Some(vec![proxy_entry("selfhop")]);
        raw.rules = Some(vec!["MATCH,selfhop".into()]);
        apply_subscription(
            &mut raw,
            "s",
            SubscriptionData {
                proxies: vec![proxy_entry("node-1")],
                proxy_groups: vec![group("g")],
                rules: vec!["MATCH,g".into()],
            },
        )
        .unwrap();

        remove_subscription_contribution(&mut raw, "s");
        assert_eq!(proxy_names(&raw), vec!["selfhop"]);
        assert!(raw.proxy_groups.as_deref().unwrap_or_default().is_empty());
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &["MATCH,selfhop".to_string()]
        );

        // Legacy entry (empty applied sets) — removal keeps everything.
        let mut raw = raw_with_sub(sub("legacy"));
        raw.proxies = Some(vec![proxy_entry("stale-remote")]);
        remove_subscription_contribution(&mut raw, "legacy");
        assert_eq!(proxy_names(&raw), vec!["stale-remote"]);
    }

    /// `Proxy` that records each `dial_tcp` target and dials the real
    /// destination — proves a subscription fetch transits the caller's
    /// resolved hop instead of going direct (issue #625). Mirrors the
    /// provider-side harness in `proxy_provider::tests`.
    struct PassthroughProxy {
        seen: Mutex<Vec<(String, u16)>>,
        health: meowz_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meowz_common::ProxyAdapter for PassthroughProxy {
        fn name(&self) -> &str {
            "front"
        }
        fn adapter_type(&self) -> meowz_common::AdapterType {
            meowz_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            m: &meowz_common::Metadata,
        ) -> meowz_common::Result<Box<dyn meowz_common::ProxyConn>> {
            self.seen
                .lock()
                .unwrap()
                .push((m.host.to_string(), m.dst_port));
            let stream = tokio::net::TcpStream::connect((m.host.as_str(), m.dst_port))
                .await
                .map_err(meowz_common::MeowZError::Io)?;
            Ok(Box::new(stream))
        }
        async fn dial_udp(
            &self,
            _m: &meowz_common::Metadata,
        ) -> meowz_common::Result<Box<dyn meowz_common::ProxyPacketConn>> {
            unimplemented!("no udp")
        }
        fn health(&self) -> &meowz_common::ProxyHealth {
            &self.health
        }
    }

    impl meowz_common::Proxy for PassthroughProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<meowz_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Serves `body` once per connection on a loop, returning the URL.
    async fn spawn_payload_server(body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut sink = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes()).await;
            }
        });
        format!("http://{addr}/sub.yaml")
    }

    /// A subscription `proxy:` must carry the fetch through the resolved
    /// hop — a regression to a direct fetch leaves `seen` empty.
    #[tokio::test]
    async fn fetch_subscription_through_download_proxy() {
        let body = "proxies:\n  - {name: n1, type: direct}\n";
        let url = spawn_payload_server(body).await;
        let proxy = Arc::new(PassthroughProxy {
            seen: Mutex::new(Vec::new()),
            health: meowz_common::ProxyHealth::new(),
        });
        let dyn_proxy = Arc::clone(&proxy) as Arc<dyn meowz_common::Proxy>;
        let data = fetch_subscription(&url, false, Some(&dyn_proxy))
            .await
            .unwrap();
        assert_eq!(data.proxies.len(), 1);
        assert!(
            proxy
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|(host, _)| host == "127.0.0.1"),
            "the subscription fetch must reach the named hop"
        );
    }

    /// The direct path (`proxy:` absent/DIRECT resolves to `None`) still
    /// works and parses the payload.
    #[tokio::test]
    async fn fetch_subscription_direct() {
        let url = spawn_payload_server("proxies:\n  - {name: n1, type: direct}\n").await;
        let data = fetch_subscription(&url, false, None).await.unwrap();
        assert_eq!(data.proxies[0].get("name").unwrap(), "n1");
    }
    #[test]
    fn subscription_prepend_rules_false_preserves_local_guards_ahead_of_remote_and_local_match_behind(
    ) {
        let mut s = sub("primary");
        s.prepend_rules = Some(false);
        let mut raw = raw_with_sub(s);
        raw.rules = Some(vec![
            "DOMAIN-SUFFIX,home.arpa,DIRECT".into(),
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".into(),
            "MATCH,DIRECT".into(),
        ]);

        let fetched = parse_subscription_yaml(
            r#"
proxies:
  - { name: edge-1, type: direct }
proxy-groups:
  - { name: Proxy, type: select, proxies: [edge-1] }
rules:
  - DOMAIN-SUFFIX,example.test,Proxy
  - MATCH,Proxy
"#,
            false,
        )
        .unwrap();
        apply_subscription(&mut raw, "primary", fetched).unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN-SUFFIX,home.arpa,DIRECT",
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                "DOMAIN-SUFFIX,example.test,Proxy",
                "MATCH,Proxy",
                "MATCH,DIRECT",
            ]
        );

        let refreshed = parse_subscription_yaml(
            r#"
proxies:
  - { name: edge-1, type: direct }
proxy-groups:
  - { name: Proxy, type: select, proxies: [edge-1] }
rules:
  - DOMAIN,api.example.test,Proxy
  - MATCH,Proxy
"#,
            false,
        )
        .unwrap();
        apply_subscription(&mut raw, "primary", refreshed).unwrap();
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN-SUFFIX,home.arpa,DIRECT",
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                "DOMAIN,api.example.test,Proxy",
                "MATCH,Proxy",
                "MATCH,DIRECT",
            ]
        );

        let lenient = crate::subscription_lenient_rule_indices(&raw, false);
        assert!(lenient.contains(&2));
        assert!(lenient.contains(&3));
        assert!(!lenient.contains(&0));
        assert!(!lenient.contains(&4));

        remove_subscription_contribution(&mut raw, "primary");
        assert_eq!(
            raw.rules.as_deref().unwrap(),
            &[
                "DOMAIN-SUFFIX,home.arpa,DIRECT",
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
                "MATCH,DIRECT",
            ]
        );

        let mut s1 = sub("s1");
        s1.prepend_rules = Some(false);
        let mut s2 = sub("s2");
        s2.prepend_rules = Some(false);
        let mut multi = crate::raw::RawConfig {
            subscriptions: Some(vec![s1, s2]),
            rules: Some(vec!["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into()]),
            ..Default::default()
        };
        apply_subscription(
            &mut multi,
            "s1",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec![
                    "DOMAIN,one.example.test,DIRECT".into(),
                    "MATCH,DIRECT".into(),
                ],
            },
        )
        .unwrap();
        apply_subscription(
            &mut multi,
            "s2",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["DOMAIN,two.example.test,DIRECT".into()],
            },
        )
        .unwrap();
        assert_eq!(
            multi.rules.as_deref().unwrap(),
            &[
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
                "DOMAIN,two.example.test,DIRECT",
                "DOMAIN,one.example.test,DIRECT",
                "MATCH,DIRECT",
            ]
        );

        let mut p_top = sub("p-top");
        p_top.prepend_rules = Some(true);
        let mut s_post1 = sub("s-post1");
        s_post1.prepend_rules = Some(false);
        let mut s_post2 = sub("s-post2");
        s_post2.prepend_rules = Some(false);
        let shared_lan = "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve";
        let mut mixed = crate::raw::RawConfig {
            subscriptions: Some(vec![p_top, s_post1, s_post2]),
            rules: Some(vec![
                shared_lan.into(),
                "DOMAIN-SUFFIX,home.arpa,DIRECT".into(),
                "MATCH,DIRECT".into(),
            ]),
            ..Default::default()
        };
        apply_subscription(
            &mut mixed,
            "p-top",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec![shared_lan.into(), "DOMAIN,top.example.test,DIRECT".into()],
            },
        )
        .unwrap();
        apply_subscription(
            &mut mixed,
            "s-post1",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec![shared_lan.into(), "DOMAIN,post1.example.test,DIRECT".into()],
            },
        )
        .unwrap();
        apply_subscription(
            &mut mixed,
            "s-post2",
            SubscriptionData {
                proxies: Vec::new(),
                proxy_groups: Vec::new(),
                rules: vec!["DOMAIN,post2.example.test,DIRECT".into()],
            },
        )
        .unwrap();
        assert_eq!(
            mixed.rules.as_deref().unwrap(),
            &[
                shared_lan,
                "DOMAIN,top.example.test,DIRECT",
                shared_lan,
                "DOMAIN-SUFFIX,home.arpa,DIRECT",
                "DOMAIN,post2.example.test,DIRECT",
                shared_lan,
                "DOMAIN,post1.example.test,DIRECT",
                "MATCH,DIRECT",
            ]
        );
        remove_subscription_contribution(&mut mixed, "s-post1");
        assert_eq!(
            mixed.rules.as_deref().unwrap(),
            &[
                shared_lan,
                "DOMAIN,top.example.test,DIRECT",
                shared_lan,
                "DOMAIN-SUFFIX,home.arpa,DIRECT",
                "DOMAIN,post2.example.test,DIRECT",
                "MATCH,DIRECT",
            ]
        );
    }

    #[test]
    fn strict_nameless_proxy_error_redacts_credentials() {
        let yaml = r#"
proxies:
  - type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: SUPER-SECRET-SS-PASSWORD
"#;
        let err = parse_subscription_yaml(yaml, true)
            .err()
            .expect("strict mode must reject nameless proxy")
            .to_string();
        assert!(err.contains("proxies[0]"), "{err}");
        assert!(
            !err.contains("SUPER-SECRET-SS-PASSWORD"),
            "error leaked raw password: {err}"
        );
    }
}
