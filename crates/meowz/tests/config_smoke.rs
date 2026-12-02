// Smoke test: `load_config_from_str` parses a minimal realistic config without
// panicking and produces non-empty proxies, rules, and a configured listener.
//
// This guards the config-parser pipeline against regressions introduced by
// refactors before the full integration test suite runs.

const MINIMAL_YAML: &str = include_str!("fixtures/minimal.yaml");
const REALWORLD_YAML: &str = include_str!("fixtures/realworld_clash_meta.yaml");
const REALWORLD_VERBATIM_YAML: &str = include_str!("fixtures/realworld_clash_meta_verbatim.yaml");
// Same synthetic database as the fallback-GeoIP API tests. Keep a local
// copy so the app's tests can also run from a packaged source tree.
const COUNTRY_DB: &[u8] = include_bytes!("fixtures/synthetic-fallback-country.mmdb");

#[tokio::test]
async fn load_minimal_config_parses_without_error() {
    let config = meowz_config::load_config_from_str(MINIMAL_YAML)
        .await
        .expect("minimal.yaml must parse cleanly");

    // Proxies: the fixture declares one named proxy ("proxy-out") plus the
    // built-in adapters (DIRECT, REJECT, REJECT-DROP, COMPATIBLE, PASS,
    // PASS-RULE) wired by the parser.
    assert!(
        !config.proxies.is_empty(),
        "expected at least one proxy, got none"
    );
    assert!(
        config.proxies.contains_key("proxy-out"),
        "expected 'proxy-out' proxy to be parsed; keys: {:?}",
        config.proxies.keys().collect::<Vec<_>>()
    );
    // Built-ins must always be present.
    assert!(
        config.proxies.contains_key("DIRECT"),
        "built-in DIRECT proxy must exist"
    );

    // Rules: the fixture declares two rules (DOMAIN + MATCH).
    assert!(
        config.rules.len() >= 2,
        "expected at least 2 rules, got {}",
        config.rules.len()
    );

    // Listener: mixed-port: 7890 must be present.
    assert_eq!(
        config.listeners.mixed_port,
        Some(7890),
        "expected mixed-port 7890 from fixture"
    );
}

/// Real-world community Clash Meta config — exercises proxy-providers, many
/// selector groups with `include-all`/`filter`/`exclude-type`, a `url-test`
/// auto-group, fake-IP DNS, and the GEOIP/GEOSITE rule set. Guards against
/// parser regressions that would break a typical end-user config.
///
/// See the fixture header for the patches against the original.
#[tokio::test]
async fn load_realworld_config_parses_without_error() {
    use meowz_rules::mrs_parser::{write_geosite_mrs, GeositePayload};

    let root = tempfile::tempdir().unwrap();
    let country = root.path().join("Country.mmdb");
    let geosite = root.path().join("geosite.mrs");
    std::fs::write(&country, COUNTRY_DB).unwrap();
    let categories = [
        "github",
        "twitter",
        "youtube",
        "google",
        "telegram",
        "netflix",
        "bilibili",
        "bahamut",
        "spotify",
        "cn",
        "geolocation-!cn",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, category)| (category.to_owned(), vec![format!("site-{i}.example")]))
    .collect();
    std::fs::write(
        &geosite,
        write_geosite_mrs(&GeositePayload { categories }).unwrap(),
    )
    .unwrap();

    let mut raw = meowz_config::parse_raw_yaml(REALWORLD_YAML)
        .expect("realworld_clash_meta.yaml must deserialize");
    let geo = raw.geodata.get_or_insert_with(Default::default);
    geo.mmdb_path = Some(country.to_str().unwrap().to_owned());
    geo.geosite_path = Some(geosite.to_str().unwrap().to_owned());
    // Keep the DoH parse path while avoiding public DNS bootstrap in this
    // config build. No resolver queries are sent by the smoke test.
    raw.dns.as_mut().unwrap().nameserver = Some(vec![
        "https://127.0.0.1/dns-query".into(),
        "https://127.0.0.2/dns-query".into(),
    ]);
    let config = meowz_config::build_config(raw, Some(root.path()))
        .await
        .expect("realworld_clash_meta.yaml must parse cleanly");

    assert!(
        config.proxies.contains_key("直连"),
        "named direct proxy '直连' must be parsed"
    );
    for group in [
        "默认",
        "Google",
        "Telegram",
        "Twitter",
        "哔哩哔哩",
        "巴哈姆特",
        "YouTube",
        "NETFLIX",
        "Spotify",
        "Github",
        "国内",
        "其他",
        "香港",
        "台湾",
        "日本",
        "美国",
        "新加坡",
        "其它地区",
        "全部节点",
        "自动选择",
    ] {
        assert!(
            config.proxies.contains_key(group),
            "proxy-group '{group}' must be parsed; keys: {:?}",
            config.proxies.keys().collect::<Vec<_>>()
        );
    }

    // Mixed listener on 7890.
    assert_eq!(config.listeners.mixed_port, Some(7890));

    // All 18 rules parsed (11 GEOSITE + 6 GEOIP + 1 MATCH).
    assert_eq!(
        config.rules.len(),
        18,
        "expected 18 parsed rules, got {}",
        config.rules.len()
    );
    let geosite_rules: Vec<_> = config
        .rules
        .iter()
        .filter(|rule| rule.rule_type() == meowz_common::RuleType::GeoSite)
        .collect();
    assert_eq!(geosite_rules.len(), 11);
    assert!(geosite_rules.iter().all(|rule| !rule.never_matches()));
}

/// Verbatim community config — all three previously unsupported forms now parse:
///
///   1. `sniffer.sniff.HTTP.ports: [80, 8080-8880]` — port-range literal.
///   2. `exclude-type: direct` — scalar (vs. `[direct]`).
///   3. `default-nameserver: tls://...` — TLS IP-literal (no bootstrap loop).
///
/// This test only verifies YAML deserialization (no DNS bootstrap / network).
#[test]
fn load_realworld_verbatim_config_deserializes() {
    // `parse_raw_yaml` applies the merge-key policy the production ingest
    // path uses — the verbatim config exercises `<<:` anchors.
    let raw: meowz_config::raw::RawConfig = meowz_config::parse_raw_yaml(REALWORLD_VERBATIM_YAML)
        .expect("verbatim config should deserialize");

    // Issue #974: the `global-client-fingerprint: chrome` this fixture
    // carries is a typed key now — not an `extra` unknown-key.
    assert_eq!(raw.global_client_fingerprint.as_deref(), Some("chrome"));
    assert!(!raw.extra.contains_key("global-client-fingerprint"));

    assert!(raw.proxy_groups.is_some());
    let groups = raw.proxy_groups.as_ref().unwrap();
    let hk = groups.iter().find(|g| g.name == "香港").unwrap();
    assert_eq!(
        hk.exclude_type,
        Some(vec!["direct".to_string()]),
        "scalar exclude-type should deserialize as single-element vec"
    );

    let sniff = raw.sniffer.as_ref().unwrap().sniff.as_ref().unwrap();
    let http_ports = &sniff.get("HTTP").unwrap().ports;
    assert!(
        http_ports.as_ref().unwrap().contains(&8080),
        "port range should expand to include 8080"
    );
    assert!(
        http_ports.as_ref().unwrap().contains(&8880),
        "port range should expand to include 8880"
    );

    let dns = raw.dns.as_ref().unwrap();
    let default_ns = dns.default_nameserver.as_ref().unwrap();
    assert!(
        default_ns.iter().any(|s| s.starts_with("tls://")),
        "tls:// entries should survive deserialization"
    );
}
