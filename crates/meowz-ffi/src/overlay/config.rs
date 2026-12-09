//! The VPN takes an immutable validated configuration snapshot on start.
use super::DnsHijackPolicy;
use crate::tun_address_plan::{RawTunAddressPlan, TunAddressPlan};
use meowz_overlay_policy::{
    apps::AppFilter,
    membership::{MoonOrbit, MoonWorldId, NetworkId, NodeAddress, OrbitSource},
    routes::ManagedRoute,
    OverlayPolicy, Prefix,
};
use serde::Deserialize;
use std::{collections::BTreeSet, net::Ipv4Addr};

const MAX_ROUTES: usize = 128;
const MAX_MOONS: usize = 32;
const MAX_PACKAGES: usize = 4096;
const MAX_JSON: usize = 256 * 1024;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Mode {
    All,
    #[default]
    Allow,
    Exclude,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DnsMode {
    #[default]
    Off,
    Network,
    Custom,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMoon {
    world: String,
    seed: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    enabled: bool,
    tun_address_plan: Option<RawTunAddressPlan>,
    meow_forwarding: Option<bool>,
    dns_hijacking: DnsHijackPolicy,
    network: String,
    routes: Vec<String>,
    allow_default: bool,
    dns_mode: DnsMode,
    dns_servers: Vec<Ipv4Addr>,
    /// Active local LAN routes as observed by the Android VPN owner.
    local_cidrs: Vec<String>,
    app_mode: Mode,
    packages: BTreeSet<String>,
    clash_app_mode: Option<Mode>,
    clash_packages: BTreeSet<String>,
    moons: Vec<RawMoon>,
}

// This type is independent of Android, for host-side validation of the IPC
// input before the native TUN worker opens a UDP socket.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) struct Config {
    pub network: NetworkId,
    pub(crate) tun_address_plan: Option<TunAddressPlan>,
    pub policy: OverlayPolicy,
    pub use_managed: bool,
    pub allow_default: bool,
    pub dns_mode: DnsMode,
    pub dns_servers: Vec<Ipv4Addr>,
    pub(super) conflicts: Vec<Prefix>,
    pub filter: AppFilter,
    pub clash_filter: AppFilter,
    pub moons: Vec<MoonOrbit>,
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl Config {
    pub(crate) fn tun_addresses(&self) -> TunAddressPlan {
        self.tun_address_plan.unwrap_or_else(TunAddressPlan::legacy)
    }

    /// Controller-assigned on-link prefix and non-default advertised routes.
    /// Conflicting/reserved routes are skipped individually; the network can
    /// still be joined and its eligible routes continue to work.
    pub fn managed_policy(
        conflicts: &[Prefix],
        attached: Prefix,
        routes: &[ManagedRoute],
    ) -> OverlayPolicy {
        let mut accepted = Vec::new();
        for target in std::iter::once(attached).chain(routes.iter().map(|route| route.target)) {
            if !accepted.contains(&target) && OverlayPolicy::allows_prefix(target, conflicts) {
                accepted.push(target);
            }
        }
        OverlayPolicy::new(accepted, conflicts).unwrap_or_else(|_| OverlayPolicy::membership_only())
    }
}

pub(super) fn conflict_prefixes(
    local: &[String],
    tun: TunAddressPlan,
) -> Result<Vec<Prefix>, &'static str> {
    if local.len() > MAX_ROUTES {
        return Err("too many local routes");
    }
    let mut conflicts = vec![
        Prefix::new(tun.ipv4.network(), tun.ipv4.prefix_len()).expect("valid TUN prefix"),
        Prefix::new(Ipv4Addr::new(28, 0, 0, 0), 8).expect("valid fake-IP prefix"),
    ];
    for route in local {
        conflicts.push(prefix(route)?);
    }
    Ok(conflicts)
}

pub(super) fn prefix(raw: &str) -> Result<Prefix, &'static str> {
    let (ip, length) = raw.trim().split_once('/').ok_or("expected IPv4 CIDR")?;
    Prefix::new(
        ip.parse().map_err(|_| "invalid IPv4 address")?,
        length.parse().map_err(|_| "invalid prefix length")?,
    )
    .ok_or("prefix length must be 0 to 32")
}

#[cfg(test)]
pub(crate) fn hot_overlay_allowed(old: Option<&Config>, new: Option<&Config>) -> bool {
    old.is_none_or(hot_without_dns_override) && new.is_none_or(hot_without_dns_override)
}

#[cfg(test)]
fn hot_without_dns_override(config: &Config) -> bool {
    config.dns_mode == DnsMode::Off && config.clash_filter.permits_owner(&[])
}

#[cfg(test)]
pub(crate) fn parse(json: &[u8]) -> Result<Option<Config>, &'static str> {
    parse_session(json).map(|(overlay, _, _)| overlay)
}

pub(crate) fn parse_session(
    json: &[u8],
) -> Result<(Option<Config>, bool, DnsHijackPolicy), &'static str> {
    if json.len() > MAX_JSON {
        return Err("ZeroTier settings exceed the size limit");
    }
    if json.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err("invalid ZeroTier settings");
    }
    let raw: RawConfig = serde_json::from_slice(json).map_err(|_| "invalid ZeroTier settings")?;
    let meow = raw.meow_forwarding.unwrap_or(true);
    let dns = raw.dns_hijacking;
    parse_overlay(raw).map(|overlay| (overlay, meow, dns))
}

fn parse_overlay(mut raw: RawConfig) -> Result<Option<Config>, &'static str> {
    let tun_address_plan = raw
        .tun_address_plan
        .take()
        .map(TryInto::try_into)
        .transpose()?;
    if !raw.enabled {
        return Ok(None);
    }
    if raw.routes.len() > MAX_ROUTES
        || raw.local_cidrs.len() > MAX_ROUTES
        || raw.packages.len() > MAX_PACKAGES
        || raw.clash_packages.len() > MAX_PACKAGES
        || raw.moons.len() > MAX_MOONS
        || raw.dns_servers.len() > 2
    {
        return Err("too many ZeroTier settings entries");
    }
    let network = raw.network.parse().map_err(|_| "invalid network ID")?;
    let authorized = raw
        .routes
        .iter()
        .map(|s| prefix(s))
        .collect::<Result<_, _>>()?;
    let conflicts = conflict_prefixes(
        &raw.local_cidrs,
        tun_address_plan.unwrap_or_else(TunAddressPlan::legacy),
    )?;
    let use_managed = raw.routes.is_empty();
    let policy = if use_managed {
        OverlayPolicy::membership_only()
    } else {
        OverlayPolicy::new(authorized, &conflicts)
            .map_err(|_| "ZeroTier route is reserved, default, or overlaps a local route")?
    };
    if !raw.packages.iter().chain(&raw.clash_packages).all(|name| {
        !name.is_empty()
            && name.len() <= 255
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    }) {
        return Err("invalid package in VPN app rules");
    }
    let filter = match raw.app_mode {
        Mode::All => AppFilter::All,
        Mode::Allow => AppFilter::Allow(raw.packages),
        Mode::Exclude => AppFilter::Exclude(raw.packages),
    };
    let clash_filter = match raw.clash_app_mode {
        None | Some(Mode::All) => AppFilter::All,
        Some(Mode::Allow) => AppFilter::Allow(raw.clash_packages),
        Some(Mode::Exclude) => AppFilter::Exclude(raw.clash_packages),
    };
    let mut worlds = BTreeSet::new();
    let mut moons = Vec::with_capacity(raw.moons.len());
    for moon in raw.moons {
        let world =
            MoonWorldId::from_manual_input(&moon.world).map_err(|_| "invalid Moon world ID")?;
        if !worlds.insert(world) {
            return Err("duplicate Moon world ID");
        }
        let source = match moon.seed {
            Some(seed) => OrbitSource::Seed(
                seed.parse::<NodeAddress>()
                    .map_err(|_| "invalid Moon seed")?,
            ),
            None => OrbitSource::ImportedFile,
        };
        moons.push(MoonOrbit { world, source });
    }
    Ok(Some(Config {
        network,
        tun_address_plan,
        policy,
        use_managed,
        allow_default: raw.allow_default,
        dns_mode: raw.dns_mode,
        dns_servers: raw.dns_servers,
        conflicts,
        filter,
        clash_filter,
        moons,
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn hot_switch_retains_meow_unless_dns_or_clash_gate_changes() {
        let make = |extra: &str| {
            let input = format!(
                r#"{{"enabled":true,"network":"8056c2e21c000001","app_mode":"all"{extra}}}"#
            );
            parse(input.as_bytes()).unwrap().unwrap()
        };
        let split = make("");
        assert!(hot_overlay_allowed(None, Some(&split)));
        assert!(hot_overlay_allowed(Some(&split), None));
        let default_route = make(r#","allow_default":true"#);
        assert!(hot_overlay_allowed(None, Some(&default_route)));
        assert!(hot_overlay_allowed(Some(&default_route), None));
        for extra in [
            r#","dns_mode":"network""#,
            r#","clash_app_mode":"exclude","clash_packages":["example.app"]"#,
        ] {
            let config = make(extra);
            assert!(!hot_overlay_allowed(None, Some(&config)));
            assert!(!hot_overlay_allowed(Some(&config), None));
        }
    }

    #[test]
    fn meow_forwarding_rebuild_preference_does_not_require_an_overlay() {
        let (overlay, meow, dns) =
            parse_session(br#"{"enabled":false,"meow_forwarding":false}"#).unwrap();
        assert!(overlay.is_none());
        assert!(!meow);
        assert!(dns.0);
        assert!(parse_session(br#"{}"#).unwrap().1);
    }

    use super::*;
    use meowz_overlay_policy::Destination;
    use serde_json::json;

    #[test]
    fn address_plan_reserves_the_selected_subnet_not_the_old_default() {
        let plan = json!({
            "version": 1, "ipv4_address": "10.100.8.1", "ipv4_prefix": 24,
            "ipv4_dns": "10.100.8.2", "ipv6_address": "fd42::1", "ipv6_prefix": 126
        });
        let mut proposed = settings(&["172.19.0.0/30"], &[]);
        assert!(parse(&serde_json::to_vec(&proposed).unwrap()).is_err());
        proposed["tun_address_plan"] = plan;
        let accepted = parse(&serde_json::to_vec(&proposed).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(accepted.tun_addresses().ipv4.to_string(), "10.100.8.1/24");
        assert_eq!(accepted.tun_addresses().ipv4_dns.to_string(), "10.100.8.2");
        proposed["routes"] = json!(["10.100.8.128/25"]);
        assert!(parse(&serde_json::to_vec(&proposed).unwrap()).is_err());
        proposed["enabled"] = json!(false);
        proposed["tun_address_plan"]["version"] = json!(2);
        assert!(parse(&serde_json::to_vec(&proposed).unwrap()).is_err());
    }

    fn settings(routes: &[&str], local: &[&str]) -> serde_json::Value {
        json!({ "enabled": true, "network": "f123456789abcdef", "routes": routes,
            "local_cidrs": local, "app_mode": "allow", "packages": ["com.example.app"],
            "moons": [{"world": "abcdef1234", "seed": "acddedabcd"}] })
    }

    #[test]
    fn validates_enabled_policy_without_expanding_access() {
        assert!(parse(br#"{"enabled":false}"#).unwrap().is_none());
        let config = parse(settings(&["10.8.0.0/24"], &[]).to_string().as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(config.network.sdk_value(), 0xf123456789abcdef);
        assert_eq!(config.moons[0].sdk_args(), (0xabcdef1234, 0xacddedabcd));
        assert!(config.filter.permits_owner(&["com.example.app"]));
        assert!(!config
            .filter
            .permits_owner(&["com.example.app", "com.some.other"]));
        assert_eq!(
            config.policy.classify("10.8.0.7".parse().unwrap(), false),
            Destination::DropOverlayUnavailable
        );
        assert_eq!(
            config.policy.classify("1.1.1.1".parse().unwrap(), false),
            Destination::Clash
        );
    }

    #[test]
    fn decodes_the_two_app_policies_without_granting_crossover() {
        let mut input = settings(&["10.8.0.0/24"], &[]);
        input["clash_app_mode"] = json!("exclude");
        input["clash_packages"] = json!(["com.example.app"]);
        let config = parse(input.to_string().as_bytes()).unwrap().unwrap();
        assert!(config.filter.permits_owner(&["com.example.app"]));
        assert!(!config.clash_filter.permits_owner(&["com.example.app"]));
        assert!(!config
            .clash_filter
            .permits_owner(&["com.example.app", "other"]));
        assert!(!config.clash_filter.permits_owner(&[]));
        assert!(config.clash_filter.permits_owner(&["other"]));
        input["clash_packages"] = json!(["/invalid"]);
        assert!(parse(input.to_string().as_bytes()).is_err());
    }

    #[test]
    fn joins_by_id_and_adopts_only_safe_controller_routes() {
        let config = parse(settings(&[], &["192.168.1.0/24"]).to_string().as_bytes())
            .unwrap()
            .unwrap();
        assert!(config.use_managed);
        assert!(config.policy.prefixes().is_empty());
        let routes = ["0.0.0.0/0", "10.20.0.0/16", "192.168.1.0/24", "28.0.0.0/8"].map(|cidr| {
            ManagedRoute {
                target: prefix(cidr).unwrap(),
                via: None,
            }
        });
        let policy =
            Config::managed_policy(&config.conflicts, prefix("10.8.0.2/24").unwrap(), &routes);
        let actual: Vec<_> = policy.prefixes().iter().map(ToString::to_string).collect();
        assert_eq!(actual, ["10.8.0.0/24", "10.20.0.0/16"]);
        assert_eq!(
            policy.classify("10.20.0.2".parse().unwrap(), false),
            Destination::DropOverlayUnavailable
        );
        assert_eq!(
            policy.classify("1.1.1.1".parse().unwrap(), true),
            Destination::Clash
        );
    }

    #[test]
    fn rejects_collisions_and_default_routes_before_native_use() {
        for bad in [
            "0.0.0.0/0",
            "28.2.0.0/16",
            "172.19.0.1/32",
            "bad",
            "10.8.1.0/24",
        ] {
            assert!(
                parse(settings(&[bad], &["10.8.0.0/16"]).to_string().as_bytes()).is_err(),
                "{bad}"
            );
        }
        assert!(parse(br#"{"enabled":true}"#).is_err());
    }
}
