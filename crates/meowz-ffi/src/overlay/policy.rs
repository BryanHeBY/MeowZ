use std::{collections::BTreeSet, net::Ipv4Addr};

use meowz_common::packet_epoch::PacketEpoch;
use meowz_overlay_policy::{apps::AppFilter, Destination, OverlayPolicy, Prefix};
use serde::Deserialize;

use super::config::{prefix, Config, Mode};
use crate::Status;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Patch {
    forwarding: Option<bool>,
    routes: Option<Vec<String>>,
    route_mode: Option<RouteMode>,
    app_mode: Option<Mode>,
    packages: Option<BTreeSet<String>>,
    allow_fallback: Option<bool>,
    meow_forwarding: Option<bool>,
    clash_app_mode: Option<Mode>,
    clash_packages: Option<BTreeSet<String>>,
    allow_direct: Option<bool>,
    allow_system_dns: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RouteMode {
    Managed,
    Explicit,
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(super) struct Policy {
    pub revision: u64,
    pub epoch: u64,
    pub network_generation: u64,
    pub applied_network_generation: u64,
    pub forwarding: bool,
    pub attached: bool,
    pub filter: AppFilter,
    pub proxy_filter: AppFilter,
    pub proxy_enabled: bool,
    pub direct_enabled: bool,
    system_dns_enabled: bool,
    pub proxy_epoch: PacketEpoch,
    pub conflicts: Vec<Prefix>,
    pub use_managed: bool,
    pub routes: OverlayPolicy,
    pub managed: OverlayPolicy,
    protected: Vec<Prefix>,
    requested: Vec<Prefix>,
    protected_overflow: bool,
    allow_fallback: bool,
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
impl Policy {
    pub fn new(config: &Config) -> Self {
        let routes = config.policy.prefixes().to_vec();
        Self {
            revision: 1,
            epoch: 1,
            network_generation: 0,
            applied_network_generation: 0,
            forwarding: true,
            attached: false,
            filter: config.filter.clone(),
            proxy_filter: config.clash_filter.clone(),
            proxy_enabled: true,
            direct_enabled: false,
            system_dns_enabled: false,
            proxy_epoch: PacketEpoch::default(),
            conflicts: config.conflicts.clone(),
            use_managed: config.use_managed,
            routes: OverlayPolicy::new(routes.clone(), &config.conflicts)
                .unwrap_or_else(|_| OverlayPolicy::membership_only()),
            managed: OverlayPolicy::membership_only(),
            protected: routes.clone(),
            requested: routes,
            protected_overflow: false,
            allow_fallback: false,
        }
    }

    pub fn update(&mut self, expected: u64, patch: Patch) -> Result<u64, Status> {
        if expected != self.revision {
            return Err(Status::Expired);
        }
        match (&patch.route_mode, &patch.routes) {
            (Some(RouteMode::Managed), Some(_)) | (Some(RouteMode::Explicit), None) => {
                return Err(Status::Invalid);
            }
            _ => {}
        }
        let routes = patch
            .routes
            .map(|routes| {
                if routes.len() > 128 {
                    return Err(Status::Invalid);
                }
                if routes.is_empty() {
                    return Ok(OverlayPolicy::membership_only());
                }
                let routes = routes
                    .iter()
                    .map(|raw| prefix(raw))
                    .collect::<Result<_, _>>()
                    .map_err(|_| Status::Invalid)?;
                OverlayPolicy::new(routes, &self.conflicts).map_err(|_| Status::Invalid)
            })
            .transpose()?;
        let filter = Self::filter_update(patch.app_mode, patch.packages)?;
        let proxy_filter = Self::filter_update(patch.clash_app_mode, patch.clash_packages)?;

        if let Some(routes) = routes {
            Self::remember(
                &mut self.protected,
                &mut self.protected_overflow,
                routes.prefixes(),
            );
            self.requested = routes.prefixes().to_vec();
            self.routes = routes;
            self.use_managed = false;
        }
        if matches!(patch.route_mode, Some(RouteMode::Managed)) {
            self.use_managed = true;
            Self::remember(
                &mut self.protected,
                &mut self.protected_overflow,
                self.managed.prefixes(),
            );
        }
        if let Some(filter) = filter {
            self.filter = filter;
        }
        if let Some(filter) = proxy_filter {
            self.proxy_filter = filter;
        }
        if let Some(forwarding) = patch.forwarding {
            self.forwarding = forwarding;
        }
        if let Some(fallback) = patch.allow_fallback {
            self.allow_fallback = fallback;
        }
        if let Some(enabled) = patch.meow_forwarding {
            self.proxy_enabled = enabled;
        }
        if let Some(enabled) = patch.allow_direct {
            self.direct_enabled = enabled;
        }
        if let Some(enabled) = patch.allow_system_dns {
            self.system_dns_enabled = enabled;
        }
        self.revision += 1;
        self.revoke();
        Ok(self.revision)
    }

    fn filter_update(
        mode: Option<Mode>,
        packages: Option<BTreeSet<String>>,
    ) -> Result<Option<AppFilter>, Status> {
        Ok(match (mode, packages) {
            (None, None) => None,
            (Some(mode), packages) => {
                let packages = packages.unwrap_or_default();
                if packages.len() > 4096
                    || !packages.iter().all(|name| {
                        !name.is_empty()
                            && name.len() <= 255
                            && name
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_')
                    })
                {
                    return Err(Status::Invalid);
                }
                Some(match mode {
                    Mode::All if packages.is_empty() => AppFilter::All,
                    Mode::All => return Err(Status::Invalid),
                    Mode::Allow => AppFilter::Allow(packages),
                    Mode::Exclude => AppFilter::Exclude(packages),
                })
            }
            _ => return Err(Status::Invalid),
        })
    }

    pub fn set_managed(&mut self, managed: OverlayPolicy) {
        if self.use_managed {
            Self::remember(
                &mut self.protected,
                &mut self.protected_overflow,
                managed.prefixes(),
            );
        }
        self.managed = managed;
        self.revoke();
    }

    pub fn revoke(&mut self) {
        self.epoch += 1;
        self.proxy_epoch.retire();
        self.proxy_epoch = PacketEpoch::default();
    }

    pub fn network_changed(&mut self, generation: u64, conflicts: Option<Vec<Prefix>>) -> Status {
        if generation < self.network_generation {
            return Status::Expired;
        }
        if generation == self.network_generation {
            return if conflicts.is_none_or(|list| list == self.conflicts) {
                Status::Ok
            } else {
                Status::Expired
            };
        }
        self.network_generation = generation;
        if let Some(conflicts) = conflicts {
            self.conflicts = conflicts;
            let routes = self
                .requested
                .iter()
                .copied()
                .filter(|route| OverlayPolicy::allows_prefix(*route, &self.conflicts))
                .collect();
            self.routes = OverlayPolicy::new(routes, &self.conflicts)
                .unwrap_or_else(|_| OverlayPolicy::membership_only());
            self.managed = OverlayPolicy::membership_only();
        }
        self.revoke();
        Status::Ok
    }

    pub fn acceptable_address(&self, address: Ipv4Addr) -> bool {
        OverlayPolicy::allows_prefix(
            Prefix::new(address, 32).expect("valid host route"),
            &self.conflicts,
        )
    }

    fn remember(protected: &mut Vec<Prefix>, overflow: &mut bool, prefixes: &[Prefix]) {
        for &prefix in prefixes {
            if protected.contains(&prefix) {
                continue;
            }
            // Once this bounded history fills, keep failing closed.
            if protected.len() == 1024 {
                *overflow = true;
                break;
            }
            protected.push(prefix);
        }
    }

    pub fn can_forward(&self, epoch: u64) -> bool {
        self.epoch == epoch
            && self.attached
            && self.forwarding
            && self.network_generation == self.applied_network_generation
    }

    pub fn classify(&self, config: &Config, packet: &[u8], ready: bool) -> Destination {
        let routes = if self.use_managed {
            &self.managed
        } else {
            &self.routes
        };
        let available = ready && self.can_forward(self.epoch);
        let Ok(selected) = routes.classify_packet(packet, available) else {
            return Destination::DropOverlayUnavailable;
        };
        let protected = packet.first().is_some_and(|value| value >> 4 == 4)
            && packet.get(16..20).is_some_and(|ip| {
                self.protected_overflow
                    || self
                        .protected
                        .iter()
                        .any(|route| route.contains(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])))
            });
        match selected {
            Destination::Clash if protected => {
                if self.allow_fallback {
                    Destination::Clash
                } else {
                    Destination::DropOverlayUnavailable
                }
            }
            Destination::Clash
                if config.allow_default
                    && packet.first().is_some_and(|v| *v >> 4 == 4)
                    && packet.get(16..20).is_some_and(|a| {
                        self.acceptable_address(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
                    }) =>
            {
                if available {
                    Destination::ZeroTierDefault
                } else {
                    self.unavailable()
                }
            }
            Destination::DropOverlayUnavailable => self.unavailable(),
            other => other,
        }
    }

    pub fn unavailable(&self) -> Destination {
        if self.allow_fallback {
            Destination::Clash
        } else {
            Destination::DropOverlayUnavailable
        }
    }

    pub fn use_host_direct(&self, owner: &[&str], overlay_dns: bool, target: Destination) -> bool {
        self.direct_enabled
            && !owner.is_empty()
            && !owner
                .iter()
                .any(|package| self.proxy_filter.permits(package))
            && if overlay_dns {
                self.system_dns_enabled && !owner.iter().any(|package| self.filter.permits(package))
            } else {
                target == Destination::Clash
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        super::super::config::parse(br#"{"enabled":true,"network":"8056c2e21c000001","routes":["10.20.0.0/16"],"app_mode":"all"}"#)
            .unwrap().unwrap()
    }

    fn packet() -> [u8; 20] {
        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        packet[16..20].copy_from_slice(&[10, 20, 1, 1]);
        packet
    }

    #[test]
    fn replacing_routes_retires_queued_packets_and_keeps_routing_intent() {
        let config = config();
        let mut policy = Policy::new(&config);
        policy.attached = true;
        let epoch = policy.epoch;
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::ZeroTier
        );
        let patch =
            serde_json::from_str(r#"{"routes":[],"app_mode":"allow","packages":["vpn.example"]}"#)
                .unwrap();
        assert_eq!(policy.update(1, patch), Ok(2));
        assert!(!policy.can_forward(epoch));
        assert!(!policy.filter.permits_owner(&["other.example"]));
        assert!(policy.filter.permits_owner(&["vpn.example"]));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
        let patch = serde_json::from_str(r#"{"allow_fallback":true}"#).unwrap();
        assert_eq!(policy.update(2, patch), Ok(3));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::Clash
        );
    }

    #[test]
    fn explicit_routes_can_switch_back_to_current_managed_routes() {
        let config = config();
        let mut policy = Policy::new(&config);
        policy.attached = true;
        policy.set_managed(
            OverlayPolicy::new(vec![prefix("10.20.0.0/16").unwrap()], &policy.conflicts).unwrap(),
        );
        let patch = serde_json::from_str(r#"{"routes":[]}"#).unwrap();
        assert_eq!(policy.update(1, patch), Ok(2));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
        let invalid = serde_json::from_str(r#"{"route_mode":"managed","routes":[]}"#).unwrap();
        assert_eq!(policy.update(2, invalid), Err(Status::Invalid));
        let old = policy.proxy_epoch.clone();
        let managed = serde_json::from_str(r#"{"route_mode":"managed"}"#).unwrap();
        assert_eq!(policy.update(2, managed), Ok(3));
        assert!(!old.is_current());
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::ZeroTier
        );
    }

    #[test]
    fn overlay_dns_uses_host_only_for_confirmed_exclusions_and_explicit_opt_in() {
        let mut policy = Policy::new(&config());
        let change = serde_json::from_str(
            r#"{"app_mode":"exclude","packages":["app.local"],"clash_app_mode":"exclude","clash_packages":["app.local","app.overlay"],"allow_direct":true}"#,
        ).unwrap();
        let drop = Destination::DropOverlayUnavailable;
        assert_eq!(policy.update(1, change), Ok(2));
        assert!(!policy.use_host_direct(&["app.local"], true, drop));
        let prior = policy.proxy_epoch.clone();
        let enable = serde_json::from_str(r#"{"allow_system_dns":true}"#).unwrap();
        assert_eq!(policy.update(2, enable), Ok(3));
        assert!(!prior.is_current());
        assert!(policy.use_host_direct(&["app.local"], true, drop));
        assert!(!policy.use_host_direct(&[], true, drop));
        assert!(!policy.use_host_direct(&["app.overlay"], true, drop));
        assert!(!policy.use_host_direct(&["app.local", "app.overlay"], true, drop));
        assert!(!policy.use_host_direct(&["app.local", "app.proxy"], true, drop));
        assert!(!policy.use_host_direct(&["app.local"], false, drop));
        assert!(policy.use_host_direct(&["app.local"], false, Destination::Clash));
    }

    #[test]
    fn stale_or_invalid_combined_update_leaves_the_current_revision_intact() {
        let config = config();
        let mut policy = Policy::new(&config);
        policy.attached = true;
        let invalid =
            serde_json::from_str(r#"{"routes":["127.0.0.0/8"],"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(1, invalid), Err(Status::Invalid));
        assert!(policy.forwarding);
        assert_eq!(policy.revision, 1);
        let pause = serde_json::from_str(r#"{"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(0, pause), Err(Status::Expired));
        let pause = serde_json::from_str(r#"{"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(1, pause), Ok(2));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
    }

    #[test]
    fn switching_network_rechecks_local_conflicts_and_keeps_the_proxy_policy() {
        let config = config();
        let mut policy = Policy::new(&config);
        policy.attached = true;
        let lease = policy.proxy_epoch.clone();
        let patch = serde_json::from_str(
            r#"{"meow_forwarding":false,"clash_app_mode":"exclude","clash_packages":["app.local"],"allow_direct":true}"#,
        ).unwrap();
        assert_eq!(policy.update(1, patch), Ok(2));
        assert!(!lease.is_current());
        assert!(!policy.proxy_enabled);
        assert!(policy.direct_enabled);
        assert!(!policy.proxy_filter.permits_owner(&["app.local"]));
        let conflicts = super::super::config::conflict_prefixes(
            &["10.20.1.0/24".to_owned()],
            crate::tun_address_plan::TunAddressPlan::legacy(),
        )
        .unwrap();
        assert_eq!(policy.network_changed(1, Some(conflicts)), Status::Ok);
        policy.applied_network_generation = 1;
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
        assert_eq!(policy.network_changed(0, None), Status::Expired);
        let base = super::super::config::conflict_prefixes(
            &[],
            crate::tun_address_plan::TunAddressPlan::legacy(),
        )
        .unwrap();
        assert_eq!(policy.network_changed(2, Some(base)), Status::Ok);
        assert!(!policy.can_forward(policy.epoch));
        policy.applied_network_generation = 2;
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::ZeroTier
        );
        assert!(!policy.proxy_enabled);
    }
}
