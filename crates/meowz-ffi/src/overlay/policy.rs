use std::{collections::BTreeSet, net::Ipv4Addr};

use meowz_overlay_policy::{apps::AppFilter, Destination, OverlayPolicy, Prefix};
use serde::Deserialize;

use super::config::{prefix, Config, Mode};
use crate::Status;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Patch {
    forwarding: Option<bool>,
    routes: Option<Vec<String>>,
    app_mode: Option<Mode>,
    packages: Option<BTreeSet<String>>,
    allow_fallback: Option<bool>,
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
    pub use_managed: bool,
    pub routes: OverlayPolicy,
    pub managed: OverlayPolicy,
    protected: Vec<Prefix>,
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
            use_managed: config.use_managed,
            routes: OverlayPolicy::new(routes.clone(), &config.conflicts)
                .unwrap_or_else(|_| OverlayPolicy::membership_only()),
            managed: OverlayPolicy::membership_only(),
            protected: routes,
            protected_overflow: false,
            allow_fallback: false,
        }
    }

    pub fn update(&mut self, config: &Config, expected: u64, patch: Patch) -> Result<u64, Status> {
        if expected != self.revision {
            return Err(Status::Expired);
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
                OverlayPolicy::new(routes, &config.conflicts).map_err(|_| Status::Invalid)
            })
            .transpose()?;
        let filter = match (patch.app_mode, patch.packages) {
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
        };

        if let Some(routes) = routes {
            self.remember(routes.prefixes());
            self.routes = routes;
            self.use_managed = false;
        }
        if let Some(filter) = filter {
            self.filter = filter;
        }
        if let Some(forwarding) = patch.forwarding {
            self.forwarding = forwarding;
        }
        if let Some(fallback) = patch.allow_fallback {
            self.allow_fallback = fallback;
        }
        self.revision += 1;
        self.epoch += 1;
        Ok(self.revision)
    }

    pub fn set_managed(&mut self, managed: OverlayPolicy) {
        if self.use_managed {
            self.remember(managed.prefixes());
        }
        self.managed = managed;
        self.epoch += 1;
    }

    fn remember(&mut self, prefixes: &[Prefix]) {
        for &prefix in prefixes {
            if self.protected.contains(&prefix) {
                continue;
            }
            // Once this bounded history fills, keep failing closed.
            if self.protected.len() == 1024 {
                self.protected_overflow = true;
                break;
            }
            self.protected.push(prefix);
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
            Destination::Clash if config.default_candidate(packet) => {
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
        assert_eq!(policy.update(&config, 1, patch), Ok(2));
        assert!(!policy.can_forward(epoch));
        assert!(!policy.filter.permits_owner(&["other.example"]));
        assert!(policy.filter.permits_owner(&["vpn.example"]));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
        let patch = serde_json::from_str(r#"{"allow_fallback":true}"#).unwrap();
        assert_eq!(policy.update(&config, 2, patch), Ok(3));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::Clash
        );
    }

    #[test]
    fn stale_or_invalid_combined_update_leaves_the_current_revision_intact() {
        let config = config();
        let mut policy = Policy::new(&config);
        policy.attached = true;
        let invalid =
            serde_json::from_str(r#"{"routes":["127.0.0.0/8"],"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(&config, 1, invalid), Err(Status::Invalid));
        assert!(policy.forwarding);
        assert_eq!(policy.revision, 1);
        let pause = serde_json::from_str(r#"{"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(&config, 0, pause), Err(Status::Expired));
        let pause = serde_json::from_str(r#"{"forwarding":false}"#).unwrap();
        assert_eq!(policy.update(&config, 1, pause), Ok(2));
        assert_eq!(
            policy.classify(&config, &packet(), true),
            Destination::DropOverlayUnavailable
        );
    }
}
