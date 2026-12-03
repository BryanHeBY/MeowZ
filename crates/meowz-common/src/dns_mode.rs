use serde::{Deserialize, Serialize};

/// Optional admission policy for DNS upstreams that name a proxy.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsProxyChecks {
    /// Keep the normal profile-compatible DNS parser behavior.
    #[default]
    None,
    /// Check the primary list an embedder replaced, preserving inherited pools.
    Primary,
    /// Require eligible standalone proxies in all tagged pools and policies.
    All,
}
use std::fmt;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Normal,
    Mapping,
    FakeIp,
}

impl DnsMode {
    /// Returns true for modes that maintain an IP→host reverse mapping that
    /// the tunnel must consult before rule matching. Both `Mapping` (DNS
    /// snooping) and `FakeIp` qualify.
    pub fn mapping_enabled(self) -> bool {
        matches!(self, DnsMode::Mapping | DnsMode::FakeIp)
    }
}

impl fmt::Display for DnsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsMode::Normal => write!(f, "normal"),
            DnsMode::Mapping => write!(f, "redir-host"),
            DnsMode::FakeIp => write!(f, "fake-ip"),
        }
    }
}
