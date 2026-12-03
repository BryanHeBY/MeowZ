//! Optional ZeroTier Android adapter.

use serde::Deserialize;

#[cfg(target_os = "android")]
mod api;
#[cfg(target_os = "android")]
mod client;
mod config;
mod policy;
#[cfg(target_os = "android")]
mod wake;
#[cfg(target_os = "android")]
mod worker;

#[cfg(target_os = "android")]
use api::AdapterHost;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct DnsHijackPolicy(pub(crate) bool);

impl Default for DnsHijackPolicy {
    fn default() -> Self {
        Self(true)
    }
}
