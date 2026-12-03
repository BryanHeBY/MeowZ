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

#[cfg(target_os = "android")]
const MAX_MOON_BYTES: usize = 16_384;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct DnsHijackPolicy(pub(crate) bool);

impl Default for DnsHijackPolicy {
    fn default() -> Self {
        Self(true)
    }
}
