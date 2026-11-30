//! Cache of system-resolver answers for the current mobile outbound path.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(60);

struct Entry {
    ips: Vec<IpAddr>,
    at: Instant,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct Epoch(u64);

#[derive(Default)]
pub(super) struct SystemDnsCache {
    epoch: Epoch,
    entries: HashMap<String, Entry>,
}

impl SystemDnsCache {
    pub(super) fn lookup(&self, host: &str, port: u16) -> (Epoch, Option<Vec<SocketAddr>>) {
        let cached = self
            .entries
            .get(host)
            .filter(|entry| entry.at.elapsed() <= TTL)
            .map(|entry| {
                entry
                    .ips
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect()
            });
        (self.epoch, cached)
    }

    pub(super) fn publish(&mut self, epoch: Epoch, host: &str, addrs: &[SocketAddr]) {
        if epoch != self.epoch {
            return;
        }
        self.entries.insert(
            host.to_string(),
            Entry {
                ips: addrs.iter().map(SocketAddr::ip).collect(),
                at: Instant::now(),
            },
        );
    }

    pub(super) fn evict(&mut self, host: &str) {
        self.entries.remove(host);
    }

    pub(super) fn invalidate(&mut self) {
        self.epoch.0 = self.epoch.0.wrapping_add(1);
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::SystemDnsCache;

    #[test]
    fn lookup_started_before_an_exit_change_cannot_refill_the_system_cache() {
        let mut cache = SystemDnsCache::default();
        let (old, _) = cache.lookup("old.test", 443);
        cache.publish(old, "cached.test", &["192.0.2.1:443".parse().unwrap()]);
        cache.invalidate();
        assert!(cache.lookup("cached.test", 443).1.is_none());
        let (current, empty) = cache.lookup("old.test", 443);
        assert!(empty.is_none());
        // A delayed old completion cannot resurrect a missing answer ...
        cache.publish(old, "old.test", &["192.0.2.2:443".parse().unwrap()]);
        assert!(cache.lookup("old.test", 443).1.is_none());
        // ... or overwrite a newer answer for the same hostname.
        cache.publish(current, "old.test", &["192.0.2.3:443".parse().unwrap()]);
        cache.publish(old, "old.test", &["192.0.2.2:443".parse().unwrap()]);
        assert_eq!(
            cache.lookup("old.test", 8443).1.unwrap(),
            ["192.0.2.3:8443".parse().unwrap()]
        );
        cache.evict("old.test");
        assert!(cache.lookup("old.test", 443).1.is_none());
    }

    #[test]
    fn stale_completion_stays_retired_across_multiple_exit_changes() {
        let mut cache = SystemDnsCache::default();
        let host = "fixture.test";
        let (first, _) = cache.lookup(host, 443);
        cache.invalidate();
        let (second, _) = cache.lookup(host, 443);
        cache.invalidate();
        let (third, _) = cache.lookup(host, 443);
        cache.publish(third, host, &["[2001:db8::3]:443".parse().unwrap()]);
        cache.publish(second, host, &["[2001:db8::2]:443".parse().unwrap()]);
        cache.publish(first, host, &["[2001:db8::1]:443".parse().unwrap()]);
        assert_eq!(
            cache.lookup(host, 80).1.unwrap(),
            ["[2001:db8::3]:80".parse().unwrap()]
        );
    }
}
