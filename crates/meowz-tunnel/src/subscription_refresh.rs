use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// In-memory identity for a declared subscription. The config-mutation lane
/// serializes instance retirement, refresh admission, and result publication.
#[derive(Default)]
pub struct SubscriptionInstance {
    sequence: AtomicU64,
}

impl SubscriptionInstance {
    fn advance(&self) -> u64 {
        self.sequence
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .expect("subscription refresh sequence exhausted")
    }

    pub(crate) fn retire(&self) {
        self.advance();
    }

    /// Start a refresh of the current instance under the config-mutation lane.
    pub fn begin(self: &Arc<Self>) -> SubscriptionRefresh {
        SubscriptionRefresh {
            instance: Arc::clone(self),
            sequence: self.advance(),
        }
    }
}

/// A result may commit only while its instance and request are still current.
pub struct SubscriptionRefresh {
    instance: Arc<SubscriptionInstance>,
    sequence: u64,
}

impl SubscriptionRefresh {
    pub fn is_current(&self) -> bool {
        self.instance.sequence.load(Ordering::Acquire) == self.sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_attempts_and_retired_instances_invalidate_older_results() {
        let old = Arc::new(SubscriptionInstance::default());
        let first = old.begin();
        assert!(first.is_current());
        let second = old.begin();
        assert!(!first.is_current());
        assert!(second.is_current());
        old.retire();

        let replacement = Arc::new(SubscriptionInstance::default());
        assert!(replacement.begin().is_current());
        assert!(!first.is_current());
        assert!(!second.is_current());
    }
}
