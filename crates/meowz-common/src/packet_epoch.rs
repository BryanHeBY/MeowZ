//! Delivery lifetime for packets that must be discarded after a cutover.

use std::sync::Arc;

use parking_lot::{RwLock, RwLockReadGuard};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct PacketEpoch(Arc<Inner>);

#[derive(Default)]
struct Inner {
    delivery: RwLock<()>,
    retired: CancellationToken,
}

impl PacketEpoch {
    pub fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Hold only while handing a packet to the device or caller. Do not await
    /// with the guard held: the next generation must be able to retire it.
    pub fn acquire(&self) -> Option<RwLockReadGuard<'_, ()>> {
        let delivery = self.0.delivery.read();
        self.is_current().then_some(delivery)
    }

    pub fn is_current(&self) -> bool {
        !self.0.retired.is_cancelled()
    }

    pub async fn retired(&self) {
        self.0.retired.cancelled().await;
    }

    pub fn retire(&self) {
        let _delivery = self.0.delivery.write();
        self.0.retired.cancel();
    }
}
