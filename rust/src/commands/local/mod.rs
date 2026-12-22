//! Commands that touch only local files and stores.

pub(super) mod keys;
pub(super) mod nonce;
pub(super) mod server_key;

use std::time::{SystemTime, UNIX_EPOCH};

fn unix_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}
