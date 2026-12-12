//! Free-tier quota of active items (ADR 0054).
//!
//! While the host's entitlement is set and **not** active, only the first
//! [`FREE_ACTIVE_ITEMS`] items by queue position (`queued_at`, then id) outside the Trash are
//! *active*. The rest are *restricted*: still listed and readable, but not autofilled, copied,
//! edited or shown as live TOTP codes. The set is derived on every read, never stored, and nobody
//! chooses or swaps which items are active. Export, moving to the Trash and deleting always work.
//!
//! Until a host calls [`crate::premium::set_gate`] nothing is restricted.

use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::premium;

/// How many items stay active without Premium.
pub const FREE_ACTIVE_ITEMS: usize = 25;

/// Whether the quota applies: the host set the gate and Premium is not active.
pub fn is_enforced() -> bool {
    premium::gate().is_some_and(|e| !e.active)
}

/// Ids of the restricted items among `queue`, the `(id, queued_at)` of every live item outside
/// the Trash. Empty while the quota is not enforced.
pub(crate) fn restricted_ids<'a>(
    queue: impl IntoIterator<Item = (&'a str, i64)>,
) -> HashSet<String> {
    if !is_enforced() {
        return HashSet::new();
    }
    let mut queue: Vec<(i64, &str)> = queue.into_iter().map(|(id, q)| (q, id)).collect();
    queue.sort_unstable();
    queue
        .into_iter()
        .skip(FREE_ACTIVE_ITEMS)
        .map(|(_, id)| id.to_string())
        .collect()
}

/// [`Error::ItemRestricted`] if `restricted`.
pub(crate) fn require_active_item(restricted: bool) -> Result<()> {
    if restricted {
        Err(Error::ItemRestricted)
    } else {
        Ok(())
    }
}
