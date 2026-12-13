//! Premium gate and synced expiry record (ADR 0048).
//!
//! The **gate** is process-wide and set by the host from its app store (or, on apps without a
//! store, from the record in the user's own vault, see
//! [`crate::session::Session::record_entitlement`]). Until a host calls [`set_gate`] **nothing is
//! refused**, so builds that do not know about Premium keep working.
//!
//! Once set and not active, the core refuses with `PremiumRequired`:
//! * creating a member (shared) vault, granting someone access to it, and uploading it through
//!   the Drive provider;
//! * a second personal vault;
//! * TOTP codes, but only after [`GRACE_MS`] past the expiry.
//!
//! Syncing the **personal** vault is free (ADR 0054): merging a downloaded vault and uploading it
//! through the Drive provider are not gated by Premium. Without Premium the quota of
//! [`crate::quota`] applies instead.
//!
//! A host can also **pause sync** ([`set_sync_paused`]) whatever the entitlement says: personal
//! sync and shared-vault operations are then refused the same way, while extra vaults and TOTP
//! codes are not affected.
//!
//! Everything local keeps working: opening, editing, reading TOTP secrets, export, and removing
//! someone's access or deleting a cloud file.
//!
//! The **record** ([`crate::models::PremiumRecord`]) is a plain value, not a signed proof: a
//! modified build can forge it (accepted limit, ADR 0048 point 14).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use crate::error::{Error, Result};
use crate::models::{PremiumRecord, PremiumTerm};

/// How long after expiry TOTP codes keep showing, and how long an app without a store of its
/// own stays Premium on a dated record.
pub const GRACE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// What the host knows about Premium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entitlement {
    /// Premium is current. The store is the authority (it may report an expiry in the past while
    /// it retries a payment), so this is not re-derived from `expires_at`.
    pub active: bool,
    /// When it expires or expired (or was refunded), Unix ms UTC. `None` for Lifetime or for
    /// someone who never bought.
    pub expires_at: Option<i64>,
}

impl Entitlement {
    /// TOTP codes show while active, and for [`GRACE_MS`] after the expiry.
    pub fn allows_totp(self, now_ms: i64) -> bool {
        self.active
            || self
                .expires_at
                .is_some_and(|e| now_ms < e.saturating_add(GRACE_MS))
    }

    /// The entitlement an app without a store derives from the records of the user's **own**
    /// vault: active while any entry is Lifetime or at most [`GRACE_MS`] past its date. With
    /// no record it is not active. `expires_at <= now_ms` while active means the grace period:
    /// hosts then ask the user to open the paid app.
    pub fn from_records(records: &[PremiumRecord], now_ms: i64) -> Self {
        let mut latest: Option<i64> = None;
        for r in records {
            match r.term {
                PremiumTerm::Lifetime => {
                    return Self {
                        active: true,
                        expires_at: None,
                    }
                }
                PremiumTerm::Until(t) => latest = latest.max(Some(t)),
            }
        }
        Self {
            active: latest.is_some_and(|e| now_ms < e.saturating_add(GRACE_MS)),
            expires_at: latest,
        }
    }
}

static GATE: RwLock<Option<Entitlement>> = RwLock::new(None);
static SYNC_PAUSED: AtomicBool = AtomicBool::new(false);

/// Set the gate for this process. Hosts call it at launch and whenever the entitlement changes.
/// `None` stops enforcing (the initial state).
pub fn set_gate(entitlement: Option<Entitlement>) {
    // A plain value: a poisoned lock cannot hold a half-written one.
    *GATE.write().unwrap_or_else(PoisonError::into_inner) = entitlement;
}

/// The current gate; `None` when the host never set it.
pub fn gate() -> Option<Entitlement> {
    *GATE.read().unwrap_or_else(PoisonError::into_inner)
}

/// Pause or resume sync and shared-vault operations for this process, independently of the
/// gate. Native hosts set it at launch when their build is not an official one.
pub fn set_sync_paused(paused: bool) {
    SYNC_PAUSED.store(paused, Ordering::SeqCst);
}

/// Whether syncing the personal vault is allowed: sync is not paused. Sync is **free** (ADR 0054),
/// so Premium does not matter here. Hosts doing their own cloud I/O (iCloud) check this before
/// uploading the personal vault.
pub fn sync_is_allowed() -> bool {
    !SYNC_PAUSED.load(Ordering::SeqCst)
}

/// Whether shared-vault operations are allowed: Premium is current and sync is not paused.
/// Hosts doing their own shared-vault cloud I/O (iCloud) check this before uploading.
pub fn shared_vaults_allowed() -> bool {
    sync_is_allowed() && is_active()
}

/// [`Error::PremiumRequired`] while sync is paused (the error is shared with the Premium gate so
/// hosts keep one refusal path).
pub(crate) fn require_sync() -> Result<()> {
    if sync_is_allowed() {
        Ok(())
    } else {
        Err(Error::PremiumRequired)
    }
}

/// [`Error::PremiumRequired`] unless [`shared_vaults_allowed`].
pub(crate) fn require_shared() -> Result<()> {
    if shared_vaults_allowed() {
        Ok(())
    } else {
        Err(Error::PremiumRequired)
    }
}

/// Whether the entitlement allows Premium features (shared vaults also need sync not paused).
pub fn is_active() -> bool {
    gate().map_or(true, |e| e.active)
}

/// [`Error::PremiumRequired`] unless [`is_active`].
pub(crate) fn require_active() -> Result<()> {
    if is_active() {
        Ok(())
    } else {
        Err(Error::PremiumRequired)
    }
}

/// [`Error::PremiumRequired`] if TOTP codes may not be shown at `unix_secs`.
pub fn require_totp(unix_secs: u64) -> Result<()> {
    let now_ms = i64::try_from(unix_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    if gate().map_or(true, |e| e.allows_totp(now_ms)) {
        Ok(())
    } else {
        Err(Error::PremiumRequired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PremiumStore;

    fn rec(store: PremiumStore, term: PremiumTerm) -> PremiumRecord {
        PremiumRecord {
            store,
            term,
            updated_at: 1,
            updated_by: "d".into(),
        }
    }

    #[test]
    fn totp_survives_the_grace_period_only() {
        let lapsed = Entitlement {
            active: false,
            expires_at: Some(1_000),
        };
        assert!(lapsed.allows_totp(1_000 + GRACE_MS - 1));
        assert!(!lapsed.allows_totp(1_000 + GRACE_MS));
        let never = Entitlement {
            active: false,
            expires_at: None,
        };
        assert!(!never.allows_totp(0));
        let active = Entitlement {
            active: true,
            expires_at: Some(1_000),
        };
        assert!(active.allows_totp(i64::MAX));
    }

    #[test]
    fn records_decide_for_apps_without_a_store() {
        use PremiumStore::{Apple, Google};
        use PremiumTerm::{Lifetime, Until};
        let none = Entitlement::from_records(&[], 0);
        assert_eq!((none.active, none.expires_at), (false, None));

        let one = [rec(Apple, Until(1_000))];
        assert!(Entitlement::from_records(&one, 999).active);
        assert!(Entitlement::from_records(&one, 1_000 + GRACE_MS - 1).active);
        assert!(!Entitlement::from_records(&one, 1_000 + GRACE_MS).active);

        // Either store keeps it current.
        let both = [
            rec(Apple, Until(1_000)),
            rec(Google, Until(5_000 + GRACE_MS)),
        ];
        let e = Entitlement::from_records(&both, 2_000 + GRACE_MS);
        assert_eq!((e.active, e.expires_at), (true, Some(5_000 + GRACE_MS)));

        let life = [rec(Apple, Until(1)), rec(Google, Lifetime)];
        let e = Entitlement::from_records(&life, i64::MAX);
        assert_eq!((e.active, e.expires_at), (true, None));
    }
}
