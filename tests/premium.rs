//! The Premium gate is process-wide, so its tests live in their own binary and take `LOCK`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::{Mutex, MutexGuard, PoisonError};

use vault_core::keys::VaultKeys;
use vault_core::mem_store::MemStore;
use vault_core::models::{PremiumStore, PremiumTerm};
use vault_core::ops::VaultStore;
use vault_core::premium::{self, Entitlement, GRACE_MS};
use vault_core::session::{Session, UnlockSecret};
use vault_core::Error;

static LOCK: Mutex<()> = Mutex::new(());

/// Holds the gate for one test and stops enforcing when it ends.
struct Gate(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Drop for Gate {
    fn drop(&mut self) {
        premium::set_gate(None);
        premium::set_sync_paused(false);
    }
}

fn gate() -> Gate {
    let g = Gate(LOCK.lock().unwrap_or_else(PoisonError::into_inner));
    premium::set_gate(None);
    g
}

fn lapsed(expires_at: Option<i64>) {
    premium::set_gate(Some(Entitlement {
        active: false,
        expires_at,
    }));
}

fn store(_: &VaultKeys) -> vault_core::Result<MemStore> {
    Ok(MemStore::new())
}

fn session() -> Session<MemStore> {
    let (mut s, _) = Session::create("fake master password", "dev-a", store).unwrap();
    s.write(1, |st, ctx| st.ensure_default_vault(ctx)).unwrap();
    s
}

fn open_copy(file: &[u8]) -> Session<MemStore> {
    Session::from_vault_file(
        file,
        UnlockSecret::Password("fake master password"),
        "dev-b",
        &|_| None,
        store,
    )
    .unwrap()
}

fn add_vault(s: &mut Session<MemStore>, name: &str) -> vault_core::Result<()> {
    s.write(2, |st, ctx| st.create_vault(ctx, name, "#2563EB", None))
        .map(|_| ())
}

#[test]
fn nothing_is_refused_until_the_host_sets_the_gate() {
    let _g = gate();
    let mut s = session();
    add_vault(&mut s, "Work").unwrap();
    let file = s.export_vault().unwrap().file;
    s.merge_remote_vault(&file, &|_| None).unwrap();
    Session::create_member("dev-a", store).unwrap();
    assert!(premium::is_active());
    premium::require_totp(u64::MAX).unwrap();
}

#[test]
fn sync_and_shared_vaults_need_an_active_entitlement() {
    let _g = gate();
    let mut s = session();
    let shared = Session::create_member("dev-a", store).unwrap();
    let key = s.member_public_key(1).unwrap();
    let file = s.export_vault().unwrap().file;

    lapsed(Some(1_000));
    // Syncing the personal vault is free (ADR 0054).
    s.merge_remote_vault(&file, &|_| None).unwrap();
    assert_eq!(
        Session::create_member("dev-a", store).err(),
        Some(Error::PremiumRequired)
    );
    assert_eq!(
        s.wrap_member_vault(&shared, &key).err(),
        Some(Error::PremiumRequired)
    );
    // Local use goes on: the vault still seals (that is how it is saved) and reopens.
    open_copy(&s.export_vault().unwrap().file);

    premium::set_gate(Some(Entitlement {
        active: true,
        expires_at: None,
    }));
    s.wrap_member_vault(&shared, &key).unwrap();
}

#[test]
fn only_the_first_vault_is_free_and_existing_ones_keep_working() {
    let _g = gate();
    let mut s = session();
    add_vault(&mut s, "Work").unwrap();

    lapsed(None);
    assert_eq!(add_vault(&mut s, "Third"), Err(Error::PremiumRequired));
    let vaults = s.store().unwrap().list_vaults().unwrap();
    assert_eq!(vaults.len(), 2);

    // A fresh account already has its one vault.
    assert_eq!(
        add_vault(&mut session(), "Second"),
        Err(Error::PremiumRequired)
    );
}

#[test]
fn totp_codes_stop_after_the_grace_period_but_the_secret_stays_readable() {
    use vault_core::models::ItemType;
    use vault_core::ops::{FieldInput, NewItem};

    let _g = gate();
    let mut s = session();
    let id = s
        .write(1, |st, ctx| {
            st.create_item(
                ctx,
                &NewItem {
                    item_type: ItemType::Credential,
                    title: "Acme".into(),
                    url: None,
                    vault_id: None,
                    category_id: None,
                    color: None,
                    favorite: false,
                    fields: vec![FieldInput::new(
                        "totp",
                        "totp",
                        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                        true,
                    )],
                    blocks: Vec::new(),
                },
            )
        })
        .unwrap();
    let field = s.store().unwrap().get_item(&id).unwrap().fields[0]
        .id
        .clone();
    let expiry = 1_000_000;
    lapsed(Some(expiry));
    let last = u64::try_from((expiry + GRACE_MS - 1) / 1000).unwrap();
    s.totp_code(&id, &field, last).unwrap();
    assert_eq!(
        s.totp_code(&id, &field, last + 1),
        Err(Error::PremiumRequired)
    );
    assert_eq!(
        s.store()
            .unwrap()
            .reveal_field(&id, &field)
            .unwrap()
            .as_str(),
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    );
    s.export_plain_json("fake master password").unwrap();
}

#[test]
fn a_paused_app_learns_a_renewal_from_the_records_alone() {
    let _g = gate();
    let mut phone = session();
    phone
        .set_premium_record(10, PremiumStore::Apple, PremiumTerm::Until(1_000))
        .unwrap();
    let mut desktop = open_copy(&phone.export_vault().unwrap().file);
    let later = 1_000 + GRACE_MS;
    let e = desktop.record_entitlement(later).unwrap();
    assert!(!e.active);
    premium::set_gate(Some(e));

    phone
        .set_premium_record(20, PremiumStore::Apple, PremiumTerm::Until(later * 2))
        .unwrap();
    add_vault(&mut phone, "Work").unwrap_err();
    premium::set_gate(None);
    add_vault(&mut phone, "Work").unwrap();
    premium::set_gate(Some(e));
    let renewed = phone.export_vault().unwrap().file;
    premium::set_sync_paused(true);
    assert_eq!(
        desktop.merge_remote_vault(&renewed, &|_| None),
        Err(Error::PremiumRequired)
    );
    desktop.merge_premium_records(&renewed, &|_| None).unwrap();
    assert!(desktop.record_entitlement(later).unwrap().active);
    // Nothing else came across.
    assert_eq!(desktop.store().unwrap().list_vaults().unwrap().len(), 1);
}

#[test]
fn the_newest_write_wins_per_store_and_a_refund_takes_effect() {
    let _g = gate();
    let mut a = session();
    a.set_premium_record(100, PremiumStore::Apple, PremiumTerm::Lifetime)
        .unwrap();
    a.set_premium_record(100, PremiumStore::Google, PremiumTerm::Until(5_000))
        .unwrap();
    let mut b = open_copy(&a.export_vault().unwrap().file);
    // Refund, written by a device whose clock is behind: it still replaces what it has seen.
    b.set_premium_record(50, PremiumStore::Apple, PremiumTerm::Until(40))
        .unwrap();
    a.merge_remote_vault(&b.export_vault().unwrap().file, &|_| None)
        .unwrap();
    let records = a.premium_records().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].term, PremiumTerm::Until(40));
    assert_eq!(records[0].updated_at, 101);
    assert_eq!(records[1].term, PremiumTerm::Until(5_000));

    // An unchanged term writes nothing.
    a.set_premium_record(900, PremiumStore::Google, PremiumTerm::Until(5_000))
        .unwrap();
    assert_eq!(a.premium_records().unwrap(), records);
}

#[test]
fn shared_member_vaults_carry_no_record() {
    let _g = gate();
    let mut shared = Session::create_member("dev-a", store).unwrap();
    assert_eq!(
        shared.set_premium_record(1, PremiumStore::Apple, PremiumTerm::Lifetime),
        Err(Error::InvalidInput)
    );
    assert_eq!(shared.premium_records(), Err(Error::InvalidInput));
    assert_eq!(
        shared.record_entitlement(1).err(),
        Some(Error::InvalidInput)
    );
}

#[cfg(feature = "gdrive")]
mod drive {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    use vault_core::storage::gdrive::{GoogleDriveProvider, StaticToken};
    use vault_core::storage::{
        CloudStorageProvider, HttpRequest, HttpResponse, HttpTransport, StorageError,
        TransportError, WriteCondition,
    };

    use super::{gate, lapsed};

    struct NoNetwork;

    impl HttpTransport for NoNetwork {
        async fn send(&self, _: &HttpRequest) -> Result<HttpResponse, TransportError> {
            panic!("a refused call must not reach the network");
        }
    }

    /// Always fails at the network: a call that passes the gate ends here, not in `PremiumRequired`.
    struct Offline;

    impl HttpTransport for Offline {
        async fn send(&self, _: &HttpRequest) -> Result<HttpResponse, TransportError> {
            Err(TransportError)
        }
    }

    struct Noop;
    impl Wake for Noop {
        fn wake(self: Arc<Self>) {}
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        let waker = Waker::from(Arc::new(Noop));
        let mut cx = Context::from_waker(&waker);
        let mut f = pin!(f);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn shared_cloud_writes_are_refused_before_any_request() {
        let _g = gate();
        lapsed(None);
        let p = GoogleDriveProvider::new(NoNetwork, StaticToken::new());
        let refused = Some(StorageError::PremiumRequired);
        // Uploading the personal vault is free (ADR 0054): only a paused sync refuses it.
        vault_core::premium::set_sync_paused(true);
        assert_eq!(
            block_on(p.upload_snapshot("a.vault", b"x", WriteCondition::Any)).err(),
            refused
        );
        vault_core::premium::set_sync_paused(false);
        assert_eq!(
            block_on(p.create_shared_vault("a.vault", b"x")).err(),
            refused
        );
        assert_eq!(
            block_on(p.share_shared_vault("id", "user@example.test")).err(),
            refused
        );
        assert_eq!(
            block_on(p.upload_shared_vault("id", b"x", WriteCondition::Any)).err(),
            refused
        );
    }

    #[test]
    fn a_lapsed_premium_still_uploads_the_personal_vault() {
        let _g = gate();
        lapsed(Some(1_000));
        let p = GoogleDriveProvider::new(Offline, StaticToken::new());
        // The gate lets it through (sync is free, ADR 0054): it reaches the network and fails there.
        let result = block_on(p.upload_snapshot("a.vault", b"x", WriteCondition::Any));
        assert!(result.is_err());
        assert_ne!(result.err(), Some(StorageError::PremiumRequired));
    }
}

#[test]
fn a_lapsed_owner_can_still_merge_while_removing_someone() {
    let _g = gate();
    let mut owner = session();
    let key = owner.member_public_key(1).unwrap();
    let mut shared = Session::create_member("dev-a", store).unwrap();
    shared
        .write(1, |st, ctx| st.ensure_default_vault(ctx))
        .unwrap();
    let wrap = owner.wrap_member_vault(&shared, &key).unwrap();
    let first = shared.export_vault().unwrap();
    // Another member adds something the owner's session has not merged.
    let mut member = owner
        .open_member_vault(
            &first.file,
            &key.key_id(),
            &wrap,
            std::slice::from_ref(&key),
            0,
            "dev-b",
            &|_| None,
            store,
        )
        .unwrap();
    add_vault(&mut member, "From a member").unwrap();
    let newer = member.export_vault().unwrap().file;

    lapsed(Some(1_000));
    assert_eq!(
        shared.merge_remote_vault(&newer, &|_| None),
        Err(Error::PremiumRequired)
    );
    let rekeyed = owner
        .merge_and_rekey_member_vault(&mut shared, &newer, &|_| None, std::slice::from_ref(&key))
        .unwrap();
    assert!(shared.store().is_err(), "the old session is locked");

    let reopened = owner
        .open_member_vault(
            &rekeyed.sealed.file,
            &key.key_id(),
            &rekeyed.wraps[0],
            std::slice::from_ref(&key),
            0,
            "dev-a",
            &|_| None,
            store,
        )
        .unwrap();
    assert_eq!(reopened.store().unwrap().list_vaults().unwrap().len(), 2);
}

#[test]
fn merge_and_rekey_is_not_a_way_around_the_gate() {
    let _g = gate();
    let mut owner = session();
    let key = owner.member_public_key(1).unwrap();
    let mut personal = open_copy(&owner.export_vault().unwrap().file);
    let file = personal.export_vault().unwrap().file;
    let mut shared = Session::create_member("dev-a", store).unwrap();
    let shared_file = shared.export_vault().unwrap().file;

    lapsed(None);
    // A password vault is refused before anything is merged.
    assert_eq!(
        owner
            .merge_and_rekey_member_vault(
                &mut personal,
                &file,
                &|_| None,
                std::slice::from_ref(&key)
            )
            .err(),
        Some(Error::InvalidInput)
    );
    // A re-key for nobody is refused.
    assert_eq!(
        owner
            .merge_and_rekey_member_vault(&mut shared, &shared_file, &|_| None, &[])
            .err(),
        Some(Error::InvalidInput)
    );
    // A re-key that fails leaves no unlocked session behind.
    assert!(owner
        .merge_and_rekey_member_vault(&mut shared, &file, &|_| None, std::slice::from_ref(&key))
        .is_err());
    assert!(shared.store().is_err());
}

#[test]
fn paused_sync_refuses_merging_but_keeps_vaults_and_totp() {
    let _g = gate();
    let mut s = session();
    let file = s.export_vault().unwrap().file;
    premium::set_sync_paused(true);

    assert!(!premium::sync_is_allowed());
    assert!(premium::is_active());
    assert_eq!(
        s.merge_remote_vault(&file, &|_| None),
        Err(Error::PremiumRequired)
    );
    add_vault(&mut s, "Work").unwrap();
    premium::require_totp(1).unwrap();

    premium::set_sync_paused(false);
    s.merge_remote_vault(&file, &|_| None).unwrap();
}

#[test]
fn resuming_sync_does_not_replace_premium() {
    let _g = gate();
    lapsed(None);
    premium::set_sync_paused(false);
    // Personal sync is free; shared vaults still need Premium.
    assert!(premium::sync_is_allowed());
    assert!(!premium::shared_vaults_allowed());
}

#[test]
fn paused_sync_refuses_shared_vaults_even_with_premium_active() {
    let _g = gate();
    premium::set_gate(Some(Entitlement {
        active: true,
        expires_at: None,
    }));
    let mut s = session();
    let shared = Session::create_member("dev-a", store).unwrap();
    let key = s.member_public_key(1).unwrap();
    s.wrap_member_vault(&shared, &key).unwrap();

    premium::set_sync_paused(true);
    assert!(premium::is_active());
    assert!(!premium::shared_vaults_allowed());
    assert_eq!(
        Session::create_member("dev-a", store).err(),
        Some(Error::PremiumRequired)
    );
    assert_eq!(
        s.wrap_member_vault(&shared, &key).err(),
        Some(Error::PremiumRequired)
    );

    premium::set_sync_paused(false);
    s.wrap_member_vault(&shared, &key).unwrap();
}

/// Regression: a shared vault could still be edited after Premium ended.
#[test]
fn a_shared_vault_is_read_only_without_premium() {
    let _g = gate();
    let mut shared = session();
    shared.mark_shared();
    let mut member = Session::create_member("dev-a", store).unwrap();
    let mut personal = session();

    lapsed(None);
    for s in [&mut shared, &mut member] {
        assert!(s.is_read_only());
        assert_eq!(add_vault(s, "Edited"), Err(Error::PremiumRequired));
        s.store().unwrap().list_vaults().unwrap();
    }
    // The personal vault keeps being editable.
    assert!(!personal.is_read_only());
    personal
        .write(3, |st, ctx| st.create_tag(ctx, "tag", "#2563EB"))
        .unwrap();

    premium::set_gate(Some(Entitlement {
        active: true,
        expires_at: None,
    }));
    add_vault(&mut shared, "Edited").unwrap();
}
