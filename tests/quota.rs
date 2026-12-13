//! Free-tier quota of active items (ADR 0054). The Premium gate is process-wide, so these tests
//! live in their own binary and take `LOCK`. Each scenario runs on both `VaultStore` backends.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use vault_core::mem_store::MemStore;
use vault_core::ops::{ItemUpdate, VaultStore};
use vault_core::premium::{self, Entitlement};
use vault_core::quota::FREE_ACTIVE_ITEMS;
use vault_core::Error;

static LOCK: Mutex<()> = Mutex::new(());

struct Gate(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Drop for Gate {
    fn drop(&mut self) {
        premium::set_gate(None);
    }
}

fn gate(active: Option<bool>) -> Gate {
    let g = Gate(LOCK.lock().unwrap_or_else(PoisonError::into_inner));
    premium::set_gate(active.map(|active| Entitlement {
        active,
        expires_at: None,
    }));
    g
}

fn restricted<S: VaultStore>(s: &S) -> BTreeSet<String> {
    s.list_items()
        .unwrap()
        .into_iter()
        .filter(|i| i.restricted)
        .map(|i| i.title)
        .collect()
}

/// Titles `item-00`..: all created in the same millisecond, as an import does.
fn fill<S: VaultStore>(s: &mut S, n: usize) -> Vec<String> {
    (0..n)
        .map(|i| common::login(s, "dev-a", 1_000, &format!("item-{i:02}"), "fake-pass"))
        .collect()
}

fn titles(range: std::ops::Range<usize>) -> BTreeSet<String> {
    range.map(|i| format!("item-{i:02}")).collect()
}

fn nothing_is_restricted_without_a_gate_or_with_premium<S: VaultStore>(mut s: S) {
    fill(&mut s, FREE_ACTIVE_ITEMS + 5);
    for g in [None, Some(true)] {
        premium::set_gate(g.map(|active| Entitlement {
            active,
            expires_at: None,
        }));
        assert!(restricted(&s).is_empty(), "{g:?}");
    }
}

fn the_first_items_by_entry_stay_active<S: VaultStore>(mut s: S) {
    let ids = fill(&mut s, FREE_ACTIVE_ITEMS + 5);
    // Same millisecond for everyone: the order of entry still decides.
    assert_eq!(
        restricted(&s),
        titles(FREE_ACTIVE_ITEMS..FREE_ACTIVE_ITEMS + 5)
    );
    // Detail rows carry the flag too.
    assert!(
        s.get_item(&ids[FREE_ACTIVE_ITEMS])
            .unwrap()
            .summary
            .restricted
    );
    assert!(!s.get_item(&ids[0]).unwrap().summary.restricted);
}

fn restricted_items_cannot_be_edited_but_can_be_trashed_and_deleted<S: VaultStore>(mut s: S) {
    let ids = fill(&mut s, FREE_ACTIVE_ITEMS + 2);
    let rename = ItemUpdate {
        title: Some("renamed".into()),
        ..ItemUpdate::default()
    };
    let ctx = common::ctx("dev-a", 2_000);
    assert_eq!(
        s.update_item(&ctx, &ids[FREE_ACTIVE_ITEMS], &rename).err(),
        Some(Error::ItemRestricted)
    );
    s.update_item(&ctx, &ids[0], &rename).unwrap();
    s.trash_item(&ctx, &ids[FREE_ACTIVE_ITEMS]).unwrap();
    s.delete_item(&ctx, &ids[FREE_ACTIVE_ITEMS + 1]).unwrap();
    assert!(restricted(&s).is_empty());
}

fn the_trash_does_not_count_and_a_restore_goes_to_the_end<S: VaultStore>(mut s: S) {
    let ids = fill(&mut s, FREE_ACTIVE_ITEMS + 1);
    assert_eq!(
        restricted(&s),
        titles(FREE_ACTIVE_ITEMS..FREE_ACTIVE_ITEMS + 1)
    );
    // Trashing an active item frees its place for the oldest restricted one.
    s.trash_item(&common::ctx("dev-a", 2_000), &ids[3]).unwrap();
    assert!(restricted(&s).is_empty());
    // Restoring it queues it last: the item that was the newest becomes active, it is restricted.
    s.restore_item(&common::ctx("dev-a", 3_000), &ids[3])
        .unwrap();
    assert_eq!(restricted(&s), titles(3..4));
    // And a later new item queues after the restored one.
    common::login(&mut s, "dev-a", 3_000, "late", "fake-pass");
    assert_eq!(
        restricted(&s),
        BTreeSet::from(["item-03".to_string(), "late".to_string()])
    );
}

fn a_clock_in_the_past_still_queues_after_everything<S: VaultStore>(mut s: S) {
    fill(&mut s, 3);
    common::login(&mut s, "dev-b", 10, "skewed", "fake-pass");
    // Not restricted (under 25), and the order is by entry, not by clock: fill to the limit.
    for i in 0..FREE_ACTIVE_ITEMS - 4 {
        common::login(&mut s, "dev-b", 5, &format!("more-{i}"), "fake-pass");
    }
    assert!(restricted(&s).is_empty());
    common::login(&mut s, "dev-b", 1, "last", "fake-pass");
    assert_eq!(restricted(&s), BTreeSet::from(["last".to_string()]));
}

#[test]
fn a_restored_position_survives_saving_and_reopening() {
    use vault_core::keys::VaultKeys;
    use vault_core::session::{Session, UnlockSecret};
    let _g = gate(Some(false));
    let store = |_: &VaultKeys| -> vault_core::Result<MemStore> { Ok(MemStore::new()) };
    let (mut a, _) = Session::create("fake master password", "dev-a", store).unwrap();
    a.write(1, |st, ctx| st.ensure_default_vault(ctx)).unwrap();
    let ids: Vec<String> = (0..FREE_ACTIVE_ITEMS + 1)
        .map(|i| {
            a.write(1_000, |st, _| {
                Ok(common::login(
                    st,
                    "dev-a",
                    1_000,
                    &format!("item-{i:02}"),
                    "fake-pass",
                ))
            })
            .unwrap()
        })
        .collect();
    a.write(2_000, |st, ctx| st.trash_item(ctx, &ids[3]))
        .unwrap();
    a.write(3_000, |st, ctx| st.restore_item(ctx, &ids[3]))
        .unwrap();
    let file = a.export_vault().unwrap().file;
    let b = Session::from_vault_file(
        &file,
        UnlockSecret::Password("fake master password"),
        "dev-b",
        &|_| None,
        store,
    )
    .unwrap();
    assert_eq!(restricted(b.store().unwrap()), titles(3..4));
}

fn editing_tags_of_a_restricted_item_is_refused<S: VaultStore>(mut s: S) {
    let ids = fill(&mut s, FREE_ACTIVE_ITEMS + 1);
    let ctx = common::ctx("dev-a", 2_000);
    let tag = s.create_tag(&ctx, "work", "#112233").unwrap().id;
    assert_eq!(
        s.add_tag(&ctx, &ids[FREE_ACTIVE_ITEMS], &tag).err(),
        Some(Error::ItemRestricted)
    );
    s.add_tag(&ctx, &ids[0], &tag).unwrap();
}

macro_rules! both_backends {
    ($($name:ident($active:expr)),* $(,)?) => {
        mod sqlcipher {
            use super::*;
            $(#[test] fn $name() { let _g = gate($active); super::$name(common::db()); })*
        }
        mod memory {
            use super::*;
            $(#[test] fn $name() { let _g = gate($active); super::$name(MemStore::new()); })*
        }
    };
}

/// An item imported past the quota is restricted from birth: it must still keep its latest
/// password as current and the earlier ones as history, and count as imported (not failed).
fn import_with_history_past_the_quota_keeps_the_current_password<S: VaultStore>(mut s: S) {
    use vault_core::import::{import_items, ImportItem};
    use vault_core::models::ItemType;
    use vault_core::ops::FieldInput;
    fill(&mut s, FREE_ACTIVE_ITEMS);
    let item = ImportItem {
        item_type: ItemType::Credential,
        preset_key: "credential".into(),
        title: "imported-26".into(),
        url: None,
        favorite: false,
        fields: vec![
            FieldInput::new("username", "text", "user@example.test", false),
            FieldInput::new("password", "password", "fake-new", true),
        ],
        note: String::new(),
        tags: Vec::new(),
        password_history: vec!["fake-old-1".into(), "fake-old-2".into()],
    };
    let r = import_items(&mut s, &common::ctx("dev-a", 2_000), &[item], false, None).unwrap();
    assert_eq!((r.imported, r.failed), (1, 0));
    let summary = s
        .list_items()
        .unwrap()
        .into_iter()
        .find(|i| i.title == "imported-26")
        .unwrap();
    assert!(summary.restricted);
    let detail = s.get_item(&summary.id).unwrap();
    let pw = detail.fields.iter().find(|f| f.kind == "password").unwrap();
    assert_eq!(&*s.reveal_field(&summary.id, &pw.id).unwrap(), "fake-new");
    let mut hist: Vec<String> = s
        .reveal_password_history(&summary.id)
        .unwrap()
        .into_iter()
        .map(|h| h.password.clone())
        .collect();
    hist.sort();
    assert_eq!(hist, ["fake-old-1", "fake-old-2"]);
    // Still not editable afterwards.
    let upd = ItemUpdate {
        title: Some("x".into()),
        ..Default::default()
    };
    assert!(matches!(
        s.update_item(&common::ctx("dev-a", 3_000), &summary.id, &upd),
        Err(Error::ItemRestricted)
    ));
}

both_backends!(
    import_with_history_past_the_quota_keeps_the_current_password(Some(false)),
    nothing_is_restricted_without_a_gate_or_with_premium(None),
    the_first_items_by_entry_stay_active(Some(false)),
    restricted_items_cannot_be_edited_but_can_be_trashed_and_deleted(Some(false)),
    the_trash_does_not_count_and_a_restore_goes_to_the_end(Some(false)),
    a_clock_in_the_past_still_queues_after_everything(Some(false)),
    editing_tags_of_a_restricted_item_is_refused(Some(false)),
);

/// A burst of creations (an import) keeps `queued_at == created_at`, so such a vault is not
/// forced onto the v10 wire format that older builds cannot read.
#[test]
fn an_import_burst_does_not_need_the_v10_format() {
    use vault_core::codec::encode_snapshot;
    let _g = gate(None);
    let mut s = MemStore::new();
    fill(&mut s, 30);
    let snap = s.snapshot().unwrap();
    assert!(snap.items.iter().all(|i| i.queued_at == i.created_at));
    assert!(encode_snapshot(&snap).unwrap().version < 10);
}
