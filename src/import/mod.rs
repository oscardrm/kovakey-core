//! Importers for other password managers (ADR 0005). Parsing and mapping live here so every UI
//! shares them; UIs only pick a file, show the [`ImportPreview`] and call [`import_items`].
//!
//! [`parse`] recognizes Enpass JSON, KovaKey JSON, Bitwarden (CSV and JSON), 1Password `.1pux`
//! and the password CSV of Chrome/Edge, Firefox, Safari and 1Password; encrypted KovaKey files go through
//! [`kovakey::parse_encrypted`]. Values are never logged: every type holding imported secrets
//! redacts its `Debug` output and is wiped on drop.

mod bitwarden;
mod csv;
mod csv_formats;
mod detect;
pub mod enpass;
pub mod kovakey;
mod mapping;
mod onepux;
mod zip;

pub use detect::{parse, ImportFormat};

#[cfg(test)]
mod format_tests;
#[cfg(test)]
mod onepux_tests;

use std::collections::{HashMap, HashSet};
use std::fmt;

use zeroize::Zeroize;

use crate::error::Result;
use crate::models::{BlockKind, ItemType};
use crate::ops::{BlockInput, FieldInput, NewItem, VaultStore, WriteCtx};

/// Largest input accepted (bytes). Bigger files are rejected before parsing.
pub const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;

/// Tag color for tags created from imported folders.
const IMPORT_TAG_COLOR: &str = "#64748B";

/// One item ready to be written to the vault.
#[derive(Clone)]
pub struct ImportItem {
    /// Item type.
    pub item_type: ItemType,
    /// Key of the built-in preset category to file the item under (e.g. `credential`).
    pub preset_key: String,
    /// Title (never empty).
    pub title: String,
    /// Main URL.
    pub url: Option<String>,
    /// Favorite flag.
    pub favorite: bool,
    /// Fields in display order (empty values already dropped).
    pub fields: Vec<FieldInput>,
    /// Free-text note, if any.
    pub note: String,
    /// Names of tags to assign (created when missing).
    pub tags: Vec<String>,
    /// Previous values of the main password, oldest first (excludes the current value).
    pub password_history: Vec<String>,
}

impl fmt::Debug for ImportItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportItem")
            .field("item_type", &self.item_type)
            .field("title", &self.title)
            .field("fields", &self.fields.len())
            .field("note", &"<redacted>")
            .field("password_history", &self.password_history.len())
            .finish()
    }
}

impl Drop for ImportItem {
    fn drop(&mut self) {
        self.note.zeroize();
        for p in &mut self.password_history {
            p.zeroize();
        }
    }
}

impl ImportItem {
    /// Whether `other` would be written exactly like this item.
    fn same_content(&self, other: &Self) -> bool {
        self.item_type == other.item_type
            && self.title == other.title
            && self.url == other.url
            && self.note == other.note
            && self.tags == other.tags
            && self.preset_key == other.preset_key
            && self.favorite == other.favorite
            && self.password_history == other.password_history
            && self.fields.len() == other.fields.len()
            && self.fields.iter().zip(&other.fields).all(|(a, b)| {
                a.name == b.name
                    && a.kind == b.kind
                    && a.value == b.value
                    && a.is_secret == b.is_secret
            })
    }

    /// Identity used to detect duplicates: lower-cased title, URL and first plain
    /// username / e-mail value. Secrets are never part of it.
    pub fn duplicate_key(&self) -> DuplicateKey {
        let user = self
            .fields
            .iter()
            .find(|f| !f.is_secret && (f.kind == "text" || f.kind == "email"))
            .map(|f| f.value.as_str());
        DuplicateKey::new(&self.title, self.url.as_deref(), user)
    }
}

/// Normalized `(title, url, username)` triple. See [`ImportItem::duplicate_key`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DuplicateKey(String, String, String);

impl DuplicateKey {
    fn new(title: &str, url: Option<&str>, user: Option<&str>) -> Self {
        let n = |s: &str| s.trim().to_lowercase();
        Self(n(title), n(url.unwrap_or("")), n(user.unwrap_or("")))
    }
}

/// Result of parsing a file: nothing has been written yet.
#[derive(Debug, Default)]
pub struct ImportPreview {
    /// Items that can be imported.
    pub items: Vec<ImportItem>,
    /// Entries skipped because they were in the source app's trash.
    pub skipped_trashed: u32,
    /// Entries skipped because they had no usable content.
    pub skipped_invalid: u32,
    /// Passkeys present in the file that are not imported.
    pub skipped_passkeys: u32,
}

/// Outcome of [`import_items`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Items written.
    pub imported: u32,
    /// Items skipped because the vault (or the file itself) already had the same one.
    pub skipped_duplicates: u32,
    /// Items that failed to write.
    pub failed: u32,
    /// Tags created.
    pub tags_created: u32,
}

/// Entries of one file seen so far, grouped by [`DuplicateKey`].
///
/// An entry repeats an earlier one only when its whole content is the same: two entries of a file
/// with equal title, address and username but, say, different passwords are both kept.
#[derive(Default)]
struct Seen<'a>(HashMap<DuplicateKey, Vec<&'a ImportItem>>);

impl<'a> Seen<'a> {
    fn insert(&mut self, item: &'a ImportItem) -> bool {
        let same = self.0.entry(item.duplicate_key()).or_default();
        if same.iter().any(|other| other.same_content(item)) {
            return false;
        }
        same.push(item);
        true
    }
}

/// Indices (into `items`) of items that already exist in the vault or repeat an earlier entry.
pub fn find_duplicates<S: VaultStore>(store: &S, items: &[ImportItem]) -> Result<Vec<usize>> {
    let existing = existing_keys(store)?;
    let mut seen = Seen::default();
    let mut dup = Vec::new();
    for (i, item) in items.iter().enumerate() {
        if existing.contains(&item.duplicate_key()) || !seen.insert(item) {
            dup.push(i);
        }
    }
    Ok(dup)
}

fn existing_keys<S: VaultStore>(store: &S) -> Result<HashSet<DuplicateKey>> {
    let mut keys = HashSet::new();
    for s in store.list_items()? {
        let d = store.get_item(&s.id)?;
        let user = d
            .fields
            .iter()
            .find(|f| !f.is_secret && (f.kind == "text" || f.kind == "email"))
            .and_then(|f| f.value.as_deref());
        keys.insert(DuplicateKey::new(&s.title, s.url.as_deref(), user));
    }
    Ok(keys)
}

/// Write `items` into the vault. With `skip_duplicates`, items matching an existing one (or an
/// earlier item of the list) are left out. A failing item is counted and does not abort the rest.
/// `vault_id` is the vault the items go to (`None` = the default vault).
pub fn import_items<S: VaultStore>(
    store: &mut S,
    ctx: &WriteCtx<'_>,
    items: &[ImportItem],
    skip_duplicates: bool,
    vault_id: Option<&str>,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    let existing = if skip_duplicates {
        existing_keys(store)?
    } else {
        HashSet::new()
    };
    let categories = store.list_categories()?;
    let mut tags = store.list_tags()?;
    let mut seen = Seen::default();

    for item in items {
        if skip_duplicates && (existing.contains(&item.duplicate_key()) || !seen.insert(item)) {
            report.skipped_duplicates += 1;
            continue;
        }
        let category_id = categories
            .iter()
            .find(|c| c.preset.as_deref() == Some(item.preset_key.as_str()))
            .map(|c| c.id.clone());
        match write_item(
            store,
            ctx,
            item,
            category_id,
            vault_id,
            &mut tags,
            &mut report,
        ) {
            Ok(()) => report.imported += 1,
            Err(_) => report.failed += 1,
        }
    }
    Ok(report)
}

fn write_item<S: VaultStore>(
    store: &mut S,
    ctx: &WriteCtx<'_>,
    item: &ImportItem,
    category_id: Option<String>,
    vault_id: Option<&str>,
    tags: &mut Vec<crate::models::Tag>,
    report: &mut ImportReport,
) -> Result<()> {
    let mut new = NewItem::new(item.item_type, &item.title);
    new.url = item.url.clone();
    new.category_id = category_id;
    new.vault_id = vault_id.map(str::to_string);
    new.favorite = item.favorite;
    new.fields = item.fields.clone();
    if !item.note.trim().is_empty() {
        new.blocks = vec![BlockInput {
            id: None,
            kind: BlockKind::RichText,
            language: None,
            content: item.note.clone(),
            image_id: None,
        }];
    }

    // Password history: the item is created with its current password and the earlier values are
    // stored as history in the same transaction. Replaying them as updates would fail for an item
    // born restricted by the free quota (ADR 0054) and lose the current password.
    let mut history: Vec<String> = Vec::new();
    if let Some(f) = item.fields.iter().find(|f| f.kind == "password") {
        let mut chain: Vec<String> = item.password_history.clone();
        chain.push(f.value.clone());
        chain.dedup();
        chain.pop();
        history = chain;
    }

    let id = store.create_item_with_history(ctx, &new, &history)?;

    for name in &item.tags {
        let tag = match tags.iter().find(|t| t.name.eq_ignore_ascii_case(name)) {
            Some(t) => t.clone(),
            None => {
                let t = store.create_tag(ctx, name, IMPORT_TAG_COLOR)?;
                report.tags_created += 1;
                tags.push(t.clone());
                t
            }
        };
        store.add_tag(ctx, &id, &tag.id)?;
    }
    Ok(())
}
