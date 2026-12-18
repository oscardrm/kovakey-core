//! Bitwarden unencrypted JSON export (personal or organization).
//!
//! Logins, secure notes, cards, identities and SSH keys are imported; folders and collections
//! become tags. Items in the trash are skipped. Passkeys and attachments are not imported: the
//! passkeys are counted so the UI can say so.

use serde::de::IgnoredAny;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::mapping::{field, mark_archived, Login};
use super::{ImportItem, ImportPreview};
use crate::error::{Error, Result};
use crate::models::{InputKind, ItemType};
use crate::ops::FieldInput;

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Export {
    encrypted: bool,
    folders: Vec<Named>,
    collections: Vec<Named>,
    items: Vec<Entry>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Named {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    notes: Option<Secret>,
    favorite: bool,
    folder_id: Option<String>,
    collection_ids: Option<Vec<String>>,
    deleted_date: Option<String>,
    archived_date: Option<String>,
    fields: Option<Vec<Custom>>,
    login: Option<RawLogin>,
    card: Option<Card>,
    identity: Option<Identity>,
    ssh_key: Option<SshKey>,
    password_history: Option<Vec<History>>,
}

/// A string that is wiped on drop.
#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct Secret(String);

#[derive(Deserialize, Default)]
#[serde(default)]
struct Custom {
    name: Option<String>,
    value: Option<Secret>,
    #[serde(rename = "type")]
    kind: u8,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawLogin {
    uris: Option<Vec<Uri>>,
    username: Option<String>,
    password: Option<Secret>,
    totp: Option<Secret>,
    fido2_credentials: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Card {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<Secret>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<Secret>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Identity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Option<Secret>,
    username: Option<String>,
    passport_number: Option<Secret>,
    license_number: Option<Secret>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SshKey {
    private_key: Option<Secret>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct History {
    last_used_date: Option<String>,
    password: Option<Secret>,
}

fn text(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("")
}

fn hidden(value: &Option<Secret>) -> &str {
    value.as_ref().map_or("", |s| s.0.as_str())
}

/// Parse an export. A password- or account-encrypted one is [`Error::UnsupportedVersion`].
pub(super) fn parse(bytes: &[u8]) -> Result<ImportPreview> {
    let export: Export = serde_json::from_slice(bytes).map_err(|_| Error::Corrupted)?;
    if export.encrypted {
        return Err(Error::UnsupportedVersion);
    }
    let mut preview = ImportPreview::default();
    for entry in &export.items {
        if entry.deleted_date.is_some() {
            preview.skipped_trashed += 1;
            continue;
        }
        if let Some(passkeys) = entry
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_ref())
        {
            preview.skipped_passkeys += passkeys.len() as u32;
        }
        match convert(entry, &export) {
            Some(item) => preview.items.push(item),
            None => preview.skipped_invalid += 1,
        }
    }
    Ok(preview)
}

fn tags(entry: &Entry, export: &Export) -> Vec<String> {
    let folder = entry.folder_id.iter().map(|id| (id, &export.folders));
    let collections = entry
        .collection_ids
        .iter()
        .flatten()
        .map(|id| (id, &export.collections));
    let mut tags: Vec<String> = Vec::new();
    for (id, list) in folder.chain(collections) {
        let name = list
            .iter()
            .find(|n| n.id.as_ref() == Some(id))
            .map(|n| text(&n.name).trim())
            .unwrap_or("");
        if !name.is_empty() && !tags.iter().any(|t| t.eq_ignore_ascii_case(name)) {
            tags.push(name.to_string());
        }
    }
    if entry.archived_date.is_some() {
        mark_archived(&mut tags);
    }
    tags
}

fn custom_fields(entry: &Entry) -> Vec<FieldInput> {
    entry
        .fields
        .iter()
        .flatten()
        .filter_map(|f| {
            // 1 = hidden. 3 = linked to another field: it has no value of its own.
            if f.kind == 3 {
                return None;
            }
            let name = Some(text(&f.name).trim())
                .filter(|n| !n.is_empty())
                .unwrap_or("Field");
            field(name, InputKind::Text, hidden(&f.value)).map(|mut out| {
                out.is_secret = f.kind == 1;
                out
            })
        })
        .collect()
}

fn history(entry: &Entry) -> Vec<String> {
    let mut old: Vec<&History> = entry.password_history.iter().flatten().collect();
    // ISO 8601 dates sort as text.
    old.sort_by(|a, b| a.last_used_date.cmp(&b.last_used_date));
    old.iter()
        .map(|h| hidden(&h.password).to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// `MM/YY` from Bitwarden's separate month and year.
fn expiry(month: &str, year: &str) -> String {
    let (month, year) = (month.trim(), year.trim());
    if month.is_empty() || year.is_empty() {
        return [month, year].concat();
    }
    let short = year.get(year.len().saturating_sub(2)..).unwrap_or(year);
    format!("{month:0>2}/{short}")
}

fn card_fields(card: &Card) -> Vec<FieldInput> {
    let expires = expiry(text(&card.exp_month), text(&card.exp_year));
    [
        field("Cardholder", InputKind::Text, text(&card.cardholder_name)),
        field("Card number", InputKind::CardNumber, hidden(&card.number)),
        field("Expiry", InputKind::Expiry, &expires),
        field("CVV", InputKind::Cvv, hidden(&card.code)),
        field("Brand", InputKind::Text, text(&card.brand)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn identity_fields(id: &Identity) -> Vec<FieldInput> {
    let full_name = [&id.title, &id.first_name, &id.middle_name, &id.last_name]
        .into_iter()
        .map(|p| text(p).trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let address = [&id.address1, &id.address2, &id.address3]
        .into_iter()
        .map(|p| text(p).trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    [
        field("Full name", InputKind::Text, &full_name),
        field("National ID", InputKind::Key, hidden(&id.ssn)),
        field(
            "Document number",
            InputKind::Key,
            hidden(&id.passport_number),
        ),
        field("License number", InputKind::Key, hidden(&id.license_number)),
        field("Username", InputKind::Text, text(&id.username)),
        field("Email", InputKind::Email, text(&id.email)),
        field("Phone", InputKind::Phone, text(&id.phone)),
        field("Company", InputKind::Text, text(&id.company)),
        field("Address", InputKind::Text, &address),
        field("City", InputKind::Text, text(&id.city)),
        field("State", InputKind::Text, text(&id.state)),
        field("Postal code", InputKind::Text, text(&id.postal_code)),
        field("Country", InputKind::Text, text(&id.country)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn ssh_fields(key: &SshKey) -> Vec<FieldInput> {
    [
        field("Private key", InputKind::Key, hidden(&key.private_key)),
        field("Public key", InputKind::Text, text(&key.public_key)),
        field("Fingerprint", InputKind::Text, text(&key.key_fingerprint)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn convert(entry: &Entry, export: &Export) -> Option<ImportItem> {
    let (item_type, preset_key, mut fields) = match entry.kind {
        1 => return login(entry, export),
        2 => (ItemType::Note, "note", Vec::new()),
        3 => {
            let fields = entry.card.as_ref().map(card_fields).unwrap_or_default();
            (ItemType::Card, "card", fields)
        }
        4 => {
            let fields = entry
                .identity
                .as_ref()
                .map(identity_fields)
                .unwrap_or_default();
            (ItemType::Identity, "identity", fields)
        }
        5 => {
            let fields = entry.ssh_key.as_ref().map(ssh_fields).unwrap_or_default();
            (ItemType::DevSecret, "dev_secret", fields)
        }
        _ => return None,
    };
    fields.extend(custom_fields(entry));
    let name = text(&entry.name).trim();
    let note = hidden(&entry.notes);
    if name.is_empty() && note.trim().is_empty() && fields.is_empty() {
        return None;
    }
    Some(ImportItem {
        item_type,
        preset_key: preset_key.to_string(),
        title: if name.is_empty() { "Untitled" } else { name }.to_string(),
        url: None,
        favorite: entry.favorite,
        fields,
        note: note.to_string(),
        tags: tags(entry, export),
        password_history: Vec::new(),
    })
}

fn login(entry: &Entry, export: &Export) -> Option<ImportItem> {
    let empty = RawLogin::default();
    let raw = entry.login.as_ref().unwrap_or(&empty);
    Login {
        title: text(&entry.name).to_string(),
        urls: raw
            .uris
            .iter()
            .flatten()
            .map(|u| text(&u.uri).to_string())
            .collect(),
        username: text(&raw.username).to_string(),
        password: Zeroizing::new(hidden(&raw.password).to_string()),
        totp: Zeroizing::new(hidden(&raw.totp).to_string()),
        note: Zeroizing::new(hidden(&entry.notes).to_string()),
        favorite: entry.favorite,
        extra: custom_fields(entry),
        tags: tags(entry, export),
        password_history: history(entry),
    }
    .into_item()
}
