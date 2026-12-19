//! 1Password `.1pux` export: a ZIP whose `export.data` entry is the JSON with every account,
//! vault and item (ADR 0057).
//!
//! Logins and passwords keep their history; cards, identities, documents, developer secrets,
//! databases, Wi-Fi routers and software licenses go to the matching category and everything else
//! becomes a credential with all its fields. Vault names become tags when there is more than one.
//! Items in the trash are skipped. Attached files are not imported.

use serde::Deserialize;
use zeroize::Zeroizing;

use super::mapping::{field, mark_archived, totp_field, Login, Secret};
use super::{zip, ImportItem, ImportPreview};
use crate::error::{Error, Result};
use crate::models::{InputKind, ItemType};
use crate::ops::FieldInput;

const DATA_ENTRY: &str = "export.data";

#[derive(Deserialize)]
struct Export {
    accounts: Vec<Account>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Account {
    vaults: Vec<Vault>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Vault {
    attrs: VaultAttrs,
    items: Vec<Entry>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VaultAttrs {
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Entry {
    fav_index: i64,
    state: Option<String>,
    trashed: bool,
    category_uuid: Option<String>,
    details: Details,
    overview: Overview,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Details {
    login_fields: Option<Vec<LoginField>>,
    notes_plain: Option<Secret>,
    sections: Option<Vec<Section>>,
    password_history: Option<Vec<History>>,
    /// Only items of the "Password" category.
    password: Option<Secret>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct LoginField {
    value: Option<Secret>,
    designation: Option<String>,
    field_type: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct History {
    value: Option<Secret>,
    time: i64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Section {
    fields: Option<Vec<SectionField>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SectionField {
    title: Option<String>,
    id: Option<String>,
    value: Value,
}

/// The value of a section field: an object with a single key naming its type. Attached files and
/// links to other items are left out.
#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Value {
    string: Option<Secret>,
    concealed: Option<Secret>,
    totp: Option<Secret>,
    url: Option<Secret>,
    phone: Option<Secret>,
    menu: Option<Secret>,
    gender: Option<Secret>,
    credit_card_type: Option<Secret>,
    credit_card_number: Option<Secret>,
    /// Unix seconds.
    date: Option<Lenient<i64>>,
    /// `YYYYMM`.
    month_year: Option<Lenient<u32>>,
    email: Option<Email>,
    address: Option<Lenient<Address>>,
    ssh_key: Option<SshKey>,
}

/// 1Password does not document the shape of these values: one that differs is left out instead of
/// failing the whole file. Not for secrets, which this would buffer without wiping.
#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Known(T),
    Other(serde::de::IgnoredAny),
}

impl<T> Lenient<T> {
    fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Other(_) => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Email {
    Plain(Secret),
    Full { email_address: Option<Secret> },
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Address {
    street: Option<String>,
    city: Option<String>,
    state: Option<String>,
    zip: Option<String>,
    country: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SshKey {
    private_key: Option<Secret>,
    metadata: Option<SshMetadata>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SshMetadata {
    public_key: Option<String>,
    fingerprint: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Overview {
    title: Option<String>,
    url: Option<String>,
    urls: Option<Vec<Url>>,
    tags: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Url {
    url: Option<String>,
}

fn text(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("")
}

fn hidden(value: &Option<Secret>) -> &str {
    value.as_ref().map_or("", |s| s.0.as_str())
}

/// Parse a `.1pux` file. A ZIP that is not one is [`Error::Corrupted`].
pub(super) fn parse(bytes: &[u8]) -> Result<ImportPreview> {
    let data = zip::entry(bytes, DATA_ENTRY)?;
    let export: Export = serde_json::from_slice(&data).map_err(|_| Error::Corrupted)?;
    let vaults = || export.accounts.iter().flat_map(|a| &a.vaults);
    let tag_vaults = vaults().count() > 1;
    let mut preview = ImportPreview::default();
    for vault in vaults() {
        let vault_tag = tag_vaults.then(|| text(&vault.attrs.name));
        for entry in &vault.items {
            if entry.trashed || matches!(entry.state.as_deref(), Some("trashed" | "deleted")) {
                preview.skipped_trashed += 1;
                continue;
            }
            match convert(entry, vault_tag) {
                Some(item) => preview.items.push(item),
                None => preview.skipped_invalid += 1,
            }
        }
    }
    Ok(preview)
}

fn category(uuid: &str) -> (ItemType, &'static str) {
    match uuid {
        "002" => (ItemType::Card, "card"),
        "003" => (ItemType::Note, "note"),
        // Identity, driver license, outdoor license, passport, social security number.
        "004" | "103" | "104" | "106" | "108" => (ItemType::Identity, "identity"),
        "100" => (ItemType::Credential, "software_license"),
        "102" => (ItemType::Database, "database"),
        "109" => (ItemType::Credential, "wifi"),
        // API credential, SSH key.
        "112" | "114" => (ItemType::DevSecret, "dev_secret"),
        _ => (ItemType::Credential, "credential"),
    }
}

fn tags(entry: &Entry, vault: Option<&str>) -> Vec<String> {
    let own = entry.overview.tags.iter().flatten().map(String::as_str);
    let mut tags: Vec<String> = Vec::new();
    for name in vault.into_iter().chain(own).map(str::trim) {
        if !name.is_empty() && !tags.iter().any(|t| t.eq_ignore_ascii_case(name)) {
            tags.push(name.to_string());
        }
    }
    if entry.state.as_deref() == Some("archived") {
        mark_archived(&mut tags);
    }
    tags
}

fn urls(overview: &Overview) -> Vec<String> {
    let listed = overview.urls.iter().flatten().map(|u| text(&u.url));
    let mut urls: Vec<String> = Vec::new();
    for url in std::iter::once(text(&overview.url)).chain(listed) {
        let url = url.trim();
        if !url.is_empty() && !urls.iter().any(|u| u == url) {
            urls.push(url.to_string());
        }
    }
    urls
}

fn history(details: &Details) -> Vec<String> {
    let mut old: Vec<&History> = details.password_history.iter().flatten().collect();
    old.sort_by_key(|h| h.time);
    old.iter()
        .map(|h| hidden(&h.value).to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// `YYYY-MM-DD` (UTC) of a Unix time.
fn date(seconds: i64) -> String {
    // Howard Hinnant's `civil_from_days`, with March as the first month of the year.
    let z = seconds.clamp(-1 << 40, 1 << 40).div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// `MM/YY` of a `YYYYMM` number; anything else is kept as written.
fn month_year(value: u32) -> String {
    let (year, month) = (value / 100, value % 100);
    if year < 1000 || !(1..=12).contains(&month) {
        return value.to_string();
    }
    format!("{month:02}/{:02}", year % 100)
}

fn address(a: &Address) -> String {
    [&a.street, &a.city, &a.state, &a.zip, &a.country]
        .into_iter()
        .map(|p| text(p).trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Name KovaKey uses for a field 1Password knows by its id. The Wi-Fi QR code and autofill rely
/// on these; other fields keep the label written in 1Password.
fn known(preset: &str, id: &str) -> Option<(&'static str, InputKind)> {
    Some(match (preset, id) {
        ("card", "cardholder") => ("Cardholder", InputKind::Text),
        ("card", "ccnum") => ("Card number", InputKind::CardNumber),
        ("card", "expiry") => ("Expiry", InputKind::Expiry),
        ("card", "cvv") => ("CVV", InputKind::Cvv),
        ("card", "pin") => ("PIN", InputKind::Pin),
        ("wifi", "network_name") => ("Network name", InputKind::Text),
        ("wifi", "wireless_password") => ("Password", InputKind::Password),
        ("wifi", "wireless_security") => ("Security", InputKind::Text),
        ("software_license", "reg_code") => ("License key", InputKind::Key),
        ("software_license", "reg_name") => ("Licensed to", InputKind::Text),
        ("database", "password") => ("Password", InputKind::Password),
        ("dev_secret", "credential") => ("API key", InputKind::Key),
        _ => return None,
    })
}

/// Fields written for one section field; more than one only for SSH keys.
fn section_fields(preset: &str, raw: &SectionField) -> Vec<FieldInput> {
    let id = text(&raw.id);
    let label = [text(&raw.title).trim(), id.trim(), "Field"]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("Field");
    let (name, known_kind) = match known(preset, id) {
        Some((name, kind)) => (name, Some(kind)),
        None => (label, None),
    };
    let v = &raw.value;
    if let Some(key) = &v.ssh_key {
        let meta = key.metadata.as_ref();
        return [
            field("Private key", InputKind::Key, hidden(&key.private_key)),
            field(
                "Public key",
                InputKind::Text,
                meta.map_or("", |m| text(&m.public_key)),
            ),
            field(
                "Fingerprint",
                InputKind::Text,
                meta.map_or("", |m| text(&m.fingerprint)),
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
    }
    if let Some(totp) = &v.totp {
        return totp_field(totp.0.trim()).into_iter().collect();
    }

    let owned;
    let (value, kind, secret): (&str, InputKind, bool) = if let Some(s) = &v.concealed {
        (&s.0, InputKind::Text, true)
    } else if let Some(s) = &v.credit_card_number {
        (&s.0, InputKind::CardNumber, false)
    } else if let Some(s) = &v.url {
        (&s.0, InputKind::Url, false)
    } else if let Some(s) = &v.phone {
        (&s.0, InputKind::Phone, false)
    } else if let Some(email) = &v.email {
        let address = match email {
            Email::Plain(s) => s.0.as_str(),
            Email::Full { email_address } => hidden(email_address),
        };
        (address, InputKind::Email, false)
    } else if let Some(&seconds) = v.date.as_ref().and_then(Lenient::known) {
        owned = Zeroizing::new(date(seconds));
        (&owned, InputKind::Date, false)
    } else if let Some(&value) = v.month_year.as_ref().and_then(Lenient::known) {
        owned = Zeroizing::new(month_year(value));
        (&owned, InputKind::Text, false)
    } else if let Some(a) = v.address.as_ref().and_then(Lenient::known) {
        owned = Zeroizing::new(address(a));
        (&owned, InputKind::Text, false)
    } else {
        let s = [&v.string, &v.menu, &v.gender, &v.credit_card_type]
            .into_iter()
            .map(hidden)
            .find(|s| !s.is_empty())
            .unwrap_or("");
        (s, InputKind::Text, false)
    };
    let kind = known_kind.unwrap_or(kind);
    field(name, kind, value)
        .map(|mut f| {
            f.is_secret |= secret;
            f
        })
        .into_iter()
        .collect()
}

/// Web form field marked `designation`, or the first one of `field_types` when none is marked.
fn login_value<'a>(details: &'a Details, designation: &str, field_types: &[&str]) -> &'a str {
    let fields = || details.login_fields.iter().flatten();
    fields()
        .find(|f| f.designation.as_deref() == Some(designation))
        .or_else(|| {
            fields().find(|f| {
                f.designation.as_deref().unwrap_or("").is_empty()
                    && field_types.contains(&text(&f.field_type))
                    && !hidden(&f.value).is_empty()
            })
        })
        .map_or("", |f| hidden(&f.value))
}

fn convert(entry: &Entry, vault: Option<&str>) -> Option<ImportItem> {
    let uuid = text(&entry.category_uuid);
    let (item_type, preset_key) = category(uuid);
    let details = &entry.details;
    let title = text(&entry.overview.title);
    let note = hidden(&details.notes_plain);
    let favorite = entry.fav_index > 0;
    let username = login_value(details, "username", &["E", "T"]);
    let password = Some(login_value(details, "password", &["P"]))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| hidden(&details.password));
    let sections = details
        .sections
        .iter()
        .flatten()
        .flat_map(|s| s.fields.iter().flatten());
    let mut fields: Vec<FieldInput> = sections
        .flat_map(|f| section_fields(preset_key, f))
        .collect();

    if preset_key == "credential" {
        // The first one-time code goes in its usual place.
        let totp = fields
            .iter()
            .position(|f| f.kind == InputKind::Totp.as_str())
            .map(|i| Zeroizing::new(fields.remove(i).value.clone()))
            .unwrap_or_default();
        return Login {
            title: title.to_string(),
            urls: urls(&entry.overview),
            username: username.to_string(),
            password: Zeroizing::new(password.to_string()),
            totp,
            note: Zeroizing::new(note.to_string()),
            favorite,
            extra: fields,
            tags: tags(entry, vault),
            password_history: history(details),
        }
        .into_item();
    }

    let mut login: Vec<FieldInput> = [
        field("Username", InputKind::Text, username),
        field("Password", InputKind::Password, password),
    ]
    .into_iter()
    .flatten()
    .collect();
    login.append(&mut fields);
    let mut fields = login;
    let mut urls = urls(&entry.overview).into_iter();
    let url = urls.next();
    fields.extend(urls.filter_map(|u| field("Website", InputKind::Url, &u)));

    let title = title.trim();
    if title.is_empty() && url.is_none() && fields.is_empty() && note.trim().is_empty() {
        return None;
    }
    Some(ImportItem {
        item_type,
        preset_key: preset_key.to_string(),
        title: if title.is_empty() { "Untitled" } else { title }.to_string(),
        url,
        favorite,
        fields,
        note: note.to_string(),
        tags: tags(entry, vault),
        password_history: history(details),
    })
}
