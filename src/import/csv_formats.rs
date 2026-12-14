//! CSV exports of Chrome/Edge, Firefox, Safari, 1Password and Bitwarden. Columns are found by their header
//! name (any order, any letter case); unknown columns are ignored.

use zeroize::Zeroizing;

use super::csv::{self, Record};
use super::mapping::{field, mark_archived, Login};
use super::{ImportFormat, ImportItem, ImportPreview};
use crate::error::{Error, Result};
use crate::models::{InputKind, ItemType};
use crate::ops::FieldInput;

/// Firefox stores its own account session as a "login"; it is not a password of the user's.
const FIREFOX_ACCOUNT_URL: &str = "chrome://FirefoxAccounts";

struct Header(Vec<String>);

impl Header {
    fn index(&self, name: &str) -> Option<usize> {
        self.0.iter().position(|h| h == name)
    }

    fn has(&self, names: &[&str]) -> bool {
        names.iter().all(|n| self.index(n).is_some())
    }

    fn get<'a>(&self, row: &'a Record, name: &str) -> &'a str {
        self.index(name)
            .and_then(|i| row.get(i))
            .map_or("", |c| c.as_str())
    }
}

/// Which export a header row belongs to. Order matters: the most specific columns go first.
fn detect(header: &Header) -> Option<ImportFormat> {
    if header.has(&["type", "name", "login_uri", "login_password"]) {
        Some(ImportFormat::BitwardenCsv)
    } else if header.has(&["url", "username", "password", "formactionorigin"])
        || header.has(&["url", "username", "password", "httprealm"])
    {
        Some(ImportFormat::Firefox)
    } else if header.has(&["title", "url", "username", "password", "archived"]) {
        Some(ImportFormat::OnePasswordCsv)
    } else if header.has(&["title", "url", "username", "password"]) && !header.has(&["type"]) {
        // (KovaKey's own CSV export also has these columns, plus `type`; reading it as Safari
        // would silently drop its one-time codes and tags.)
        Some(ImportFormat::Safari)
    } else if header.has(&["name", "url", "username", "password"]) {
        Some(ImportFormat::Chrome)
    } else {
        None
    }
}

/// Parse a CSV export. An unrecognized header row is [`Error::Corrupted`].
pub(super) fn parse(text: &str) -> Result<(ImportFormat, ImportPreview)> {
    let mut rows = csv::records(text)?.into_iter();
    let header = Header(
        rows.next()
            .ok_or(Error::Corrupted)?
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect(),
    );
    let format = detect(&header).ok_or(Error::Corrupted)?;
    let mut preview = ImportPreview::default();
    for row in rows {
        // 1Password pads its export with rows of nothing but commas.
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let item = match format {
            ImportFormat::BitwardenCsv => bitwarden(&header, &row),
            ImportFormat::OnePasswordCsv => onepassword(&header, &row),
            _ => browser(format, &header, &row),
        };
        match item {
            Some(item) => preview.items.push(item),
            None => preview.skipped_invalid += 1,
        }
    }
    Ok((format, preview))
}

fn secret(value: &str) -> Zeroizing<String> {
    Zeroizing::new(value.to_string())
}

fn browser(format: ImportFormat, header: &Header, row: &Record) -> Option<ImportItem> {
    let get = |name| header.get(row, name);
    let (title, note, totp) = match format {
        ImportFormat::Safari => (get("title"), get("notes"), get("otpauth")),
        ImportFormat::Firefox => ("", "", ""),
        _ => (get("name"), get("note"), ""),
    };
    let url = get("url");
    if url == FIREFOX_ACCOUNT_URL {
        return None;
    }
    Login {
        title: title.to_string(),
        urls: vec![url.to_string()],
        username: get("username").to_string(),
        password: secret(get("password")),
        totp: secret(totp),
        note: secret(note),
        ..Login::default()
    }
    .into_item()
}

fn onepassword(header: &Header, row: &Record) -> Option<ImportItem> {
    let get = |name| header.get(row, name);
    let is_true = |name| get(name).trim().eq_ignore_ascii_case("true");
    let mut tags: Vec<String> = get("tags")
        .split(';')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if is_true("archived") {
        mark_archived(&mut tags);
    }
    Login {
        title: get("title").to_string(),
        urls: vec![get("url").to_string()],
        username: get("username").to_string(),
        password: secret(get("password")),
        totp: secret(get("otpauth")),
        note: secret(get("notes")),
        favorite: is_true("favorite"),
        tags,
        ..Login::default()
    }
    .into_item()
}

/// Bitwarden joins the addresses of a login with commas in one cell. Split only when every piece
/// looks like an address, so a URL that contains commas stays whole.
fn split_uris(cell: &str) -> Vec<String> {
    let pieces: Vec<&str> = cell.split(',').map(str::trim).collect();
    let is_address = |p: &&str| !p.contains(' ') && (p.contains("://") || p.contains('.'));
    if pieces.iter().all(is_address) {
        pieces.into_iter().map(str::to_string).collect()
    } else {
        vec![cell.to_string()]
    }
}

/// Custom fields arrive as `name: value` lines. The CSV does not say which were hidden, so they
/// are all imported as secret.
fn custom_fields(cell: &str) -> Vec<FieldInput> {
    let mut fields: Vec<(String, Zeroizing<String>)> = Vec::new();
    for line in cell.lines() {
        match line.split_once(": ") {
            Some((name, value)) => fields.push((name.to_string(), secret(value))),
            None => match fields.last_mut() {
                // Continuation of a multi-line value.
                Some((_, value)) => {
                    // Sized up front: growing would leave unwiped copies of the value behind.
                    let mut joined =
                        Zeroizing::new(String::with_capacity(value.len() + 1 + line.len()));
                    joined.push_str(value);
                    joined.push('\n');
                    joined.push_str(line);
                    *value = joined;
                }
                None if !line.trim().is_empty() => {
                    fields.push(("Field".to_string(), secret(line)));
                }
                None => {}
            },
        }
    }
    fields
        .iter()
        .filter_map(|(name, value)| {
            // A field without a name would make the whole item fail to save.
            let name = Some(name.trim())
                .filter(|n| !n.is_empty())
                .unwrap_or("Field");
            field(name, InputKind::Text, value).map(|mut f| {
                f.is_secret = true;
                f
            })
        })
        .collect()
}

fn bitwarden(header: &Header, row: &Record) -> Option<ImportItem> {
    let get = |name| header.get(row, name);
    // Organization exports have `collections` where personal ones have `folder`.
    // A folder name may contain commas; only the collections cell is a list.
    let mut tags: Vec<String> = std::iter::once(get("folder"))
        .chain(get("collections").split(','))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    // Only in exports of recent Bitwarden versions.
    if !get("archiveddate").trim().is_empty() {
        mark_archived(&mut tags);
    }
    let favorite = get("favorite").trim() == "1";
    let extra = custom_fields(get("fields"));

    let kind = get("type").trim().to_ascii_lowercase();
    if kind == "note" || kind == "securenote" {
        let title = get("name").trim();
        let note = get("notes");
        if title.is_empty() && note.trim().is_empty() && extra.is_empty() {
            return None;
        }
        return Some(ImportItem {
            item_type: ItemType::Note,
            preset_key: "note".to_string(),
            title: if title.is_empty() { "Untitled" } else { title }.to_string(),
            url: None,
            favorite,
            fields: extra,
            note: note.to_string(),
            tags,
            password_history: Vec::new(),
        });
    }
    Login {
        title: get("name").to_string(),
        urls: split_uris(get("login_uri")),
        username: get("login_username").to_string(),
        password: secret(get("login_password")),
        totp: secret(get("login_totp")),
        note: secret(get("notes")),
        favorite,
        extra,
        tags,
        password_history: Vec::new(),
    }
    .into_item()
}
