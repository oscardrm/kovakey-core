//! Login mapping shared by the browser and Bitwarden importers.

use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::ImportItem;
use crate::autofill;
use crate::models::{InputKind, ItemType};
use crate::ops::FieldInput;
use crate::totp::Totp;

/// Tag given to entries that were archived in 1Password or Bitwarden: KovaKey has no archive, and
/// dropping them would lose passwords without the user noticing.
const ARCHIVED_TAG: &str = "Archived";

pub(super) fn mark_archived(tags: &mut Vec<String>) {
    if !tags.iter().any(|t| t.eq_ignore_ascii_case(ARCHIVED_TAG)) {
        tags.push(ARCHIVED_TAG.to_string());
    }
}

/// A deserialized string that is wiped on drop.
#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub(super) struct Secret(pub String);

/// A login as read from an export, before mapping. Secrets are wiped on drop.
#[derive(Default)]
pub(super) struct Login {
    pub title: String,
    /// Every address of the login; the first one becomes the item's URL.
    pub urls: Vec<String>,
    pub username: String,
    pub password: Zeroizing<String>,
    pub totp: Zeroizing<String>,
    pub note: Zeroizing<String>,
    pub favorite: bool,
    /// Extra fields, appended after the standard ones.
    pub extra: Vec<FieldInput>,
    pub tags: Vec<String>,
    /// Previous passwords, oldest first.
    pub password_history: Vec<String>,
}

/// Field named `name` of `kind`, or `None` when `value` is blank. Values are kept as written.
pub(super) fn field(name: &str, kind: InputKind, value: &str) -> Option<FieldInput> {
    (!value.trim().is_empty())
        .then(|| FieldInput::new(name, kind.as_str(), value, kind.secret_by_default()))
}

/// The one-time-code field. A value the authenticator can't read (e.g. `steam://`) is kept as a
/// secret text field instead, so nothing is lost and nothing shows a broken code.
pub(super) fn totp_field(value: &str) -> Option<FieldInput> {
    let kind = if Totp::parse_input(value).is_ok() {
        InputKind::Totp
    } else {
        InputKind::Text
    };
    field("One-time code", kind, value).map(|mut f| {
        f.is_secret = true;
        f
    })
}

/// Turn Chrome's `android://<certificate hash>@<package>/` into the core's app link, which
/// autofill matches. Other addresses are returned unchanged.
pub(super) fn normalize_url(url: &str) -> String {
    let url = url.trim();
    url.strip_prefix("android://")
        .and_then(|rest| rest.split_once('@'))
        .and_then(|(_, package)| autofill::app_uri(package.trim_end_matches('/')))
        .unwrap_or_else(|| url.to_string())
}

/// Host of a URL, used as the title of exports that have none (Firefox).
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    host.strip_prefix("www.").unwrap_or(host)
}

impl Login {
    /// The item to write, or `None` when the entry holds nothing worth keeping.
    pub(super) fn into_item(mut self) -> Option<ImportItem> {
        let mut urls = self
            .urls
            .iter()
            .map(|u| normalize_url(u))
            .filter(|u| !u.is_empty());
        let url = urls.next();

        let mut fields: Vec<FieldInput> = [
            field("Username", InputKind::Text, self.username.trim()),
            field("Password", InputKind::Password, &self.password),
            totp_field(self.totp.trim()),
        ]
        .into_iter()
        .flatten()
        .collect();
        fields.extend(urls.filter_map(|u| field("Website", InputKind::Url, &u)));
        fields.append(&mut self.extra);

        let title = self.title.trim();
        if title.is_empty() && url.is_none() && fields.is_empty() && self.note.trim().is_empty() {
            return None;
        }
        let title = [title, url.as_deref().map_or("", host), self.username.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("Untitled")
            .to_string();

        Some(ImportItem {
            item_type: ItemType::Credential,
            preset_key: "credential".to_string(),
            title,
            url,
            favorite: self.favorite,
            fields,
            note: core::mem::take(&mut *self.note),
            tags: core::mem::take(&mut self.tags),
            password_history: core::mem::take(&mut self.password_history),
        })
    }
}
