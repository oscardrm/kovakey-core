//! Format detection: one entry point for every export that needs no password.

use serde::de::IgnoredAny;
use serde::Deserialize;

use super::{
    bitwarden, csv_formats, enpass, kovakey, onepux, zip, ImportPreview, MAX_IMPORT_BYTES,
};
use crate::error::{Error, Result};
use crate::export::DOC_FORMAT;

/// Export a file was recognized as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// Enpass JSON.
    Enpass,
    /// KovaKey plaintext JSON.
    KovaKey,
    /// Chrome, Edge and other Chromium browsers (CSV).
    Chrome,
    /// Firefox (CSV).
    Firefox,
    /// Safari / Apple Passwords (CSV).
    Safari,
    /// 1Password (CSV).
    OnePasswordCsv,
    /// 1Password (`.1pux`).
    OnePasswordPux,
    /// Bitwarden (CSV).
    BitwardenCsv,
    /// Bitwarden (unencrypted JSON).
    BitwardenJson,
}

/// Top-level keys that tell the JSON exports apart. Values are skipped, not kept.
#[derive(Deserialize)]
struct Probe {
    format: Option<String>,
    encrypted: Option<bool>,
    items: Option<Vec<ProbeItem>>,
}

#[derive(Deserialize)]
struct ProbeItem {
    #[serde(rename = "type")]
    kind: Option<IgnoredAny>,
}

/// Recognize `bytes` and parse them. Nothing is written; the preview feeds
/// [`super::import_items`].
///
/// An unrecognized file is [`Error::Corrupted`]; an encrypted Bitwarden export is
/// [`Error::UnsupportedVersion`].
pub fn parse(bytes: &[u8]) -> Result<(ImportFormat, ImportPreview)> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(Error::InvalidInput);
    }
    if zip::is_zip(bytes) {
        return Ok((ImportFormat::OnePasswordPux, onepux::parse(bytes)?));
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
    if first != Some(&b'{') {
        let text = core::str::from_utf8(bytes).map_err(|_| Error::Corrupted)?;
        return csv_formats::parse(text);
    }

    let probe: Probe = serde_json::from_slice(bytes).map_err(|_| Error::Corrupted)?;
    if probe.format.as_deref() == Some(DOC_FORMAT) {
        return Ok((ImportFormat::KovaKey, kovakey::parse_json(bytes)?));
    }
    // Bitwarden numbers its item types; Enpass items have a `category` instead.
    let bitwarden = probe.encrypted.is_some()
        || probe
            .items
            .as_ref()
            .is_some_and(|items| items.iter().any(|i| i.kind.is_some()));
    if bitwarden {
        Ok((ImportFormat::BitwardenJson, bitwarden::parse(bytes)?))
    } else if probe.items.is_some() {
        Ok((ImportFormat::Enpass, enpass::parse_json(bytes)?))
    } else {
        Err(Error::Corrupted)
    }
}
