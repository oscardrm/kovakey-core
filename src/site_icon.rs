//! Site icons: validation, device-local encrypted cache format and icon discovery (ADR 0055).
//!
//! The core does **no HTTP**: the platform asks the site for its icon (only the registrable
//! domain leaves the device) and hands the bytes here. Icons are *not* stored in the synced vault
//! (no wire-format change): each device keeps its own sealed copy under the name returned by
//! [`cache_name`], so the cloud provider and anyone reading the cache directory see neither the
//! domain nor the image.
//!
//! **Platform obligations when fetching** (the core cannot enforce them, a name-based domain check
//! does not stop an attacker-controlled DNS name that resolves to a private address):
//! * download only the URLs from [`candidate_urls`], HTTPS on port 443, no cookies or credentials;
//! * resolve the host and refuse loopback, private, link-local and CGNAT addresses, again on every
//!   redirect hop, and follow redirects only inside the same registrable domain;
//! * stop reading past [`MAX_SITE_ICON_BYTES`] (and [`MAX_HTML_BYTES`] for the page) while streaming,
//!   with short timeouts;
//! * decode with a size-capped decoder (downsample; never trust the declared pixel dimensions).
//!
//! Downloaded images are untrusted input: only a small raster whitelist is accepted (PNG, JPEG,
//! GIF, ICO, WebP). SVG is refused on purpose (active content).

use data_encoding::HEXLOWER;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto;
use crate::domain::{host_of, registrable_domain};
use crate::error::{Error, Result};
use crate::keys::VaultKeys;

type HmacSha256 = Hmac<Sha256>;

/// Largest accepted icon, in bytes.
pub const MAX_SITE_ICON_BYTES: usize = 32 * 1024;
/// An icon older than this is fetched again the next time the person signs in to the site.
pub const SITE_ICON_MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// How much of a page is read when looking for its `<link rel="icon">`.
pub const MAX_HTML_BYTES: usize = 256 * 1024;

const MAX_CANDIDATES: usize = 3;
const MAX_URL_LEN: usize = 512;
const MAGIC: &[u8; 4] = b"TVSI";
const FORMAT_VERSION: u8 = 1;
const SEAL_LABEL: &[u8] = b"vault/site-icon/v1";
const NAME_LABEL: &[u8] = b"vault/site-icon-name/v1";

const MIMES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/x-icon",
    "image/webp",
];

/// A decrypted icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IconImage {
    /// One of `image/png`, `image/jpeg`, `image/gif`, `image/x-icon`, `image/webp`.
    pub mime: String,
    /// The image bytes.
    pub data: Vec<u8>,
    /// When it was downloaded, Unix ms UTC.
    pub fetched_at: i64,
}

/// An encrypted icon and the file name to store it under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedIcon {
    /// 64 lowercase hex chars, deterministic per vault + domain.
    pub name: String,
    /// `nonce || ciphertext || tag`.
    pub sealed: Vec<u8>,
}

/// MIME type of `data` judged by its magic bytes, or `None` if it is not an accepted raster.
pub fn detect_mime(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.starts_with(&[0, 0, 1, 0]) && data.get(4).is_some_and(|n| *n > 0) {
        Some("image/x-icon")
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP".as_slice()) {
        Some("image/webp")
    } else {
        None
    }
}

/// `domain` must be a registrable domain exactly as [`registrable_domain`] returns it.
fn check_domain(domain: &str) -> Result<()> {
    let ok = domain.contains('.')
        && crate::domain::site_icon(Some(domain)).is_some()
        && host_of(domain).as_deref() == Some(domain)
        && registrable_domain(domain) == domain;
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}

/// Check a downloaded icon and return its MIME type: non-empty, at most
/// [`MAX_SITE_ICON_BYTES`], a whitelisted raster format, for a registrable domain.
pub fn validate(domain: &str, data: &[u8]) -> Result<&'static str> {
    check_domain(domain)?;
    if data.is_empty() || data.len() > MAX_SITE_ICON_BYTES {
        return Err(Error::InvalidInput);
    }
    detect_mime(data).ok_or(Error::InvalidInput)
}

/// Whether a cached icon fetched at `fetched_at` should be downloaded again at `now_ms`.
/// A timestamp in the future counts as due, so a wrong clock cannot pin an old icon forever.
pub fn refresh_due(fetched_at: i64, now_ms: i64) -> bool {
    fetched_at > now_ms || now_ms.saturating_sub(fetched_at) >= SITE_ICON_MAX_AGE_MS
}

/// File name of the sealed icon of `domain` in this vault's cache (HMAC, so the name does not
/// reveal the domain).
pub fn cache_name(keys: &VaultKeys, domain: &str) -> Result<String> {
    check_domain(domain)?;
    let key = keys.data_key().derive_subkey(NAME_LABEL)?;
    let mut mac = HmacSha256::new_from_slice(key.expose()).map_err(|_| Error::InvalidParams)?;
    mac.update(domain.as_bytes());
    Ok(HEXLOWER.encode(&mac.finalize().into_bytes()))
}

fn aad(vault_id: &[u8; 16], domain: &str) -> Vec<u8> {
    [
        MAGIC.as_slice(),
        &[FORMAT_VERSION],
        vault_id,
        domain.as_bytes(),
    ]
    .concat()
}

fn mime_code(mime: &str) -> Result<u8> {
    MIMES
        .iter()
        .position(|m| *m == mime)
        .and_then(|i| u8::try_from(i).ok())
        .ok_or(Error::InvalidInput)
}

/// Validate and encrypt a downloaded icon. The AAD binds the format version, the vault id and
/// the domain, so a file cannot be moved to another vault or served for another domain.
pub fn seal_icon(
    keys: &VaultKeys,
    vault_id: &[u8; 16],
    domain: &str,
    data: &[u8],
    fetched_at: i64,
) -> Result<SealedIcon> {
    let mime = validate(domain, data)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(data.len().saturating_add(9)));
    plain.push(mime_code(mime)?);
    plain.extend_from_slice(&fetched_at.to_be_bytes());
    plain.extend_from_slice(data);
    let key = keys.data_key().derive_subkey(SEAL_LABEL)?;
    Ok(SealedIcon {
        name: cache_name(keys, domain)?,
        sealed: crypto::seal(&key, &plain, &aad(vault_id, domain))?,
    })
}

/// Decrypt a cached icon and re-validate it (the cache directory is not trusted).
pub fn open_icon(
    keys: &VaultKeys,
    vault_id: &[u8; 16],
    domain: &str,
    sealed: &[u8],
) -> Result<IconImage> {
    check_domain(domain)?;
    let key = keys.data_key().derive_subkey(SEAL_LABEL)?;
    let plain = crypto::open(&key, sealed, &aad(vault_id, domain))?;
    let (code, rest) = plain.split_first().ok_or(Error::Corrupted)?;
    let (stamp, data) = rest.split_at_checked(8).ok_or(Error::Corrupted)?;
    let fetched_at = i64::from_be_bytes(stamp.try_into().map_err(|_| Error::Corrupted)?);
    let mime = MIMES.get(usize::from(*code)).ok_or(Error::Corrupted)?;
    if validate(domain, data).map_err(|_| Error::Corrupted)? != *mime {
        return Err(Error::Corrupted);
    }
    Ok(IconImage {
        mime: (*mime).to_string(),
        data: data.to_vec(),
        fetched_at,
    })
}

/// Where to look for the icon of `domain`, best first: the `<link rel="icon">` URLs of its home
/// `html` (at most [`MAX_CANDIDATES`] − 1), then `https://<domain>/favicon.ico`.
///
/// Every URL is HTTPS and on the same registrable domain as `domain`; anything else (other hosts,
/// `http:`, `data:`, userinfo, control characters) is dropped, so a page cannot point the app at a
/// third party. The platform follows redirects only inside that domain.
pub fn candidate_urls(domain: &str, html: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if check_domain(domain).is_err() {
        return out;
    }
    let mut end = html.len().min(MAX_HTML_BYTES);
    while !html.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let page = html.get(..end).unwrap_or_default();
    let lower = page.to_ascii_lowercase();
    let mut from = 0;
    while let Some(start) = lower.get(from..).and_then(|s| s.find("<link")) {
        let tag_start = from.saturating_add(start);
        let tag_end = lower
            .get(tag_start..)
            .and_then(|s| s.find('>'))
            .map_or(lower.len(), |e| tag_start.saturating_add(e));
        from = tag_end.max(tag_start.saturating_add(5));
        let (Some(tag), Some(orig)) = (lower.get(tag_start..tag_end), page.get(tag_start..tag_end))
        else {
            continue;
        };
        let is_icon = attr(tag, orig, "rel").is_some_and(|rel| {
            rel.split_ascii_whitespace().any(|t| {
                t.eq_ignore_ascii_case("icon") || t.eq_ignore_ascii_case("apple-touch-icon")
            })
        });
        if !is_icon {
            continue;
        }
        if let Some(url) = attr(tag, orig, "href").and_then(|h| resolve(domain, h)) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
        if out.len() >= MAX_CANDIDATES.saturating_sub(1) {
            break;
        }
    }
    let fallback = format!("https://{domain}/favicon.ico");
    if !out.contains(&fallback) {
        out.push(fallback);
    }
    out
}

/// Value of attribute `name` of one tag (`lower` and `orig` are the same text, lowercase and
/// as written). Only quoted values are read.
fn attr<'a>(lower: &str, orig: &'a str, name: &str) -> Option<&'a str> {
    let mut search = 0;
    while let Some(pos) = lower.get(search..).and_then(|s| s.find(name)) {
        let at = search.saturating_add(pos);
        search = at.saturating_add(name.len());
        let before_ok = at == 0
            || lower
                .get(..at)
                .and_then(|s| s.chars().last())
                .is_some_and(|c| c.is_ascii_whitespace());
        let rest = lower.get(search..)?.trim_start();
        let Some(rest_after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        if !before_ok {
            continue;
        }
        let value_from = lower.len().saturating_sub(rest_after_eq.len());
        let quoted = rest_after_eq.trim_start();
        let quote = quoted.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let open = lower.len().saturating_sub(quoted.len()).saturating_add(1);
        let _ = value_from;
        let close = lower
            .get(open..)
            .and_then(|s| s.find(quote))
            .map(|e| open.saturating_add(e))?;
        return orig.get(open..close);
    }
    None
}

/// Turn an `href` into an absolute HTTPS URL on `domain`'s registrable domain, or `None`.
fn resolve(domain: &str, href: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty()
        || href.len() > MAX_URL_LEN
        || href.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let url = if let Some(rest) = href.strip_prefix("//") {
        format!("https://{rest}")
    } else if href.starts_with("https://") {
        href.to_string()
    } else if let Some(path) = href.strip_prefix('/') {
        format!("https://{domain}/{path}")
    } else if href.contains(':') {
        return None; // http:, data:, javascript:, ...
    } else {
        format!("https://{domain}/{href}")
    };
    let host = host_of(&url)?;
    let authority = url
        .get("https://".len()..)
        .and_then(|s| s.split(['/', '?', '#']).next())
        .unwrap_or_default();
    // Only the default HTTPS port: a page must not steer the app to other ports of a host.
    let default_port = authority
        .rsplit_once(':')
        .map_or(true, |(_, port)| port == "443");
    let same_site = default_port && registrable_domain(&host) == domain;
    let no_userinfo = !url
        .get("https://".len()..)
        .and_then(|s| s.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@'));
    (same_site && no_userinfo).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::KdfParams;
    use crate::keys::VaultHeader;

    const VID: [u8; 16] = [7; 16];
    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];

    fn keys(pass: &[u8]) -> VaultKeys {
        VaultHeader::create_with(pass, KdfParams::for_tests())
            .unwrap()
            .1
    }

    #[test]
    fn mime_is_judged_by_magic_bytes_and_svg_is_refused() {
        assert_eq!(detect_mime(PNG), Some("image/png"));
        assert_eq!(detect_mime(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(detect_mime(b"GIF89a.."), Some("image/gif"));
        assert_eq!(detect_mime(&[0, 0, 1, 0, 1, 0]), Some("image/x-icon"));
        assert_eq!(
            detect_mime(&[0, 0, 1, 0, 0, 0]),
            None,
            "an ICO with no images"
        );
        assert_eq!(detect_mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(
            detect_mime(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            None
        );
        assert_eq!(detect_mime(b""), None);
    }

    #[test]
    fn validate_checks_size_format_and_domain() {
        assert_eq!(validate("github.com", PNG), Ok("image/png"));
        assert_eq!(validate("github.com", &[]), Err(Error::InvalidInput));
        let mut big = PNG.to_vec();
        big.resize(MAX_SITE_ICON_BYTES + 1, 0);
        assert_eq!(validate("github.com", &big), Err(Error::InvalidInput));
        big.truncate(MAX_SITE_ICON_BYTES);
        assert_eq!(validate("github.com", &big), Ok("image/png"));
        for bad in [
            "www.github.com",
            "com",
            "localhost",
            "",
            "github.com/x",
            "1.2.3.4",
            "GitHub.com",
        ] {
            assert_eq!(validate(bad, PNG), Err(Error::InvalidInput), "{bad}");
        }
        assert_eq!(validate("bbc.co.uk", PNG), Ok("image/png"));
    }

    #[test]
    fn refresh_is_due_after_thirty_days_or_for_a_future_stamp() {
        assert!(!refresh_due(1_000, 1_000));
        assert!(!refresh_due(0, SITE_ICON_MAX_AGE_MS - 1));
        assert!(refresh_due(0, SITE_ICON_MAX_AGE_MS));
        assert!(refresh_due(5_000, 1_000));
    }

    #[test]
    fn seal_then_open_round_trips() {
        let k = keys(b"fake-pass-1");
        let s = seal_icon(&k, &VID, "github.com", PNG, 1_700_000_000_000).unwrap();
        assert_eq!(s.name.len(), 64);
        assert!(
            !s.sealed.windows(PNG.len()).any(|w| w == PNG),
            "not plaintext"
        );
        let icon = open_icon(&k, &VID, "github.com", &s.sealed).unwrap();
        assert_eq!(icon.mime, "image/png");
        assert_eq!(icon.data, PNG);
        assert_eq!(icon.fetched_at, 1_700_000_000_000);
    }

    #[test]
    fn open_refuses_another_domain_vault_key_or_tampering() {
        let k = keys(b"fake-pass-1");
        let s = seal_icon(&k, &VID, "github.com", PNG, 5).unwrap();
        assert!(open_icon(&k, &VID, "gitlab.com", &s.sealed).is_err());
        assert!(open_icon(&k, &[8; 16], "github.com", &s.sealed).is_err());
        assert!(open_icon(&keys(b"fake-pass-2"), &VID, "github.com", &s.sealed).is_err());
        for i in 0..s.sealed.len() {
            let mut t = s.sealed.clone();
            if let Some(b) = t.get_mut(i) {
                *b ^= 1;
            }
            assert!(open_icon(&k, &VID, "github.com", &t).is_err(), "byte {i}");
        }
        assert!(open_icon(&k, &VID, "github.com", &[]).is_err());
    }

    #[test]
    fn seal_refuses_invalid_icons() {
        let k = keys(b"fake-pass-1");
        assert!(seal_icon(&k, &VID, "github.com", b"<svg/>", 0).is_err());
        assert!(seal_icon(&k, &VID, "www.github.com", PNG, 0).is_err());
    }

    #[test]
    fn cache_name_is_deterministic_keyed_and_hides_the_domain() {
        let k = keys(b"fake-pass-1");
        let a = cache_name(&k, "github.com").unwrap();
        assert_eq!(a, cache_name(&k, "github.com").unwrap());
        assert_ne!(a, cache_name(&k, "gitlab.com").unwrap());
        assert_ne!(a, cache_name(&keys(b"fake-pass-2"), "github.com").unwrap());
        assert!(!a.contains("github"));
        assert!(cache_name(&k, "www.github.com").is_err());
    }

    #[test]
    fn candidates_read_icon_links_and_end_with_favicon_ico() {
        let html = r#"<html><head>
            <link rel="stylesheet" href="/a.css">
            <link rel="shortcut icon" href="/static/fav.png">
            <LINK HREF='https://cdn.github.com/i.png' REL='apple-touch-icon'>
            </head>"#;
        assert_eq!(
            candidate_urls("github.com", html),
            [
                "https://github.com/static/fav.png",
                "https://cdn.github.com/i.png",
                "https://github.com/favicon.ico",
            ]
        );
        assert_eq!(
            candidate_urls("github.com", ""),
            ["https://github.com/favicon.ico"]
        );
    }

    #[test]
    fn candidates_drop_other_sites_and_unsafe_urls() {
        let html = r#"
            <link rel="icon" href="https://evil.example/i.png">
            <link rel="icon" href="https://github.com.evil.io/i.png">
            <link rel="icon" href="http://github.com/i.png">
            <link rel="icon" href="data:image/png;base64,AAAA">
            <link rel="icon" href="javascript:alert(1)">
            <link rel="icon" href="https://user@evil.example/x@github.com">
            <link rel="icon" href="//evil.example/i.png">
            <link rel="icon" href="rel/icon.png">"#;
        assert_eq!(
            candidate_urls("github.com", html),
            [
                "https://github.com/rel/icon.png",
                "https://github.com/favicon.ico"
            ]
        );
        assert!(candidate_urls("not a domain", html).is_empty());
    }

    #[test]
    fn rel_is_matched_ignoring_case_and_only_the_default_port_is_allowed() {
        let html = r#"<link rel="Shortcut Icon" href="/a.ico">
            <link rel="ICON" href="https://github.com:8080/b.png">
            <link rel="icon" href="https://github.com:443/c.png">"#;
        assert_eq!(
            candidate_urls("github.com", html),
            [
                "https://github.com/a.ico",
                "https://github.com:443/c.png",
                "https://github.com/favicon.ico",
            ]
        );
    }

    #[test]
    fn candidates_survive_hostile_html() {
        for html in [
            "<link",
            "<link rel=",
            "<link rel=\"icon",
            "<link rel=\"icon\" href=\"",
            "<<<<link rel='icon' href='/a.png' <link",
            "<link rel=icon href=/a.png>",
            "é<link rel=\"icon\" href=\"/é.png\">é",
        ] {
            let urls = candidate_urls("github.com", html);
            assert_eq!(
                urls.last().map(String::as_str),
                Some("https://github.com/favicon.ico")
            );
        }
        let huge = format!(
            "{}<link rel=\"icon\" href=\"/late.png\">",
            "x".repeat(MAX_HTML_BYTES)
        );
        assert_eq!(
            candidate_urls("github.com", &huge),
            ["https://github.com/favicon.ico"]
        );
    }
}
