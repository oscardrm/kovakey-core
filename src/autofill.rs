//! OS autofill targets (ADR 0049): which logins may be offered and filled on a web page or in a
//! native app, linking an app to a login, and saving a login typed into a form.
//!
//! Web pages follow ADR 0026 (HTTPS, same registrable domain, the core re-checks before releasing
//! a secret). Native apps are matched only by an exact `androidapp://<package>` link stored as a
//! `url` field of the item; an unlinked app may still be filled with a login the person picked.

use zeroize::Zeroizing;

use crate::domain;
use crate::error::{Error, Result};
use crate::models::ItemType;
use crate::ops::{FieldInput, ItemDetail, ItemSummary, ItemUpdate, NewItem, VaultStore};
use crate::presets::preset_category_id;
use crate::session::Session;

/// Scheme of an app link.
pub const APP_SCHEME: &str = "androidapp://";
/// Field name of an app link (shown in every editor like any website field).
pub const APP_FIELD_NAME: &str = "Android app";
const MAX_PACKAGE_LEN: usize = 255;

/// Where a fill or save happens. The value must come from the OS (the URL or package the system
/// reports), never from text supplied by the page or app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FillTarget {
    /// A web page; `url` must be `https://` to match anything.
    Page(String),
    /// A native app, by package name.
    App(String),
}

/// Username and password released for one fill.
pub struct FillCredentials {
    /// First `text` field of the login (empty if none).
    pub username: Zeroizing<String>,
    /// First `password` field of the login.
    pub password: Zeroizing<String>,
}

/// Result of [`Session::save_login`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedLogin {
    /// The created or updated item.
    pub item_id: String,
    /// `true` when an existing login with the same username was updated.
    pub updated: bool,
}

/// How well a saved login fits the account a sign-in page (or a passkey request) names: `2` when the
/// login name is exactly that account, `1` when the title or the login name equals the part before
/// the `@`, or the title equals the whole account, `0` when unrelated. Case and surrounding
/// whitespace are ignored; there is no substring matching. `account` comes from the page and is
/// untrusted: it only orders logins that already match the site, it never widens what is offered.
pub fn account_rank(account: &str, title: &str, login_name: &str) -> u8 {
    let account = account.trim().to_lowercase();
    if account.is_empty() {
        return 0;
    }
    let local = account.split('@').next().unwrap_or(&account);
    if local.is_empty() {
        return 0;
    }
    let name = login_name.trim().to_lowercase();
    let label = title.trim().to_lowercase();
    if name == account {
        2
    } else if name == local || label == account || label == local {
        1
    } else {
        0
    }
}

/// Whether `package` is a valid Android package name: at least two `.`-separated segments, each
/// `[A-Za-z][A-Za-z0-9_]*`, at most 255 characters.
pub fn is_valid_package(package: &str) -> bool {
    if package.is_empty() || package.len() > MAX_PACKAGE_LEN {
        return false;
    }
    let mut segments = 0;
    for seg in package.split('.') {
        let mut bytes = seg.bytes();
        match bytes.next() {
            Some(b) if b.is_ascii_alphabetic() => {}
            _ => return false,
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

/// `androidapp://<package>`, or `None` if the package name is invalid.
pub fn app_uri(package: &str) -> Option<String> {
    is_valid_package(package).then(|| format!("{APP_SCHEME}{package}"))
}

/// Whether a saved URL is exactly the link of `package` (no prefix or case folding).
fn is_app_link(url: &str, package: &str) -> bool {
    url.strip_prefix(APP_SCHEME) == Some(package)
}

fn is_live_login(s: &ItemSummary) -> bool {
    s.item_type == ItemType::Credential && s.trashed_at.is_none() && !s.restricted
}

fn linked_to_app(detail: &ItemDetail, package: &str) -> bool {
    detail
        .summary
        .url
        .as_deref()
        .is_some_and(|u| is_app_link(u, package))
        || detail
            .fields
            .iter()
            .any(|f| f.kind == "url" && f.value.as_deref().is_some_and(|v| is_app_link(v, package)))
}

/// Non-secret value of the login's username (first `text` field).
fn username_of(detail: &ItemDetail) -> Option<&str> {
    detail
        .fields
        .iter()
        .find(|f| f.kind == "text" && !f.is_secret)
        .and_then(|f| f.value.as_deref())
}

/// Current fields as inputs (secrets revealed), so an update can send the complete set back.
/// On an error the values revealed so far are wiped before returning.
fn fields_as_inputs<S: VaultStore>(store: &S, detail: &ItemDetail) -> Result<Vec<FieldInput>> {
    let mut inputs = Vec::with_capacity(detail.fields.len());
    for f in &detail.fields {
        let value = match &f.value {
            Some(v) => zeroize::Zeroizing::new(v.clone()),
            None => match store.reveal_field(&detail.summary.id, &f.id) {
                Ok(v) => zeroize::Zeroizing::new(v.to_string()),
                Err(e) => {
                    wipe(&mut inputs);
                    return Err(e);
                }
            },
        };
        inputs.push(FieldInput::new(&f.name, &f.kind, &value, f.is_secret).with_id(&f.id));
    }
    Ok(inputs)
}

impl<S: VaultStore> Session<S> {
    /// Live logins that match `target`, in list order: same registrable domain over HTTPS for a
    /// page, an exact app link for an app.
    pub fn logins_for_target(&self, target: &FillTarget) -> Result<Vec<ItemSummary>> {
        let store = self.store()?;
        let items = store.list_items()?;
        match target {
            FillTarget::Page(url) => Ok(domain::logins_for_page(items, url)),
            FillTarget::App(package) => {
                if !is_valid_package(package) {
                    return Ok(Vec::new());
                }
                let mut out = Vec::new();
                for s in items.into_iter().filter(is_live_login) {
                    if linked_to_app(&store.get_item(&s.id)?, package) {
                        out.push(s);
                    }
                }
                Ok(out)
            }
        }
    }

    /// Username and password of `item_id` for `target`. For a page the match is re-checked and a
    /// non-matching item answers [`Error::NotFound`]; for an app any live login is accepted, since
    /// the person picked it explicitly (ADR 0049). A login without a password is
    /// [`Error::InvalidInput`].
    pub fn fill_credentials(&self, item_id: &str, target: &FillTarget) -> Result<FillCredentials> {
        let store = self.store()?;
        let detail = store.get_item(item_id)?;
        if !is_live_login(&detail.summary) {
            return Err(Error::NotFound);
        }
        match target {
            FillTarget::Page(url) => {
                if !domain::matches_page(detail.summary.url.as_deref(), url) {
                    return Err(Error::NotFound);
                }
            }
            FillTarget::App(package) => {
                if !is_valid_package(package) {
                    return Err(Error::InvalidInput);
                }
            }
        }
        let pass = detail
            .fields
            .iter()
            .find(|f| f.kind == "password")
            .ok_or(Error::InvalidInput)?;
        let password = store.reveal_field(item_id, &pass.id)?;
        let username = Zeroizing::new(username_of(&detail).unwrap_or_default().to_string());
        Ok(FillCredentials { username, password })
    }

    /// Link `package` to the login `item_id` by adding an `androidapp://` url field. Does nothing
    /// if it is already linked.
    pub fn link_app(&mut self, now_ms: i64, item_id: &str, package: &str) -> Result<()> {
        let uri = app_uri(package).ok_or(Error::InvalidInput)?;
        self.write(now_ms, |store, ctx| {
            let detail = store.get_item(item_id)?;
            if !is_live_login(&detail.summary) {
                return Err(Error::NotFound);
            }
            if linked_to_app(&detail, package) {
                return Ok(());
            }
            let mut fields = fields_as_inputs(store, &detail)?;
            fields.push(FieldInput::new(APP_FIELD_NAME, "url", &uri, false));
            let upd = ItemUpdate {
                fields: Some(fields),
                ..ItemUpdate::default()
            };
            let res = store.update_item(ctx, item_id, &upd);
            scrub(upd);
            res
        })
    }

    /// Save a login typed for `target`. If a matching login has the same username, its password
    /// is replaced (the old one goes to the password history); otherwise a new login is created in
    /// `vault_id` (`None` = default vault), with the page URL or the app link as its site.
    pub fn save_login(
        &mut self,
        now_ms: i64,
        target: &FillTarget,
        title: &str,
        username: &str,
        password: &str,
        vault_id: Option<&str>,
    ) -> Result<SavedLogin> {
        if password.is_empty() {
            return Err(Error::InvalidInput);
        }
        let site = match target {
            FillTarget::Page(url) => {
                if !url.starts_with("https://") || domain::host_of(url).is_none() {
                    return Err(Error::InvalidInput);
                }
                url.clone()
            }
            FillTarget::App(package) => app_uri(package).ok_or(Error::InvalidInput)?,
        };
        let username = username.trim();
        let existing = {
            let store = self.store()?;
            let mut found = None;
            for s in self.logins_for_target(target)? {
                let detail = store.get_item(&s.id)?;
                if username_of(&detail).unwrap_or_default() == username {
                    found = Some(detail);
                    break;
                }
            }
            found
        };
        self.write(now_ms, |store, ctx| {
            if let Some(detail) = existing {
                let mut fields = fields_as_inputs(store, &detail)?;
                match fields.iter_mut().find(|f| f.kind == "password") {
                    Some(pass) => {
                        // The old password was revealed to build the update: wipe it first.
                        zeroize::Zeroize::zeroize(&mut pass.value);
                        pass.value = password.to_string();
                    }
                    // A login without a password field gets one.
                    None => fields.push(FieldInput::new("Password", "password", password, true)),
                }
                let upd = ItemUpdate {
                    fields: Some(fields),
                    ..ItemUpdate::default()
                };
                let res = store.update_item(ctx, &detail.summary.id, &upd);
                scrub(upd);
                res?;
                return Ok(SavedLogin {
                    item_id: detail.summary.id,
                    updated: true,
                });
            }
            let category = preset_category_id("credential");
            let has_category = store.list_categories()?.iter().any(|c| c.id == category);
            let mut new = NewItem::new(ItemType::Credential, title.trim());
            new.vault_id = vault_id.map(str::to_string);
            new.category_id = has_category.then_some(category);
            new.url = Some(site.clone());
            new.fields = vec![
                FieldInput::new("Username", "text", username, false),
                FieldInput::new("Password", "password", password, true),
            ];
            let res = store.create_item(ctx, &new);
            wipe(&mut new.fields);
            Ok(SavedLogin {
                item_id: res?,
                updated: false,
            })
        })
    }
}

/// Wipe the field values an update carried (they include revealed secrets).
fn scrub(upd: ItemUpdate) {
    if let Some(mut fields) = upd.fields {
        wipe(&mut fields);
    }
}

/// Wipe the values of field inputs (they may hold revealed secrets).
fn wipe(fields: &mut [FieldInput]) {
    for f in fields {
        zeroize::Zeroize::zeroize(&mut f.value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem_store::MemStore;

    const PKG: &str = "com.example.app";

    /// In-memory session. `Session::new` is private to `session.rs`, so this uses the public
    /// member-vault constructor: it needs no password and runs no KDF, which keeps tests fast.
    fn new_mem() -> Session<MemStore> {
        Session::create_member("dev-a", |_| Ok(MemStore::new())).unwrap()
    }

    fn add_item(
        s: &mut Session<MemStore>,
        item_type: ItemType,
        title: &str,
        url: Option<&str>,
        fields: Vec<FieldInput>,
    ) -> String {
        s.write(1_000, |st, ctx| {
            let mut n = NewItem::new(item_type, title);
            n.url = url.map(str::to_string);
            n.fields = fields;
            st.create_item(ctx, &n)
        })
        .unwrap()
    }

    fn login_fields(user: &str, pw: &str) -> Vec<FieldInput> {
        vec![
            FieldInput::new("Username", "text", user, false),
            FieldInput::new("Password", "password", pw, true),
        ]
    }

    fn add_login(s: &mut Session<MemStore>, title: &str, url: Option<&str>, user: &str) -> String {
        add_item(
            s,
            ItemType::Credential,
            title,
            url,
            login_fields(user, "fake-login-pw"),
        )
    }

    fn trash(s: &mut Session<MemStore>, id: &str) {
        s.write(2_000, |st, ctx| st.trash_item(ctx, id)).unwrap();
    }

    fn ids(v: Vec<ItemSummary>) -> Vec<String> {
        v.into_iter().map(|s| s.id).collect()
    }

    fn page(u: &str) -> FillTarget {
        FillTarget::Page(u.to_string())
    }

    fn app(p: &str) -> FillTarget {
        FillTarget::App(p.to_string())
    }

    #[test]
    fn page_target_matches_only_live_https_logins_of_the_same_registrable_domain() {
        let mut s = new_mem();
        let hit = add_login(&mut s, "Example", Some("https://example.com/login"), "u");
        let sub = add_login(&mut s, "Sub", Some("https://accounts.example.com"), "u");
        let _other = add_login(&mut s, "Other", Some("https://evil-example.com"), "u");
        let trashed = add_login(&mut s, "Trashed", Some("https://example.com"), "u");
        trash(&mut s, &trashed);
        let _card = add_item(
            &mut s,
            ItemType::Card,
            "Card",
            Some("https://example.com"),
            vec![],
        );

        let mut got = ids(s
            .logins_for_target(&page("https://www.example.com/x"))
            .unwrap());
        got.sort();
        let mut want = vec![hit.clone(), sub];
        want.sort();
        assert_eq!(got, want);

        assert!(s
            .logins_for_target(&page("http://www.example.com/x"))
            .unwrap()
            .is_empty());
        assert!(s
            .logins_for_target(&page("https://example.org"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn app_target_matches_only_exact_links_in_url_or_url_field() {
        let mut s = new_mem();
        let by_url = add_login(&mut s, "ByUrl", Some("androidapp://com.example.app"), "u");
        let mut f = login_fields("u", "fake-login-pw");
        f.push(FieldInput::new(
            APP_FIELD_NAME,
            "url",
            "androidapp://com.example.app",
            false,
        ));
        let by_field = add_item(&mut s, ItemType::Credential, "ByField", None, f);
        // Same link, wrong field kind: not a link.
        let mut f = login_fields("u", "fake-login-pw");
        f.push(FieldInput::new(
            "Note",
            "text",
            "androidapp://com.example.app",
            false,
        ));
        let _text_kind = add_item(&mut s, ItemType::Credential, "TextKind", None, f);
        let _prefix = add_login(&mut s, "Prefix", Some("androidapp://com.example.app2"), "u");
        let _short = add_login(&mut s, "Short", Some("androidapp://com.example"), "u");
        let upper = add_login(&mut s, "Upper", Some("androidapp://COM.EXAMPLE.APP"), "u");
        let _web = add_login(&mut s, "Web", Some("https://com.example.app"), "u");
        let trashed = add_login(&mut s, "Trashed", Some("androidapp://com.example.app"), "u");
        trash(&mut s, &trashed);
        let _card = add_item(
            &mut s,
            ItemType::Card,
            "Card",
            Some("androidapp://com.example.app"),
            vec![],
        );

        let mut got = ids(s.logins_for_target(&app(PKG)).unwrap());
        got.sort();
        let mut want = vec![by_url, by_field];
        want.sort();
        assert_eq!(got, want);

        for bad in [
            "",
            "example",
            "COM.EXAMPLE.APP.",
            "androidapp://com.example.app",
        ] {
            assert!(s.logins_for_target(&app(bad)).unwrap().is_empty(), "{bad}");
        }
        // No case folding: the upper-case package matches only its own exact link.
        assert_eq!(
            ids(s.logins_for_target(&app("COM.EXAMPLE.APP")).unwrap()),
            vec![upper]
        );
    }

    #[test]
    fn fill_on_page_rechecks_the_match() {
        let mut s = new_mem();
        let id = add_login(
            &mut s,
            "Example",
            Some("https://example.com"),
            "alice@example.test",
        );
        let other = add_login(&mut s, "Other", Some("https://example.org"), "u");
        let trashed = add_login(&mut s, "Trashed", Some("https://example.com"), "u");
        trash(&mut s, &trashed);

        let c = s
            .fill_credentials(&id, &page("https://login.example.com/"))
            .unwrap();
        assert_eq!(c.username.as_str(), "alice@example.test");
        assert_eq!(c.password.as_str(), "fake-login-pw");

        for (item, url) in [
            (&other, "https://example.com"),
            (&trashed, "https://example.com"),
            (&id, "http://example.com"),
        ] {
            assert!(matches!(
                s.fill_credentials(item, &page(url)),
                Err(Error::NotFound)
            ));
        }
    }

    #[test]
    fn fill_username_is_first_non_secret_text_field_or_empty() {
        let mut s = new_mem();
        let fields = vec![
            FieldInput::new("Secret text", "text", "hidden", true),
            FieldInput::new("Password", "password", "fake-login-pw", true),
            FieldInput::new("Login", "text", "bob", false),
            FieldInput::new("Other", "text", "later", false),
        ];
        let id = add_item(
            &mut s,
            ItemType::Credential,
            "A",
            Some("https://example.com"),
            fields,
        );
        let c = s
            .fill_credentials(&id, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.username.as_str(), "bob");

        let no_user = add_item(
            &mut s,
            ItemType::Credential,
            "B",
            Some("https://example.com"),
            vec![FieldInput::new("Password", "password", "fake-pw-2", true)],
        );
        let c = s
            .fill_credentials(&no_user, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.username.as_str(), "");
        assert_eq!(c.password.as_str(), "fake-pw-2");
    }

    #[test]
    fn fill_for_app_accepts_any_live_login_and_validates_the_package() {
        let mut s = new_mem();
        let unlinked = add_login(&mut s, "Web", Some("https://example.com"), "carol");
        let c = s.fill_credentials(&unlinked, &app(PKG)).unwrap();
        assert_eq!(c.username.as_str(), "carol");
        assert_eq!(c.password.as_str(), "fake-login-pw");

        assert!(matches!(
            s.fill_credentials(&unlinked, &app("not a package")),
            Err(Error::InvalidInput)
        ));

        let no_pw = add_item(
            &mut s,
            ItemType::Credential,
            "NoPw",
            None,
            vec![FieldInput::new("Username", "text", "dave", false)],
        );
        assert!(matches!(
            s.fill_credentials(&no_pw, &app(PKG)),
            Err(Error::InvalidInput)
        ));

        let card = add_item(&mut s, ItemType::Card, "Card", None, vec![]);
        assert!(matches!(
            s.fill_credentials(&card, &app(PKG)),
            Err(Error::NotFound)
        ));
        trash(&mut s, &unlinked);
        assert!(matches!(
            s.fill_credentials(&unlinked, &app(PKG)),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn link_app_adds_one_url_field_without_touching_the_password() {
        let mut s = new_mem();
        let id = add_login(&mut s, "Web", Some("https://example.com"), "erin");
        assert!(s.logins_for_target(&app(PKG)).unwrap().is_empty());

        s.link_app(3_000, &id, PKG).unwrap();
        s.link_app(4_000, &id, PKG).unwrap();

        let store = s.store().unwrap();
        let d = store.get_item(&id).unwrap();
        let links: Vec<_> = d
            .fields
            .iter()
            .filter(|f| f.kind == "url" && f.name == APP_FIELD_NAME)
            .collect();
        assert_eq!(links.len(), 1);
        assert_eq!(
            links[0].value.as_deref(),
            Some("androidapp://com.example.app")
        );
        assert_eq!(d.summary.url.as_deref(), Some("https://example.com"));
        let pass = d.fields.iter().find(|f| f.kind == "password").unwrap();
        assert_eq!(
            store.reveal_field(&id, &pass.id).unwrap().as_str(),
            "fake-login-pw"
        );
        assert!(store.reveal_password_history(&id).unwrap().is_empty());
        assert_eq!(username_of(&d), Some("erin"));

        assert_eq!(
            ids(s.logins_for_target(&app(PKG)).unwrap()),
            vec![id.clone()]
        );
        // The web match still works.
        assert_eq!(
            ids(s.logins_for_target(&page("https://example.com")).unwrap()),
            vec![id.clone()]
        );
    }

    #[test]
    fn link_app_rejects_bad_packages_and_non_logins() {
        let mut s = new_mem();
        let id = add_login(&mut s, "Web", None, "u");
        assert!(matches!(
            s.link_app(3_000, &id, "bad"),
            Err(Error::InvalidInput)
        ));
        let card = add_item(&mut s, ItemType::Card, "Card", None, vec![]);
        assert!(matches!(
            s.link_app(3_000, &card, PKG),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn save_login_creates_a_page_login_when_none_matches() {
        let mut s = new_mem();
        let saved = s
            .save_login(
                3_000,
                &page("https://example.com/signin"),
                " Example ",
                " frank ",
                "fake-new-pw",
                None,
            )
            .unwrap();
        assert!(!saved.updated);
        let store = s.store().unwrap();
        let d = store.get_item(&saved.item_id).unwrap();
        assert_eq!(d.summary.item_type, ItemType::Credential);
        assert_eq!(d.summary.title, "Example");
        assert_eq!(d.summary.url.as_deref(), Some("https://example.com/signin"));
        assert_eq!(username_of(&d), Some("frank"));
        let c = s
            .fill_credentials(&saved.item_id, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.password.as_str(), "fake-new-pw");
    }

    #[test]
    fn save_login_creates_an_app_login_with_the_app_link() {
        let mut s = new_mem();
        let saved = s
            .save_login(3_000, &app(PKG), "App", "gina", "fake-new-pw", None)
            .unwrap();
        assert!(!saved.updated);
        let d = s.store().unwrap().get_item(&saved.item_id).unwrap();
        assert_eq!(
            d.summary.url.as_deref(),
            Some("androidapp://com.example.app")
        );
        assert_eq!(
            ids(s.logins_for_target(&app(PKG)).unwrap()),
            vec![saved.item_id.clone()]
        );
    }

    #[test]
    fn save_login_with_same_username_updates_password_and_keeps_history() {
        let mut s = new_mem();
        let id = add_login(&mut s, "Example", Some("https://example.com"), "hank");
        let saved = s
            .save_login(
                3_000,
                &page("https://www.example.com"),
                "ignored",
                "hank",
                "fake-rotated-pw",
                None,
            )
            .unwrap();
        assert_eq!(
            saved,
            SavedLogin {
                item_id: id.clone(),
                updated: true
            }
        );
        let c = s
            .fill_credentials(&id, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.password.as_str(), "fake-rotated-pw");
        assert_eq!(c.username.as_str(), "hank");
        let hist = s.store().unwrap().reveal_password_history(&id).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].password, "fake-login-pw");
        assert_eq!(s.store().unwrap().list_items().unwrap().len(), 1);
    }

    #[test]
    fn save_login_with_same_username_updates_a_linked_app_login() {
        let mut s = new_mem();
        let id = add_login(&mut s, "Web", Some("https://example.com"), "ivy");
        s.link_app(2_500, &id, PKG).unwrap();
        let saved = s
            .save_login(3_000, &app(PKG), "x", "ivy", "fake-rotated-pw", None)
            .unwrap();
        assert_eq!(saved.item_id, id);
        assert!(saved.updated);
        let hist = s.store().unwrap().reveal_password_history(&id).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].password, "fake-login-pw");
    }

    #[test]
    fn save_login_adds_a_password_field_to_a_matching_login_without_one() {
        let mut s = new_mem();
        let id = add_item(
            &mut s,
            ItemType::Credential,
            "Example",
            Some("https://example.com"),
            vec![FieldInput::new("Username", "text", "kim", false)],
        );
        let saved = s
            .save_login(
                3_000,
                &page("https://example.com"),
                "x",
                "kim",
                "fake-new-pw",
                None,
            )
            .unwrap();
        assert_eq!(saved.item_id, id);
        assert!(saved.updated);
        let c = s
            .fill_credentials(&id, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.username.as_str(), "kim");
        assert_eq!(c.password.as_str(), "fake-new-pw");
        assert_eq!(s.store().unwrap().list_items().unwrap().len(), 1);
    }

    #[test]
    fn save_login_with_other_username_creates_a_new_item() {
        let mut s = new_mem();
        let id = add_login(&mut s, "Example", Some("https://example.com"), "jack");
        let saved = s
            .save_login(
                3_000,
                &page("https://example.com"),
                "Example 2",
                "jill",
                "fake-new-pw",
                None,
            )
            .unwrap();
        assert!(!saved.updated);
        assert_ne!(saved.item_id, id);
        let c = s
            .fill_credentials(&id, &page("https://example.com"))
            .unwrap();
        assert_eq!(c.password.as_str(), "fake-login-pw");
        assert!(s
            .store()
            .unwrap()
            .reveal_password_history(&id)
            .unwrap()
            .is_empty());
        assert_eq!(
            s.logins_for_target(&page("https://example.com"))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn save_login_rejects_empty_password_insecure_pages_and_bad_packages() {
        let mut s = new_mem();
        for (target, pw) in [
            (page("https://example.com"), ""),
            (app(PKG), ""),
            (page("http://example.com"), "fake-new-pw"),
            (page("example.com"), "fake-new-pw"),
            (app("bad"), "fake-new-pw"),
        ] {
            assert!(
                matches!(
                    s.save_login(3_000, &target, "T", "u", pw, None),
                    Err(Error::InvalidInput)
                ),
                "{target:?}"
            );
        }
        assert!(s.store().unwrap().list_items().unwrap().is_empty());
    }

    #[test]
    fn account_rank_orders_logins_for_the_named_account() {
        let acct = "Work.Oscar@Gmail.com";
        assert_eq!(account_rank(acct, "Google", " work.oscar@gmail.com "), 2);
        assert_eq!(account_rank(acct, "Google", "work.oscar"), 1);
        assert_eq!(account_rank(acct, "work.oscar", "other"), 1);
        assert_eq!(account_rank(acct, "WORK.OSCAR@GMAIL.COM", "other"), 1);
        assert_eq!(account_rank(acct, "Google", "oscar"), 0);
        assert_eq!(
            account_rank(acct, "Google Work.Oscar", ""),
            0,
            "no substrings"
        );
        assert_eq!(
            account_rank("", "", ""),
            0,
            "an empty account matches nothing"
        );
        assert_eq!(account_rank("   ", "x", ""), 0);
        assert_eq!(account_rank("@x.example", "", ""), 0, "no local part");
        assert_eq!(account_rank("a@", "", ""), 0, "empty login and title");
        assert_eq!(account_rank("bob", "bob", ""), 1);
        assert_eq!(account_rank("bob", "x", "bob"), 2);
    }

    #[test]
    fn package_names_are_validated() {
        for ok in ["com.example.app", "a.b", "org.foo_bar.App2"] {
            assert!(is_valid_package(ok), "{ok}");
        }
        for bad in [
            "",
            "example",
            "com..app",
            ".com.app",
            "com.app.",
            "1com.app",
            "com.1app",
            "com.ex-ample",
            "com.example/app",
            "com.exämple.app",
            "androidapp://com.example.app",
        ] {
            assert!(!is_valid_package(bad), "{bad}");
        }
        assert!(!is_valid_package(&format!("a.{}", "b".repeat(254))));
    }

    #[test]
    fn app_links_match_exactly() {
        assert!(is_app_link(
            "androidapp://com.example.app",
            "com.example.app"
        ));
        assert!(!is_app_link(
            "androidapp://com.example.app2",
            "com.example.app"
        ));
        assert!(!is_app_link("androidapp://com.example", "com.example.app"));
        assert!(!is_app_link(
            "androidapp://COM.EXAMPLE.APP",
            "com.example.app"
        ));
        assert!(!is_app_link("https://com.example.app", "com.example.app"));
        assert_eq!(
            app_uri("com.example.app").as_deref(),
            Some("androidapp://com.example.app")
        );
        assert_eq!(app_uri("bad"), None);
    }
}
