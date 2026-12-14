//! Detection and mapping of every export read by [`super::parse`]. All data is made up.

use super::{find_duplicates, import_items, parse, ImportFormat, ImportItem};
use crate::error::Error;
use crate::models::ItemType;
use crate::ops::WriteCtx;

fn ctx() -> WriteCtx<'static> {
    WriteCtx {
        now_ms: 1_000,
        device_id: "dev-a",
    }
}

fn value<'a>(item: &'a ImportItem, name: &str) -> Option<&'a str> {
    item.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.as_str())
}

fn field_kind<'a>(item: &'a ImportItem, name: &str) -> Option<(&'a str, bool)> {
    item.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| (f.kind.as_str(), f.is_secret))
}

const SECRET: &str = "JBSWY3DPEHPK3PXP";

#[test]
fn chrome_csv_with_bom_quotes_and_multiline_note() {
    let file = "\u{feff}name,url,username,password,note\r\n\
        Example,https://example.test/login,alice@example.test,\" p,\"\"w \",\"line one\nline two\"\r\n\
        ,https://www.other.test/x,bob,pw,\r\n\
        ,,,,\r\n";
    let (format, preview) = parse(file.as_bytes()).expect("chrome");
    assert_eq!(format, ImportFormat::Chrome);
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.skipped_invalid, 0);
    let first = &preview.items[0];
    assert_eq!(first.item_type, ItemType::Credential);
    assert_eq!(first.url.as_deref(), Some("https://example.test/login"));
    assert_eq!(value(first, "Username"), Some("alice@example.test"));
    // Passwords are never trimmed or altered.
    assert_eq!(value(first, "Password"), Some(" p,\"w "));
    assert_eq!(field_kind(first, "Username"), Some(("text", false)));
    assert_eq!(field_kind(first, "Password"), Some(("password", true)));
    assert_eq!(first.note, "line one\nline two");
    assert_eq!(preview.items[1].title, "other.test");
}

#[test]
fn chrome_android_logins_become_app_links() {
    let file = "name,url,username,password\n\
        App,android://c29tZWhhc2g=@com.example.app/,alice,pw\n";
    let (_, preview) = parse(file.as_bytes()).expect("chrome");
    assert_eq!(
        preview.items[0].url.as_deref(),
        Some("androidapp://com.example.app")
    );
}

#[test]
fn firefox_csv_titles_by_host_and_skips_its_own_account() {
    let file = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\"\n\
        \"https://user@www.example.test:8443/a\",\"alice\",\"pw\",\"\",\"https://example.test\",\"{g}\",\"1\"\n\
        \"chrome://FirefoxAccounts\",\"a\",\"{}\",\"\",\"\",\"{h}\",\"2\"\n";
    let (format, preview) = parse(file.as_bytes()).expect("firefox");
    assert_eq!(format, ImportFormat::Firefox);
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.items[0].title, "example.test:8443");
    assert_eq!(preview.skipped_invalid, 1);
}

#[test]
fn safari_csv_reads_columns_by_name_and_keeps_totp() {
    let file = format!(
        "OTPAuth,Password,Username,URL,Title,Notes\n\
         otpauth://totp/Example:alice?secret={SECRET},pw,alice,https://example.test,Example (alice),note\n"
    );
    let (format, preview) = parse(file.as_bytes()).expect("safari");
    assert_eq!(format, ImportFormat::Safari);
    let item = &preview.items[0];
    assert_eq!(item.title, "Example (alice)");
    assert_eq!(item.note, "note");
    assert_eq!(field_kind(item, "One-time code"), Some(("totp", true)));
}

#[test]
fn onepassword_csv_maps_flags_tags_and_sparse_rows() {
    let file = format!(
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
         Example,example.test,alice,pw,otpauth://totp/x?secret={SECRET},TRUE,FALSE,Work;Home,\"a \"\"q\"\"\nb\"\n\
         ,,,,,,,,\n\
         Bookmark,ionic://localhost,,,,FALSE,TRUE,,\n\
         ,http://localhost:3000/x,,pw,,FALSE,FALSE,,\n"
    );
    let (format, preview) = parse(file.as_bytes()).expect("1password csv");
    assert_eq!(format, ImportFormat::OnePasswordCsv);
    assert_eq!((preview.items.len(), preview.skipped_invalid), (3, 0));
    let first = &preview.items[0];
    assert!(first.favorite);
    assert_eq!(first.tags, ["Work", "Home"]);
    assert_eq!(first.note, "a \"q\"\nb");
    assert_eq!(first.url.as_deref(), Some("example.test"));
    assert_eq!(field_kind(first, "One-time code"), Some(("totp", true)));
    assert_eq!(preview.items[1].tags, ["Archived"]);
    assert_eq!(preview.items[1].url.as_deref(), Some("ionic://localhost"));
    assert_eq!(preview.items[2].title, "localhost:3000");
}

#[test]
fn only_identical_entries_of_a_file_count_as_duplicates() {
    use crate::mem_store::MemStore;

    let file = "name,url,username,password\n\
        Site,https://example.test,,one\n\
        Site,https://example.test,,two\n\
        Site,https://example.test,,one\n";
    let (_, preview) = parse(file.as_bytes()).expect("chrome");
    let mut store = MemStore::default();
    assert_eq!(find_duplicates(&store, &preview.items).expect("dups"), [2]);
    let report = import_items(&mut store, &ctx(), &preview.items, true, None).expect("import");
    assert_eq!(
        (report.imported, report.skipped_duplicates, report.failed),
        (2, 1, 0)
    );
}

#[test]
fn bitwarden_csv_logins_notes_folders_and_custom_fields() {
    let file = format!(
        "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\n\
         Work,1,login,Example,,\"PIN: 1234\nRecovery: a\nb\",0,,\"https://example.test,https://app.example.test\",alice,pw,{SECRET}\n\
         ,,note,Wifi,the note,,0,2025-01-01T00:00:00.000Z,,,,\n\
         ,,login,Steam,,,0,,\"https://example.test/a,b c\",carol,pw,steam://ABCDEF\n"
    );
    let (format, preview) = parse(file.as_bytes()).expect("bitwarden csv");
    assert_eq!(format, ImportFormat::BitwardenCsv);
    let login = &preview.items[0];
    assert!(login.favorite);
    assert_eq!(login.tags, ["Work"]);
    assert_eq!(login.url.as_deref(), Some("https://example.test"));
    assert_eq!(value(login, "Website"), Some("https://app.example.test"));
    assert_eq!(value(login, "Recovery"), Some("a\nb"));
    assert_eq!(field_kind(login, "PIN"), Some(("text", true)));
    assert_eq!(preview.items[1].item_type, ItemType::Note);
    assert_eq!(preview.items[1].note, "the note");
    assert_eq!(preview.items[1].tags, ["Archived"]);
    let steam = &preview.items[2];
    assert_eq!(steam.url.as_deref(), Some("https://example.test/a,b c"));
    assert_eq!(field_kind(steam, "One-time code"), Some(("text", true)));
}

#[test]
fn bitwarden_csv_nameless_fields_save_and_folder_commas_stay() {
    use crate::mem_store::MemStore;

    let file = "folder,type,name,fields,login_uri,login_username,login_password\n\
        \"Bills, taxes\",login,Bank,: orphan,https://example.test,alice,pw\n";
    let (_, preview) = parse(file.as_bytes()).expect("bitwarden csv");
    assert_eq!(preview.items[0].tags, ["Bills, taxes"]);
    assert_eq!(value(&preview.items[0], "Field"), Some("orphan"));
    let mut store = MemStore::default();
    let report = import_items(&mut store, &ctx(), &preview.items, true, None).expect("import");
    assert_eq!((report.imported, report.failed), (1, 0));
}

#[test]
fn bitwarden_json_maps_every_item_type() {
    let file = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Home"}],
      "items": [
        {"type": 1, "name": "Login", "favorite": true, "folderId": "f1", "notes": null,
         "fields": [{"name": "Shown", "value": "v", "type": 0},
                    {"name": "Hidden", "value": "h", "type": 1},
                    {"name": "Linked", "value": null, "type": 3}],
         "login": {"uris": [{"match": null, "uri": "https://example.test"},
                            {"uri": "https://two.example.test"}],
                   "username": "alice", "password": "new", "totp": null,
                   "fido2Credentials": [{"keyValue": "x"}]},
         "passwordHistory": [{"lastUsedDate": "2025-02-01T00:00:00Z", "password": "second"},
                             {"lastUsedDate": "2024-01-01T00:00:00Z", "password": "first"}]},
        {"type": 2, "name": "Note", "notes": "text", "secureNote": {"type": 0},
         "collectionIds": null, "archivedDate": "2025-01-01T00:00:00Z"},
        {"type": 3, "name": "Card", "card": {"cardholderName": "A Person", "brand": "Visa",
         "number": "4111111111111111", "expMonth": "3", "expYear": "2031", "code": "000"}},
        {"type": 4, "name": "Me", "identity": {"firstName": "Ada", "lastName": "Example",
         "ssn": "000-00-0000", "city": "Town"}},
        {"type": 5, "name": "Key", "sshKey": {"privateKey": "not-a-key", "publicKey": "pub"}},
        {"type": 1, "name": "Gone", "deletedDate": "2025-01-01T00:00:00Z"},
        {"type": 99, "name": "Unknown"}
      ]
    }"#;
    let (format, preview) = parse(file.as_bytes()).expect("bitwarden json");
    assert_eq!(format, ImportFormat::BitwardenJson);
    assert_eq!(preview.skipped_trashed, 1);
    assert_eq!(preview.skipped_invalid, 1);
    assert_eq!(preview.skipped_passkeys, 1);
    let types: Vec<ItemType> = preview.items.iter().map(|i| i.item_type).collect();
    assert_eq!(
        types,
        [
            ItemType::Credential,
            ItemType::Note,
            ItemType::Card,
            ItemType::Identity,
            ItemType::DevSecret
        ]
    );
    assert_eq!(preview.items[1].tags, ["Archived"]);
    let login = &preview.items[0];
    assert_eq!(login.tags, ["Home"]);
    assert_eq!(login.password_history, ["first", "second"]);
    assert_eq!(value(login, "Website"), Some("https://two.example.test"));
    assert_eq!(field_kind(login, "Shown"), Some(("text", false)));
    assert_eq!(field_kind(login, "Hidden"), Some(("text", true)));
    assert_eq!(value(login, "Linked"), None);
    assert_eq!(value(&preview.items[2], "Expiry"), Some("03/31"));
    assert_eq!(value(&preview.items[3], "Full name"), Some("Ada Example"));
    assert_eq!(
        field_kind(&preview.items[4], "Private key"),
        Some(("key", true))
    );
}

#[test]
fn encrypted_bitwarden_export_is_reported_as_unsupported() {
    let file = br#"{"encrypted": true, "passwordProtected": true, "data": "2.abc"}"#;
    assert_eq!(parse(file).err(), Some(Error::UnsupportedVersion));
}

#[test]
fn enpass_and_kovakey_json_are_detected() {
    let enpass = br#"{"folders": [], "items": [{"category": "login", "title": "T",
        "fields": [{"label": "Password", "type": "password", "value": "pw"}]}]}"#;
    let (format, preview) = parse(enpass).expect("enpass");
    assert_eq!(format, ImportFormat::Enpass);
    assert_eq!(preview.items.len(), 1);

    let own = br#"{"format": "kovakey-export", "version": 1, "items": []}"#;
    assert_eq!(parse(own).expect("kovakey").0, ImportFormat::KovaKey);
}

#[test]
fn unrecognized_files_are_rejected() {
    for file in [
        &b""[..],
        b"a,b,c\n1,2,3\n",
        b"{\"hello\": 1}",
        // KovaKey's lossy CSV export must not be mistaken for Safari's.
        crate::export::CSV_HEADER.as_bytes(),
        b"{not json",
        b"name,url,username,password\n\"open",
        &[0xFF, 0xFE, 0x00],
    ] {
        assert_eq!(parse(file).err(), Some(Error::Corrupted));
    }
}
