//! `.1pux` import. All data is made up.

use miniz_oxide::deflate::compress_to_vec;

use super::{import_items, parse, ImportFormat, ImportItem};
use crate::error::Error;
use crate::models::ItemType;

/// A one-entry ZIP, stored (method 0) or deflated (8).
fn zip(name: &str, data: &[u8], method: u16) -> Vec<u8> {
    let packed = if method == 8 {
        compress_to_vec(data, 6)
    } else {
        data.to_vec()
    };
    let sizes = [packed.len() as u32, data.len() as u32];
    let name_len = name.len() as u16;
    let mut out = Vec::new();
    out.extend(0x0403_4b50u32.to_le_bytes());
    out.extend([20, 0, 0, 0]);
    out.extend(method.to_le_bytes());
    out.extend([0; 8]); // time, date, crc
    out.extend(sizes.iter().flat_map(|s| s.to_le_bytes()));
    out.extend(name_len.to_le_bytes());
    out.extend([0; 2]);
    out.extend(name.as_bytes());
    out.extend(&packed);
    let central = out.len() as u32;
    out.extend(0x0201_4b50u32.to_le_bytes());
    out.extend([20, 0, 20, 0, 0, 0]);
    out.extend(method.to_le_bytes());
    out.extend([0; 8]);
    out.extend(sizes.iter().flat_map(|s| s.to_le_bytes()));
    out.extend(name_len.to_le_bytes());
    out.extend([0; 12]); // extra, comment, disk, attributes
    out.extend(0u32.to_le_bytes()); // local header offset
    out.extend(name.as_bytes());
    let central_len = out.len() as u32 - central;
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend(central_len.to_le_bytes());
    out.extend(central.to_le_bytes());
    out.extend([0; 2]);
    out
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

const DATA: &str = r#"{"accounts":[{"attrs":{},"vaults":[
{"attrs":{"name":"Personal"},"items":[
 {"favIndex":1,"state":"active","categoryUuid":"001",
  "details":{"loginFields":[
     {"value":"alice","designation":"username","fieldType":"T"},
     {"value":" pw-new ","designation":"password","fieldType":"P"},
     {"value":"on","designation":"","fieldType":"C"}],
   "notesPlain":"a note",
   "passwordHistory":[{"value":"pw-mid","time":20},{"value":"pw-old","time":10}],
   "sections":[{"title":"","fields":[
     {"title":"one-time password","id":"TOTP_1","value":{"totp":"JBSWY3DPEHPK3PXP"}},
     {"title":"recovery","id":"r","value":{"concealed":"code-1"}},
     {"title":"since","id":"s","value":{"date":1709164800}},
     {"title":"contact","id":"e","value":{"email":{"email_address":"a@example.test","provider":null}}},
     {"title":"odd","id":"o","value":{"date":"not a number"}},
     {"title":"scan","id":"f","value":{"file":{"fileName":"x.png","documentId":"d"}}}]}]},
  "overview":{"title":"Example","url":"https://example.test",
   "urls":[{"url":"https://example.test"},{"url":"https://login.example.test"}],"tags":["work"]}},
 {"state":"archived","categoryUuid":"005","details":{"password":"solo"},"overview":{"title":"Old"}},
 {"trashed":true,"categoryUuid":"001","overview":{"title":"Gone"}}
]},
{"attrs":{"name":"Shared"},"items":[
 {"categoryUuid":"002","details":{"sections":[{"fields":[
     {"title":"cardholder name","id":"cardholder","value":{"string":"Alice"}},
     {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
     {"title":"expiry date","id":"expiry","value":{"monthYear":203007}},
     {"title":"verification number","id":"cvv","value":{"concealed":"123"}},
     {"title":"type","id":"type","value":{"creditCardType":"visa"}}]}]},
  "overview":{"title":"Card"}},
 {"categoryUuid":"109","details":{"sections":[{"fields":[
     {"title":"network name","id":"network_name","value":{"string":"home"}},
     {"title":"wireless network password","id":"wireless_password","value":{"concealed":"wifi-pw"}},
     {"title":"wireless security","id":"wireless_security","value":{"menu":"wpa2p"}}]}]},
  "overview":{"title":"Router"}},
 {"categoryUuid":"114","details":{"sections":[{"fields":[
     {"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"PRIV",
       "metadata":{"publicKey":"PUB","fingerprint":"SHA256:x"}}}}]}]},
  "overview":{"title":"Key"}},
 {"categoryUuid":"001","overview":{}}
]}]}]}"#;

fn parsed(method: u16) -> super::ImportPreview {
    let (format, preview) = parse(&zip("export.data", DATA.as_bytes(), method)).expect("1pux");
    assert_eq!(format, ImportFormat::OnePasswordPux);
    preview
}

#[test]
fn logins_keep_history_totp_tags_and_addresses() {
    let preview = parsed(8);
    assert_eq!(preview.items.len(), 5);
    assert_eq!(preview.skipped_trashed, 1);
    assert_eq!(preview.skipped_invalid, 1);

    let login = &preview.items[0];
    assert_eq!(login.title, "Example");
    assert!(login.favorite);
    assert_eq!(login.url.as_deref(), Some("https://example.test"));
    assert_eq!(value(login, "Website"), Some("https://login.example.test"));
    assert_eq!(value(login, "Username"), Some("alice"));
    assert_eq!(value(login, "Password"), Some(" pw-new "));
    assert_eq!(value(login, "One-time code"), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(field_kind(login, "recovery"), Some(("text", true)));
    assert_eq!(value(login, "since"), Some("2024-02-29"));
    assert_eq!(value(login, "contact"), Some("a@example.test"));
    assert_eq!(value(login, "odd"), None);
    assert_eq!(value(login, "scan"), None);
    assert_eq!(login.password_history, ["pw-old", "pw-mid"]);
    assert_eq!(login.tags, ["Personal", "work"]);
    assert_eq!(login.note, "a note");

    let old = &preview.items[1];
    assert_eq!(value(old, "Password"), Some("solo"));
    assert_eq!(old.tags, ["Personal", "Archived"]);
}

#[test]
fn other_categories_use_the_names_kovakey_expects() {
    let preview = parsed(0);
    let card = &preview.items[2];
    assert_eq!(card.item_type, ItemType::Card);
    assert_eq!(value(card, "Cardholder"), Some("Alice"));
    assert_eq!(field_kind(card, "Card number"), Some(("card_number", true)));
    assert_eq!(value(card, "Expiry"), Some("07/30"));
    assert_eq!(field_kind(card, "CVV"), Some(("cvv", true)));
    assert_eq!(value(card, "type"), Some("visa"));

    let wifi = &preview.items[3];
    assert_eq!(wifi.preset_key, "wifi");
    let names: Vec<&str> = wifi.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["Network name", "Password", "Security"]);

    let ssh = &preview.items[4];
    assert_eq!(ssh.item_type, ItemType::DevSecret);
    assert_eq!(value(ssh, "Private key"), Some("PRIV"));
    assert_eq!(value(ssh, "Public key"), Some("PUB"));
}

#[test]
fn preview_is_written_to_the_vault() {
    let preview = parsed(8);
    let mut store = crate::mem_store::MemStore::default();
    let ctx = crate::ops::WriteCtx {
        now_ms: 1_000,
        device_id: "dev-a",
    };
    let report = import_items(&mut store, &ctx, &preview.items, true, None).expect("import");
    assert_eq!(report.imported, 5);
    assert_eq!(report.failed, 0);
}

#[test]
fn damaged_and_foreign_zips_are_rejected() {
    let good = zip("export.data", DATA.as_bytes(), 8);
    for len in [4, 30, good.len() / 2, good.len() - 1] {
        assert!(
            matches!(parse(&good[..len]), Err(Error::Corrupted)),
            "{len}"
        );
    }
    let other = zip("readme.txt", b"hello", 0);
    assert!(matches!(parse(&other), Err(Error::Corrupted)));
    let not_json = zip("export.data", b"hello", 0);
    assert!(matches!(parse(&not_json), Err(Error::Corrupted)));
    let unknown_method = zip("export.data", b"{}", 12);
    assert!(matches!(
        parse(&unknown_method),
        Err(Error::UnsupportedVersion)
    ));
}

#[test]
fn an_entry_claiming_a_huge_size_is_rejected_before_allocating() {
    let mut file = zip("export.data", b"{}", 0);
    let central = file.len() - 22 - 46 - "export.data".len();
    file[central + 24..central + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(parse(&file), Err(Error::InvalidInput)));
}

#[test]
fn deflated_data_longer_than_declared_is_rejected() {
    let mut file = zip("export.data", DATA.as_bytes(), 8);
    let central = file.len() - 22 - 46 - "export.data".len();
    file[central + 24..central + 28].copy_from_slice(&10u32.to_le_bytes());
    assert!(matches!(parse(&file), Err(Error::Corrupted)));
}

/// The example of 1Password's format documentation
/// (<https://support.1password.com/1pux-format/>), with a made-up account.
const DOCUMENTED: &str = r#"{"accounts":[{
 "attrs":{"accountName":"Test User","name":"Test User","avatar":"profile-pic.png",
  "email":"user@example.test","uuid":"ACCOUNT","domain":"https://my.1password.com/"},
 "vaults":[{"attrs":{"uuid":"vault","desc":"","avatar":"pic.png","name":"Personal","type":"P"},
  "items":[{"uuid":"item","favIndex":1,"createdAt":1614298956,"updatedAt":1635346445,
   "state":"active","categoryUuid":"001",
   "details":{
    "loginFields":[{"value":"most-secure-password-ever!","id":"","name":"password",
      "fieldType":"P","designation":"password"}],
    "notesPlain":"This is a note. *bold*! _italic_!",
    "sections":[{"title":"Security","name":"Section_x","fields":[{"title":"PIN","id":"PINID",
      "value":{"concealed":"12345"},"indexAtSource":0,"guarded":false,"multiline":false,
      "dontGenerate":false,"inputTraits":{"keyboard":"default","correction":"default",
      "capitalization":"default"}}]}],
    "passwordHistory":[{"value":"12345password","time":1458322355}],
    "documentAttributes":{"fileName":"My movie.mp4","documentId":"doc","decryptedSize":3605932}},
   "overview":{"subtitle":"","urls":[{"label":"","url":"https://www.dropbox.com/"}],
    "title":"Dropbox","url":"https://www.dropbox.com/","ps":100,"pbe":86.13621,"pgrng":true}}]}]}]}"#;

#[test]
fn the_documented_example_is_read() {
    let (_, preview) = parse(&zip("export.data", DOCUMENTED.as_bytes(), 8)).expect("1pux");
    assert_eq!(preview.items.len(), 1);
    let item = &preview.items[0];
    assert_eq!(item.title, "Dropbox");
    assert!(item.favorite);
    assert_eq!(item.url.as_deref(), Some("https://www.dropbox.com/"));
    assert_eq!(value(item, "Website"), None);
    assert_eq!(value(item, "Password"), Some("most-secure-password-ever!"));
    assert_eq!(field_kind(item, "PIN"), Some(("text", true)));
    assert_eq!(item.password_history, ["12345password"]);
    assert_eq!(item.note, "This is a note. *bold*! _italic_!");
    assert!(item.tags.is_empty());
}
