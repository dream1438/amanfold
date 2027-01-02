use proptest::prelude::*;

use super::*;
use crate::{hlc::Clock, item::FieldValue, vault::VaultKey};

const ONEPUX: &[u8] = include_bytes!("../../tests/fixtures/export.1pux");
const DASHLANE: &[u8] = include_bytes!("../../tests/fixtures/dashlane.zip");

const CHROME: &str = "name,url,username,password,note\r\n\
    Example,https://example.com/login,eslam,\"p\"\"a,ss\",hello\r\n\
    ,https://second.example/,u2, spaced ,\r\n\
    ,android://abc@com.app/,u3,x,\r\n";

const BITWARDEN: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
 {"id":"1","folderId":"f1","type":1,"name":"Mail","notes":"n","fields":[{"name":"Backup","value":"zz","type":1},{"name":"Team","value":"A","type":0},{"name":"link","value":null,"type":3}],
  "login":{"uris":[{"match":null,"uri":"https://mail.example"},{"match":null,"uri":"https://m.example"}],"username":"u","password":"p","totp":"JBSWY3DPEHPK3PXP","fido2Credentials":[{"credentialId":"x"}]}},
 {"id":"2","folderId":null,"type":2,"name":"Note","notes":"body","secureNote":{"type":0}},
 {"id":"3","type":3,"name":"Visa","notes":null,"card":{"cardholderName":"E","brand":"Visa","number":"4111 1111 1111 1111","expMonth":"7","expYear":"2029","code":"123"}},
 {"id":"4","type":4,"name":"Me","identity":{"firstName":"Eslam","ssn":"123","email":"e@example.com"}},
 {"id":"5","type":3,"name":"Store card","card":{"number":"1234567","expMonth":null,"expYear":null}},
 {"id":"6","type":1,"name":"Gone","deletedDate":"2026-01-01","login":{"username":"u"}},
 {"id":"7","type":5,"name":"Key","sshKey":{"privateKey":"PRIV","publicKey":"PUB"}}]}"#;

fn get(f: &ImportFile, title: &str) -> Draft {
    f.items
        .iter()
        .find(|d| d.get(fields::TITLE) == Some(title))
        .unwrap_or_else(|| panic!("no item {title}"))
        .clone()
}

fn csv_file(s: &str) -> ImportFile {
    read(s.as_bytes(), None).unwrap()
}

fn has_notice(f: &ImportFile, title: &str, kind: NoticeKind) -> bool {
    f.notices
        .iter()
        .any(|n| n.title.expose() == title && n.kind == kind)
}

fn vault_with(f: &ImportFile) -> Vault {
    let mut v = Vault::new(VaultKey::generate());
    let mut c = Clock::new(1);
    let r = import_into(&mut v, f, || c.tick(1_000));
    assert_eq!(r.failed, 0);
    v
}

fn all(v: &Vault) -> Vec<Item> {
    v.all_items().cloned().collect()
}

#[test]
fn chrome_keeps_passwords_exactly() {
    let f = csv_file(CHROME);
    assert_eq!(f.source, "Chrome, Edge, Brave or Opera");
    assert_eq!(f.items.len(), 3);
    let d = get(&f, "Example");
    assert_eq!(d.kind(), ItemKind::Login);
    assert_eq!(d.get("password"), Some("p\"a,ss"));
    assert_eq!(d.get("notes"), Some("hello"));
    // Title from the address; spaces around a password are part of it.
    assert_eq!(get(&f, "second.example").get("password"), Some(" spaced "));
    assert_eq!(get(&f, "u3").get("url"), Some("android://abc@com.app/"));
}

#[test]
fn firefox_safari_and_others() {
    let f = csv_file(
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
         \"https://a.example\",\"u\",\"p\",,\"https://a.example\",\"{1}\",\"1\",\"2\",\"3\"\n\
         \"chrome://FirefoxAccounts\",\"x\",\"{}\",,,\"{2}\",\"1\",\"2\",\"3\"\n",
    );
    assert_eq!((f.source, f.items.len()), ("Firefox", 1));
    assert_eq!(f.items[0].fields.len(), 4); // title, url, username, password

    let f = csv_file(
        "Title,URL,Username,Password,Notes,OTPAuth\na.example (u),https://a.example/,u,p,,otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1\n",
    );
    assert_eq!(f.source, "Apple Passwords");
    assert!(f.items[0].get("totp").is_some());

    let f = csv_file(
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,P,\"https://a.example, https://b.example\",e@x.example,nick,p,,,1,2,Home\nnote,N,,,,,text,,1,2,Home\n",
    );
    assert_eq!(f.source, "Proton Pass");
    let d = get(&f, "P");
    assert_eq!(
        (d.get("username"), d.get("custom:Email")),
        (Some("nick"), Some("e@x.example"))
    );
    assert_eq!(d.get("url.2"), Some("https://b.example"));
    assert_eq!(d.get("custom:Folder"), Some("Home"));
    assert_eq!(get(&f, "N").kind(), ItemKind::SecureNote);

    let f = csv_file(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\"Root\",\"K\",\"u\",\"p\",\"k.example\",\"\",\"\",\"0\",\"x\",\"y\"\n",
    );
    assert_eq!(f.source, "KeePass");

    // Semicolons, as spreadsheets save CSV in many countries.
    let f = csv_file("Name;Url;Login;Passwort;Password\nX;x.example;u;;p;y\n");
    assert_eq!(f.source, "CSV");
    assert_eq!(f.items[0].get("password"), Some("p"));
    assert_eq!(f.items[0].get("custom:Extra"), Some("y"));
}

#[test]
fn nordpass_cards() {
    let f = csv_file(
        "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\n\
        L,https://a.example,\"[\"\"https://b.example\"\"]\",u,p,,,,,,,,Work,,,,,,,,,password,\"[{\"\"type\"\":\"\"hidden\"\",\"\"label\"\":\"\"Key\"\",\"\"value\"\":\"\"v\"\"}]\"\n\
        C,,,,,,ESLAM,4111111111111111,123,1111,07/29,11511,,,,,,,,,,credit_card,\n\
        I,,,,,,,,,,,,,Eslam M,0100,e@example.com,Street 1,,Cairo,EG,,identity,\n\
        Work,,,,,,,,,,,,,,,,,,,,,folder,\n",
    );
    assert_eq!((f.source, f.items.len()), ("NordPass", 3));
    let l = get(&f, "L");
    assert_eq!(l.get("url.2"), Some("https://b.example"));
    assert!(
        l.fields
            .iter()
            .any(|x| x.name == "custom:Key" && x.concealed)
    );
    let c = get(&f, "C");
    assert_eq!(c.kind(), ItemKind::Card);
    assert_eq!(
        (c.get("exp_month"), c.get("exp_year")),
        (Some("7"), Some("2029"))
    );
    assert_eq!((c.get("cvv"), c.get("pin")), (Some("123"), Some("1111")));
    assert_eq!(get(&f, "I").kind(), ItemKind::Identity);
    assert_eq!(get(&f, "I").get("custom:full_name"), Some("Eslam M"));
}

#[test]
fn lastpass_notes_and_cards() {
    let f = csv_file(
        "url,username,password,totp,extra,name,grouping,fav\n\
        https://a.example,u,p,,,A,Social,0\n\
        http://sn,,,,secret text,Plain,,0\n\
        http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:ESLAM\nType:Visa\nNumber:4111111111111111\nSecurity Code:123\nStart Date:,\nExpiration Date:July,2029\nNotes:first\nsecond: x\",Card,,0\n",
    );
    assert_eq!((f.source, f.items.len()), ("LastPass", 3));
    let n = get(&f, "Plain");
    assert_eq!((n.kind(), n.get("url")), (ItemKind::SecureNote, None));
    let c = get(&f, "Card");
    assert_eq!(c.kind(), ItemKind::Card);
    assert_eq!(
        (c.get("exp_month"), c.get("exp_year")),
        (Some("7"), Some("2029"))
    );
    assert_eq!(c.get("notes"), Some("first\nsecond: x"));
    assert_eq!(c.get("custom:Start Date"), None);
}

#[test]
fn bitwarden_json() {
    let f = csv_file(BITWARDEN);
    assert_eq!((f.source, f.items.len()), ("Bitwarden", 6));
    let m = get(&f, "Mail");
    assert_eq!(m.get("url.2"), Some("https://m.example"));
    assert_eq!(m.get("custom:Folder"), Some("Work"));
    assert!(
        m.fields
            .iter()
            .any(|x| x.name == "custom:Backup" && x.concealed)
    );
    assert!(
        m.fields
            .iter()
            .any(|x| x.name == "custom:Team" && !x.concealed)
    );
    assert!(has_notice(&f, "Mail", NoticeKind::Passkey));
    assert!(has_notice(&f, "Gone", NoticeKind::Trashed));
    assert_eq!(get(&f, "Visa").get("card_number"), Some("4111111111111111"));
    // Not a valid card number: kept, hidden, in a custom field.
    let s = get(&f, "Store card");
    assert!(
        s.fields
            .iter()
            .any(|x| x.name == "custom:Card number" && x.concealed)
    );
    assert!(
        get(&f, "Key")
            .fields
            .iter()
            .any(|x| x.name == "custom:Private key" && x.concealed)
    );
    vault_with(&f);
}

#[test]
fn onepassword_1pux() {
    let f = read(ONEPUX, None).unwrap();
    assert_eq!((f.source, f.items.len()), ("1Password", 6));
    let d = get(&f, "Dropbox");
    assert_eq!(d.get("username"), Some("wendy"));
    assert_eq!(d.get("password"), Some(" p,\"w "));
    assert_eq!(d.get("url.2"), Some("https://dropbox.example"));
    assert!(d.get("totp").is_some());
    assert_eq!(d.get("custom:joined"), Some("2026-07-31"));
    assert_eq!(d.get("custom:Tags"), Some("a, b"));
    assert_eq!(d.get("custom:remember"), None);
    let c = get(&f, "Visa");
    assert_eq!(
        (c.get("exp_month"), c.get("exp_year")),
        (Some("7"), Some("2029"))
    );
    assert_eq!((c.get("cvv"), c.get("pin")), (Some("123"), Some("9876")));
    assert_eq!(
        get(&f, "Me").get("custom:address"),
        Some("1 Main, Cairo, 11511, eg")
    );
    assert_eq!(get(&f, "Old wifi").get("password"), Some("just-a-password"));
    assert!(has_notice(&f, "Scan", NoticeKind::Attachment));
    assert!(has_notice(&f, "With passkey", NoticeKind::Passkey));
}

#[test]
fn dashlane_archive() {
    let f = read(DASHLANE, None).unwrap();
    assert_eq!((f.source, f.items.len()), ("Dashlane", 5));
    assert_eq!(get(&f, "Shop").get("custom:username2"), Some("second"));
    let c = get(&f, "My card");
    assert_eq!(
        (c.get("exp_month"), c.get("exp_year")),
        (Some("7"), Some("2029"))
    );
    assert_eq!(get(&f, "Door").get("notes"), Some("code\n1234"));
    // Bank accounts and IDs keep their numbers.
    let text = format!(
        "{:?}",
        f.items
            .iter()
            .map(|d| d
                .fields
                .iter()
                .map(|f| f.value.expose().to_owned())
                .collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    assert!(text.contains("99887766") && text.contains("A1"));
}

#[test]
fn proton_json() {
    let f = csv_file(
        r#"{"version":"1","encrypted":false,"vaults":{"v":{"name":"Personal","items":[
      {"state":1,"data":{"type":"login","metadata":{"name":"L","note":"n"},"extraFields":[{"fieldName":"Q","type":"hidden","data":{"content":"h"}}],"content":{"itemEmail":"e@x","itemUsername":"","password":"p","urls":["https://a.example"],"totpUri":"","passkeys":[{}]}}},
      {"state":1,"data":{"type":"creditCard","metadata":{"name":"C","note":""},"content":{"cardholderName":"E","number":"4111111111111111","verificationNumber":"123","expirationDate":"2029-07","pin":"1"}}},
      {"state":2,"data":{"type":"note","metadata":{"name":"T","note":"x"},"content":{}}},
      {"state":1,"aliasEmail":"a@pm","data":{"type":"alias","metadata":{"name":"Al","note":""},"content":{}}}]}}}"#,
    );
    assert_eq!((f.source, f.items.len()), ("Proton Pass", 3));
    assert_eq!(get(&f, "L").get("username"), Some("e@x"));
    assert_eq!(get(&f, "C").get("exp_year"), Some("2029"));
    assert_eq!(get(&f, "Al").get("username"), Some("a@pm"));
    assert!(has_notice(&f, "L", NoticeKind::Passkey) && has_notice(&f, "T", NoticeKind::Trashed));
}

#[test]
fn refusals_say_why() {
    let e = |d: &[u8]| read(d, None).unwrap_err();
    assert_eq!(
        e(br#"{"encrypted":true,"data":"x"}"#),
        Error::Import("encrypted")
    );
    assert_eq!(
        e(b"-----BEGIN PGP MESSAGE-----"),
        Error::Import("encrypted")
    );
    assert_eq!(e(b"a,b,c\n1,2,3\n"), Error::Import("unknown_format"));
    assert_eq!(e(b"<html></html>"), Error::Import("unknown_format"));
    assert_eq!(e(b""), Error::Import("unknown_format"));
    assert_eq!(e(b"name,url,username,password\n"), Error::Import("empty"));
    assert_eq!(e(b"name,password\n\xff\xfe,x\n"), Error::Import("not_text"));
    assert_eq!(e(b"{\"items\":["), Error::Import("damaged"));
    assert_eq!(e(&ONEPUX[..ONEPUX.len() - 30]), Error::Import("damaged"));
    assert_eq!(
        e(&vec![b'a'; MAX_FILE_BYTES + 1]),
        Error::Import("too_large")
    );
}

#[test]
fn damaged_or_lying_archives_are_refused() {
    // A changed byte in the packed data fails the checksum.
    let mut z = DASHLANE.to_vec();
    let at = z.windows(3).position(|w| w == b"pw1").unwrap();
    z[at] = b'q';
    assert_eq!(read(&z, None).unwrap_err(), Error::Import("damaged"));
    // A claimed size over the limit is refused before unpacking.
    let mut z = ONEPUX.to_vec();
    let mut from = 0;
    while let Some(i) = z[from..].windows(4).position(|w| w == b"PK\x01\x02") {
        z[from + i + 24..from + i + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        from += i + 4;
    }
    assert_eq!(read(&z, None).unwrap_err(), Error::Import("too_large"));
}

#[test]
fn utf16_and_arabic() {
    let t = "name,url,username,password\nبنك,https://bank.example,إسلام,كلمة\n";
    let mut b = vec![0xFF, 0xFE];
    b.extend(t.encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(
        get(&read(&b, None).unwrap(), "بنك").get("password"),
        Some("كلمة")
    );
}

#[test]
fn files_cannot_carry_control_items() {
    let f = read(
        br#"{"items":[{"type":2,"name":"Evil","notes":"x","fields":[{"name":"amanfold.vault","value":"team","type":0}]},{"type":2,"name":"ok","notes":"x"}]}"#,
        None,
    )
    .unwrap();
    assert_eq!(f.items.len(), 1);
}

#[test]
fn importing_twice_changes_nothing() {
    let f = csv_file(BITWARDEN);
    let mut v = vault_with(&f);
    assert_eq!(all(&v).len(), 6);
    let mut c = Clock::new(2);
    let r = import_into(&mut v, &f, || c.tick(2_000));
    assert_eq!((r.records.len(), r.duplicates), (0, 6));
    // The same login from a browser, under another name, adds nothing; a
    // different password does.
    let b = csv_file(
        "name,url,username,password,note\nmail.example,https://mail.example/login,u,p,\nmail.example,https://mail.example/login,u,other,\n",
    );
    let r = import_into(&mut v, &b, || c.tick(3_000));
    assert_eq!((r.records.len(), r.duplicates), (1, 1));
    // An item in the trash does not stop it coming back.
    let id = all(&v)
        .iter()
        .find(|i| i.get("title") == Some("Note"))
        .unwrap()
        .id();
    let mut i = v.get(&id).unwrap().clone();
    i.set_deleted(true, c.tick(4_000));
    v.save(i).unwrap();
    assert_eq!(import_into(&mut v, &f, || c.tick(5_000)).records.len(), 1);
}

fn values(items: &[Item]) -> Vec<Vec<(String, FieldValue)>> {
    let mut out: Vec<Vec<_>> = items
        .iter()
        .map(|i| {
            i.fields()
                .iter()
                .map(|(n, f)| (n.clone(), f.value.clone()))
                .collect()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn encrypted_backup_round_trip() {
    let v = vault_with(&read(ONEPUX, None).unwrap());
    let mut items = all(&v);
    let want = values(&items);
    let at = Hlc {
        millis: 9,
        counter: 0,
        device: 1,
    };
    let mut gone = Item::note("gone", "x", at).unwrap();
    gone.set_deleted(true, at);
    items.push(gone);
    let mut info = Item::note("Family", "", at).unwrap();
    info.set(fields::VAULT_INFO, "family", at).unwrap();
    items.push(info);

    let pw = "correct horse battery";
    let b = export(&items, ExportFormat::Backup, Some(pw)).unwrap();
    assert_eq!((b.items, b.left_out), (6, 0));
    assert!(needs_password(&b.data));
    assert!(!b.data.windows(5).any(|w| w == b"wendy"));
    assert_eq!(
        read(&b.data, None).unwrap_err(),
        Error::Import("needs_password")
    );
    assert_eq!(
        read(&b.data, Some("wrong password")).unwrap_err(),
        Error::Decrypt
    );
    let mut bad = b.data.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(read(&bad, Some(pw)).unwrap_err(), Error::Decrypt);
    let back = vault_with(&read(&b.data, Some(pw)).unwrap());
    assert_eq!(values(&all(&back)), want);
    assert!(export(&items, ExportFormat::Backup, Some("short")).is_err());
    assert!(export(&items, ExportFormat::Backup, None).is_err());
}

#[test]
fn readable_exports_come_back() {
    let v = vault_with(&csv_file(BITWARDEN));
    let j = export(&all(&v), ExportFormat::Json, None).unwrap();
    assert_eq!((j.items, j.left_out), (6, 0));
    let back = read(&j.data, None).unwrap();
    assert_eq!(back.source, "Bitwarden");
    let m = get(&back, "Mail");
    assert_eq!(m.get("url.2"), Some("https://m.example"));
    assert!(
        m.fields
            .iter()
            .any(|x| x.name == "custom:Backup" && x.concealed)
    );
    assert_eq!(get(&back, "Me").get("custom:First name"), Some("Eslam"));

    let v = vault_with(&csv_file(CHROME));
    let mut items = all(&v);
    items.push(Item::note("n", "b", Hlc::ZERO).unwrap());
    let c = export(&items, ExportFormat::Csv, None).unwrap();
    assert_eq!((c.items, c.left_out), (3, 1));
    let back = read(&c.data, None).unwrap();
    assert_eq!(back.source, "Chrome, Edge, Brave or Opera");
    assert_eq!(get(&back, "Example").get("password"), Some("p\"a,ss"));
    assert_eq!(
        get(&back, "second.example").get("password"),
        Some(" spaced ")
    );
}

#[test]
fn expiry_forms() {
    for s in [
        "07/29",
        "7/2029",
        "2029-07",
        "2029-07-31",
        "072029",
        "202907",
        "0729",
        "July,2029",
        "07 - 2029",
    ] {
        assert_eq!(parse_expiry(s), Some((7, 2029)), "{s}");
    }
    for s in ["", "13/29", "soon", "1", "٠٧٢٩"] {
        assert_eq!(parse_expiry(s), None, "{s}");
    }
}

#[test]
fn large_imports_are_quick_and_bounded() {
    let mut s = String::from("name,url,username,password\n");
    for i in 0..5_000 {
        s.push_str(&format!("n{i},https://s{i}.example,u,same\n"));
    }
    let f = csv_file(&s);
    assert_eq!(all(&vault_with(&f)).len(), 5_000);
    let big = format!("title,note\nBig,{}\n", "x".repeat(MAX_ITEM_BYTES));
    assert!(has_notice(&csv_file(&big), "Big", NoticeKind::TooLarge));
    let mut s = String::from("title,note\n");
    for i in 0..=MAX_IMPORT_ITEMS {
        s.push_str(&format!("t{i},b\n"));
    }
    assert_eq!(
        read(s.as_bytes(), None).unwrap_err(),
        Error::Import("too_large")
    );
}

proptest! {
    /// Release builds abort on a panic, so no file may cause one.
    #[test]
    fn mutated_files_never_panic(
        which in 0usize..4,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
        cut in any::<prop::sample::Index>(),
        keep in any::<bool>(),
    ) {
        let mut d = [ONEPUX, DASHLANE, BITWARDEN.as_bytes(), CHROME.as_bytes()][which].to_vec();
        for (i, b) in edits {
            let at = i.index(d.len());
            d[at] = b;
        }
        if !keep {
            d.truncate(cut.index(d.len()));
        }
        if let Ok(f) = read(&d, None) {
            vault_with(&f);
        }
    }

    #[test]
    fn any_text_never_panics(s in "(name|type|pin|cardnumber|expirydate|,|\n|\"|;|[a-zé٣0-9/ -]){0,60}") {
        if let Ok(f) = read(format!("title,note,cardnumber,expirydate,totp\n{s}").as_bytes(), None) {
            vault_with(&f);
        }
        let _ = parse_expiry(&s);
    }

    #[test]
    fn csv_cells_round_trip(cells in prop::collection::vec("[ -~\n\réم]{0,12}", 3)) {
        let mut out = String::from("a,b,c\r\n");
        csv::write_row(&mut out, &cells.iter().map(String::as_str).collect::<Vec<_>>());
        let mut got = Vec::new();
        csv::rows(&out, |r| -> core::result::Result<(), ()> {
            got.push(r.iter().map(|c| c.to_string()).collect::<Vec<_>>());
            Ok(())
        }).unwrap();
        if cells.iter().any(|c| !c.is_empty()) {
            prop_assert_eq!(&got[1], &cells);
        }
    }
}

#[test]
fn a_full_vault_takes_no_more() {
    let f = csv_file(
        "name,url,username,password\na,https://a.com,a,1\nb,https://b.com,b,2\nc,https://c.com,c,3\n",
    );
    let mut v = Vault::new(VaultKey::generate());
    let mut c = Clock::new(3);
    let one = {
        let r = import_into(
            &mut vault_with(&f),
            &csv_file("name,url,username,password\nx,https://x.com,x,1\n"),
            || c.tick(1),
        );
        sync::to_cbor(&r.records[0]).len()
    };
    // The estimate is never below the real record.
    assert!(v.all_items().next().is_none());
    let r = import_up_to(&mut v, &f, || c.tick(2), one * 2 + 1024);
    assert_eq!((r.records.len(), r.failed), (2, 1));
    for (i, rec) in v
        .all_items()
        .map(|i| (i, r.records.iter().find(|r| r.item_id == i.id()).unwrap()))
    {
        assert!(sync::sealed_size(i) >= sync::to_cbor(rec).len());
    }
    // Running it again adds what is missing, once there is room.
    let r = import_into(&mut v, &f, || c.tick(3));
    assert_eq!((r.records.len(), r.duplicates, r.failed), (1, 2, 0));
}
