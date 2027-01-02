//! JSON exports: Bitwarden, 1Password (the `export.data` inside a `.1pux`)
//! and Proton Pass.

use serde_json::Value;
use zeroize::Zeroize;

use crate::{
    Error, Result,
    item::{ItemKind, fields},
};

use super::{Collector, Draft, NoticeKind};

/// Parsed JSON whose strings are wiped on drop.
pub(super) struct Secret(pub(super) Value);

impl Drop for Secret {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

/// A string member, or `""`.
fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

/// Members of a list (or nothing).
fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}

/// A scalar as text.
fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

pub(super) fn read(t: &str, out: &mut Collector) -> Result<&'static str> {
    let j = Secret(serde_json::from_str(t.trim()).map_err(|_| Error::Import("damaged"))?);
    let v = &j.0;
    if v["encrypted"].as_bool() == Some(true) {
        return Err(Error::Import("encrypted"));
    }
    if v["accounts"].is_array() {
        onepassword(v, out)?;
        Ok("1Password")
    } else if v["vaults"].is_object() {
        proton(v, out)?;
        Ok("Proton Pass")
    } else if v["items"].is_array() {
        bitwarden(v, out)?;
        Ok("Bitwarden")
    } else {
        Err(Error::Import("unknown_format"))
    }
}

// ---------------------------------------------------------------------------
// Bitwarden
// ---------------------------------------------------------------------------

fn bitwarden(v: &Value, out: &mut Collector) -> Result<()> {
    let place = |id: &str| {
        list(v, "folders")
            .iter()
            .chain(list(v, "collections"))
            .find(|f| !id.is_empty() && s(f, "id") == id)
            .map_or("", |f| s(f, "name"))
    };
    for i in list(v, "items") {
        let title = s(i, "name");
        if i["deletedDate"].is_string() {
            out.notice(title.into(), NoticeKind::Trashed);
            continue;
        }
        let mut d = Draft::new(match i["type"].as_u64() {
            Some(1) => ItemKind::Login,
            Some(3) => ItemKind::Card,
            Some(4) => ItemKind::Identity,
            _ => ItemKind::SecureNote,
        });
        d.set(fields::TITLE, title);
        d.set(fields::NOTES, s(i, "notes"));
        let l = &i["login"];
        for u in list(l, "uris") {
            d.url(s(u, "uri"));
        }
        d.set(fields::USERNAME, s(l, "username"));
        d.set(fields::PASSWORD, s(l, "password"));
        if !s(l, "totp").is_empty() {
            d.totp(s(l, "totp"));
        }
        if !list(l, "fido2Credentials").is_empty() {
            out.notice(title.into(), NoticeKind::Passkey);
        }
        let c = &i["card"];
        if c.is_object() {
            d.set(fields::CARDHOLDER, s(c, "cardholderName"));
            if !s(c, "number").is_empty() {
                d.card_number(s(c, "number"));
            }
            d.exp_parts(&text(&c["expMonth"]), &text(&c["expYear"]));
            d.set(fields::CVV, s(c, "code"));
        }
        for (group, labels) in [("identity", IDENTITY), ("sshKey", SSH)] {
            for (key, label) in labels {
                d.custom(label, s(&i[group], key), false);
            }
        }
        for f in list(i, "fields") {
            // Type 3 only points at another field.
            if f["type"].as_u64() != Some(3) {
                d.custom(
                    s(f, "name"),
                    &text(&f["value"]),
                    f["type"].as_u64() == Some(1),
                );
            }
        }
        d.custom("Folder", place(s(i, "folderId")), false);
        for c in list(i, "collectionIds") {
            d.custom("Folder", place(c.as_str().unwrap_or("")), false);
        }
        if !list(i, "attachments").is_empty() {
            out.notice(title.into(), NoticeKind::Attachment);
        }
        out.add(d)?;
    }
    Ok(())
}

const IDENTITY: &[(&str, &str)] = &[
    ("title", "Title"),
    ("firstName", "First name"),
    ("middleName", "Middle name"),
    ("lastName", "Last name"),
    ("username", "Username"),
    ("company", "Company"),
    ("email", "Email"),
    ("phone", "Phone"),
    ("address1", "Address"),
    ("address2", "Address line 2"),
    ("address3", "Address line 3"),
    ("city", "City"),
    ("state", "State"),
    ("postalCode", "Postal code"),
    ("country", "Country"),
    ("ssn", "Social security number"),
    ("passportNumber", "Passport number"),
    ("licenseNumber", "Licence number"),
];

const SSH: &[(&str, &str)] = &[
    ("privateKey", "Private key"),
    ("publicKey", "Public key"),
    ("keyFingerprint", "Fingerprint"),
];

// ---------------------------------------------------------------------------
// 1Password
// ---------------------------------------------------------------------------

fn onepassword(v: &Value, out: &mut Collector) -> Result<()> {
    for vault in list(v, "accounts").iter().flat_map(|a| list(a, "vaults")) {
        let folder = s(&vault["attrs"], "name");
        for i in list(vault, "items") {
            // Older exports wrap each item.
            let i = if i["item"].is_object() { &i["item"] } else { i };
            onepassword_item(i, folder, out)?;
        }
    }
    Ok(())
}

fn onepassword_item(i: &Value, folder: &str, out: &mut Collector) -> Result<()> {
    let (o, det) = (&i["overview"], &i["details"]);
    let title = s(o, "title");
    if s(i, "state") == "trashed" || i["trashed"].as_bool() == Some(true) {
        out.notice(title.into(), NoticeKind::Trashed);
        return Ok(());
    }
    let category = s(i, "categoryUuid");
    let login_fields = list(det, "loginFields");
    let designated = |f: &Value| matches!(s(f, "designation"), "username" | "password");
    let kind = match category {
        "001" | "005" => ItemKind::Login,
        "002" => ItemKind::Card,
        "004" => ItemKind::Identity,
        // Servers, routers and the like: a login if it is used like one.
        _ if login_fields.iter().any(designated) => ItemKind::Login,
        _ => ItemKind::SecureNote,
    };
    let mut d = Draft::new(kind);
    d.set(fields::TITLE, title);
    d.set(fields::NOTES, s(det, "notesPlain"));
    d.url(s(o, "url"));
    for u in list(o, "urls") {
        d.url(s(u, "url"));
    }
    for f in login_fields {
        let value = text(&f["value"]);
        match s(f, "designation") {
            "username" => d.set(fields::USERNAME, &value),
            "password" => d.set(fields::PASSWORD, &value),
            // Other boxes of the web form; buttons and ticks are noise.
            _ if matches!(s(f, "fieldType"), "T" | "E" | "P" | "N" | "TEL") => {
                d.custom(s(f, "name"), &value, s(f, "fieldType") == "P");
            }
            _ => {}
        }
    }
    d.set(fields::PASSWORD, s(det, "password"));
    let mut attached = !det["documentAttributes"].is_null();
    for sec in list(det, "sections") {
        for f in list(sec, "fields") {
            let Some((ty, value)) = f["value"].as_object().and_then(|o| o.iter().next()) else {
                continue;
            };
            let id = s(f, "id");
            let label = match s(f, "title") {
                "" => id,
                t => t,
            };
            match ty.as_str() {
                "totp" => {
                    if !text(value).is_empty() {
                        d.totp(&text(value));
                    }
                }
                "file" => attached = true,
                "creditCardNumber" if kind == ItemKind::Card => {
                    if !text(value).is_empty() {
                        d.card_number(&text(value));
                    }
                }
                "monthYear" if kind == ItemKind::Card && id == "expiry" => {
                    if !value.is_null() {
                        d.expiry(&text(value));
                    }
                }
                "monthYear" => {
                    let t = text(value);
                    let shown = super::parse_expiry(&t).map(|(m, y)| format!("{m:02}/{y}"));
                    d.custom(label, shown.as_deref().unwrap_or(&t), false);
                }
                "date" => {
                    if let Some(t) = value.as_i64() {
                        d.custom(label, &date(t), false);
                    }
                }
                "address" => {
                    let parts: Vec<&str> = ["street", "city", "state", "zip", "country"]
                        .iter()
                        .map(|k| s(value, k))
                        .filter(|p| !p.is_empty())
                        .collect();
                    d.custom(label, &parts.join(", "), false);
                }
                "email" => {
                    let e = match value {
                        Value::Object(_) => s(value, "email_address").to_owned(),
                        v => text(v),
                    };
                    d.custom(label, &e, false);
                }
                "sshKey" => {
                    d.custom(label, s(value, "privateKey"), true);
                }
                _ if kind == ItemKind::Card && id == "cardholder" => {
                    d.set(fields::CARDHOLDER, &text(value));
                }
                _ if kind == ItemKind::Card && id == "cvv" => d.set(fields::CVV, &text(value)),
                _ if kind == ItemKind::Card && id == "pin" => d.set(fields::PIN, &text(value)),
                other => {
                    // An unknown structured value is kept as its JSON.
                    let t = match value {
                        Value::Object(_) | Value::Array(_) => value.to_string(),
                        v => text(v),
                    };
                    d.custom(label, &t, other == "concealed");
                }
            }
        }
    }
    if det["passkey"].is_object() {
        out.notice(title.into(), NoticeKind::Passkey);
    }
    if attached {
        out.notice(title.into(), NoticeKind::Attachment);
    }
    d.custom("Folder", folder, false);
    let tags: Vec<&str> = list(o, "tags").iter().filter_map(Value::as_str).collect();
    d.custom("Tags", &tags.join(", "), false);
    out.add(d)
}

/// `YYYY-MM-DD` of a Unix time (proleptic Gregorian, UTC).
fn date(unix: i64) -> String {
    let z = unix.div_euclid(86_400).clamp(-700_000, 3_000_000) + 719_468;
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

// ---------------------------------------------------------------------------
// Proton Pass
// ---------------------------------------------------------------------------

fn proton(v: &Value, out: &mut Collector) -> Result<()> {
    for vault in v["vaults"].as_object().into_iter().flat_map(|o| o.values()) {
        for i in list(vault, "items") {
            proton_item(i, s(vault, "name"), out)?;
        }
    }
    Ok(())
}

fn proton_item(i: &Value, folder: &str, out: &mut Collector) -> Result<()> {
    let (meta, c) = (&i["data"]["metadata"], &i["data"]["content"]);
    let title = s(meta, "name");
    if i["state"].as_u64() == Some(2) {
        out.notice(title.into(), NoticeKind::Trashed);
        return Ok(());
    }
    let ty = s(&i["data"], "type");
    let mut d = Draft::new(match ty {
        "login" | "alias" => ItemKind::Login,
        "creditCard" => ItemKind::Card,
        "identity" => ItemKind::Identity,
        _ => ItemKind::SecureNote,
    });
    d.set(fields::TITLE, title);
    d.set(fields::NOTES, s(meta, "note"));
    match ty {
        "login" => {
            // `username` is what exports before mid-2024 call the email.
            let name = [s(c, "itemUsername"), s(c, "itemEmail"), s(c, "username")];
            let mut names = name.into_iter().filter(|n| !n.is_empty());
            d.set(fields::USERNAME, names.next().unwrap_or(""));
            for n in names {
                if d.get(fields::USERNAME) != Some(n) {
                    d.custom("Email", n, false);
                }
            }
            d.set(fields::PASSWORD, s(c, "password"));
            for u in list(c, "urls") {
                d.url(u.as_str().unwrap_or(""));
            }
            if !s(c, "totpUri").is_empty() {
                d.totp(s(c, "totpUri"));
            }
            if !list(c, "passkeys").is_empty() {
                out.notice(title.into(), NoticeKind::Passkey);
            }
        }
        "alias" => d.set(fields::USERNAME, s(i, "aliasEmail")),
        "creditCard" => {
            d.set(fields::CARDHOLDER, s(c, "cardholderName"));
            if !s(c, "number").is_empty() {
                d.card_number(s(c, "number"));
            }
            d.set(fields::CVV, s(c, "verificationNumber"));
            if !s(c, "expirationDate").is_empty() {
                d.expiry(s(c, "expirationDate"));
            }
            d.set(fields::PIN, s(c, "pin"));
        }
        _ => {
            for (k, v) in c.as_object().into_iter().flatten() {
                if k == "sections" || k.starts_with("extra") {
                    continue;
                }
                d.custom(&words(k), &text(v), false);
            }
            for key in [
                "extraPersonalDetails",
                "extraAddressDetails",
                "extraContactDetails",
                "extraWorkDetails",
                "extraSections",
                "sections",
            ] {
                for f in list(c, key) {
                    if f["sectionFields"].is_array() {
                        for f in list(f, "sectionFields") {
                            proton_field(&mut d, f);
                        }
                    } else {
                        proton_field(&mut d, f);
                    }
                }
            }
        }
    }
    for f in list(&i["data"], "extraFields") {
        proton_field(&mut d, f);
    }
    if !list(i, "files").is_empty() {
        out.notice(title.into(), NoticeKind::Attachment);
    }
    d.custom("Folder", folder, false);
    out.add(d)
}

fn proton_field(d: &mut Draft, f: &Value) {
    let (label, data) = (s(f, "fieldName"), &f["data"]);
    if s(f, "type") == "totp" {
        if !s(data, "totpUri").is_empty() {
            d.totp(s(data, "totpUri"));
        }
    } else {
        let value = ["content", "timestamp"]
            .iter()
            .map(|k| text(&data[*k]))
            .find(|t| !t.is_empty())
            .unwrap_or_default();
        d.custom(label, &value, s(f, "type") == "hidden");
    }
}

/// `firstName` to `First name`.
fn words(key: &str) -> String {
    let mut out = String::new();
    for (i, c) in key.chars().enumerate() {
        if i == 0 {
            out.extend(c.to_uppercase());
        } else if c.is_uppercase() {
            out.push(' ');
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// JSON inside NordPass CSV cells
// ---------------------------------------------------------------------------

/// `["https://a", "https://b"]`, or plain text if it is not JSON.
pub(super) fn url_list(d: &mut Draft, cell: &str) {
    match serde_json::from_str(cell).map(Secret) {
        Ok(Secret(Value::Array(ref a))) => {
            for u in a {
                d.url(u.as_str().unwrap_or(""));
            }
        }
        _ => d.url(cell),
    }
}

/// `[{"type": "hidden", "label": "...", "value": "..."}]`, or plain text.
pub(super) fn nordpass_fields(d: &mut Draft, cell: &str) {
    match serde_json::from_str(cell).map(Secret) {
        Ok(Secret(Value::Array(ref a))) => {
            for f in a {
                d.custom(s(f, "label"), &text(&f["value"]), s(f, "type") == "hidden");
            }
        }
        _ => d.custom("Custom fields", cell, false),
    }
}
