//! CSV exports: browsers (Chrome, Edge, Brave, Opera, Firefox, Safari),
//! Apple Passwords, Bitwarden, LastPass, 1Password, Dashlane, NordPass,
//! Proton Pass, KeePass, RoboForm, and any other table whose header names
//! its columns. Columns are matched by name, so their order never matters.

use core::ops::ControlFlow;

use crate::{
    Error, Result,
    item::{ItemKind, fields},
};

use super::{Collector, Draft, csv, json};

/// Source name when the header is not one we know.
pub(super) const GENERIC: &str = "CSV";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Col {
    Title,
    Username,
    Email,
    Password,
    Url,
    MoreUrls,
    Notes,
    Totp,
    Folder,
    Type,
    /// Bitwarden: `label: value` lines.
    FieldLines,
    /// NordPass: a JSON list.
    FieldList,
    Holder,
    Number,
    Cvv,
    Pin,
    Expiry,
    ExpMonth,
    ExpYear,
    /// Bookkeeping of the other app (ids, dates, flags).
    Ignore,
    Other(String),
}

fn norm(h: &str) -> String {
    h.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn col(header: &str) -> Col {
    match norm(header).as_str() {
        "title" | "name" | "itemname" | "account" => Col::Title,
        "username" | "login" | "loginname" | "loginusername" | "user" | "userid" => Col::Username,
        "email" | "emailaddress" => Col::Email,
        "password" | "pwd" | "pass" | "loginpassword" => Col::Password,
        "url" | "urls" | "uri" | "website" | "loginuri" | "loginurl" | "websiteurl" | "weburl" => {
            Col::Url
        }
        "additionalurls" => Col::MoreUrls,
        "note" | "notes" | "extra" | "comment" | "comments" => Col::Notes,
        "totp"
        | "otp"
        | "otpauth"
        | "otpsecret"
        | "otpurl"
        | "logintotp"
        | "onetimepassword"
        | "2fa"
        | "authenticatorkey"
        | "authenticatorkeytotp" => Col::Totp,
        "folder" | "grouping" | "group" | "category" | "vault" | "collections" | "tags" => {
            Col::Folder
        }
        "type" => Col::Type,
        "fields" => Col::FieldLines,
        "customfields" => Col::FieldList,
        "cardholdername" | "cardholder" | "accountholder" | "nameoncard" => Col::Holder,
        "cardnumber" | "ccnumber" => Col::Number,
        "cvc" | "cvv" | "code" | "securitycode" => Col::Cvv,
        "pin" => Col::Pin,
        "expirydate" | "expirationdate" | "expiry" => Col::Expiry,
        "expirationmonth" | "expmonth" | "expirymonth" => Col::ExpMonth,
        "expirationyear" | "expyear" | "expiryyear" => Col::ExpYear,
        ""
        | "favorite"
        | "favourite"
        | "fav"
        | "favorites"
        | "reprompt"
        | "archived"
        | "guid"
        | "httprealm"
        | "formactionorigin"
        | "timecreated"
        | "timelastused"
        | "timepasswordchanged"
        | "createtime"
        | "modifytime"
        | "created"
        | "modified"
        | "lastmodified"
        | "icon"
        | "matchurl"
        | "archivedate" => Col::Ignore,
        _ => Col::Other(header.trim().to_owned()),
    }
}

fn source(headers: &[String]) -> &'static str {
    let has = |h: &str| headers.iter().any(|x| x == h);
    let only = |allowed: &[&str]| headers.iter().all(|h| allowed.contains(&h.as_str()));
    if has("httprealm") && has("formactionorigin") {
        "Firefox"
    } else if has("loginuri") || has("loginpassword") {
        "Bitwarden"
    } else if has("grouping") && has("extra") {
        "LastPass"
    } else if has("username2") || (has("accountholder") && has("ccnumber")) {
        "Dashlane"
    } else if has("cardholdername") && has("expirydate") {
        "NordPass"
    } else if has("createtime") && has("modifytime") {
        "Proton Pass"
    } else if has("matchurl") && has("pwd") {
        "RoboForm"
    } else if has("archived") && has("favorite") {
        "1Password"
    } else if (has("group") && has("title")) || (has("account") && has("loginname")) {
        "KeePass"
    } else if has("title")
        && has("otpauth")
        && only(&["title", "url", "username", "password", "notes", "otpauth"])
    {
        "Apple Passwords"
    } else if has("name")
        && has("url")
        && has("password")
        && only(&["name", "url", "username", "password", "note"])
    {
        "Chrome, Edge, Brave or Opera"
    } else {
        GENERIC
    }
}

/// Read a table. `lenient` (files inside an archive) also takes tables with
/// neither passwords, cards nor notes, such as Dashlane's list of IDs.
pub(super) fn read(text: &str, lenient: bool, out: &mut Collector) -> Result<&'static str> {
    let mut head: Option<(Vec<Col>, &'static str)> = None;
    let r = csv::rows(text, |row| {
        let Some((cols, _)) = &head else {
            let cols: Vec<Col> = row.iter().map(|h| col(h)).collect();
            let has = |c: Col| cols.contains(&c);
            let known = has(Col::Password)
                && (has(Col::Url) || has(Col::Title) || has(Col::Username) || has(Col::Email))
                || has(Col::Number)
                || has(Col::Title) && has(Col::Notes)
                || lenient && (has(Col::Title) || has(Col::Type));
            if !known {
                return Err(ControlFlow::Break(Error::Import("unknown_format")));
            }
            let names: Vec<String> = row.iter().map(|h| norm(h)).collect();
            head = Some((cols, source(&names)));
            return Ok(());
        };
        line(cols, &row, out).map_err(ControlFlow::<Error, ()>::Break)
    });
    match (r, head) {
        (Err(ControlFlow::Break(e)), _) => Err(e),
        (_, Some((_, s))) => Ok(s),
        _ => Err(Error::Import("unknown_format")),
    }
}

fn line(cols: &[Col], row: &csv::Row, out: &mut Collector) -> Result<()> {
    let first = |c: Col| {
        cols.iter()
            .zip(row)
            .find(|(k, v)| **k == c && !v.trim().is_empty())
            .map_or("", |(_, v)| v.as_str())
    };
    let url = first(Col::Url);
    // Firefox stores its own account this way; it is not a login.
    if url.starts_with("chrome://") {
        return Ok(());
    }
    let kind_text = norm(first(Col::Type));
    if kind_text == "folder" {
        return Ok(());
    }
    // LastPass writes secure notes as logins for this address.
    let lastpass_note = url.trim() == "http://sn";
    if lastpass_note && first(Col::Notes).starts_with("NoteType:Credit Card") {
        return out.add(lastpass_card(
            first(Col::Title),
            first(Col::Folder),
            first(Col::Notes),
        ));
    }
    let kind = if !first(Col::Number).is_empty() || kind_text.contains("card") {
        ItemKind::Card
    } else if lastpass_note || kind_text.contains("note") {
        ItemKind::SecureNote
    } else if kind_text.contains("identity") {
        ItemKind::Identity
    } else if [Col::Password, Col::Totp, Col::Url, Col::Username]
        .into_iter()
        .any(|c| !first(c).is_empty())
        || !first(Col::Email).is_empty() && cols.contains(&Col::Password)
    {
        ItemKind::Login
    } else {
        ItemKind::SecureNote
    };
    let mut d = Draft::new(kind);
    let login = kind == ItemKind::Login;
    // The user name is the email address unless there is a separate one.
    let (user, email) = (first(Col::Username), first(Col::Email));
    for (c, v) in cols.iter().zip(row) {
        let v = v.as_str();
        match c {
            Col::Title => d.set(fields::TITLE, v),
            Col::Username if login => d.set(fields::USERNAME, v),
            Col::Username => d.custom("Username", v, false),
            Col::Email if login && user.is_empty() => d.set(fields::USERNAME, v),
            Col::Email if login && email == user => {}
            Col::Email => d.custom("Email", v, false),
            Col::Password if login => d.set(fields::PASSWORD, v),
            Col::Password => d.custom("Password", v, true),
            Col::Url if lastpass_note => {}
            Col::Url => split_urls(&mut d, v),
            Col::MoreUrls => json::url_list(&mut d, v),
            Col::Notes => d.set(fields::NOTES, v),
            Col::Totp if !v.trim().is_empty() => d.totp(v),
            Col::Totp => {}
            Col::Folder => d.custom("Folder", v, false),
            Col::FieldLines => field_lines(&mut d, v),
            Col::FieldList => json::nordpass_fields(&mut d, v),
            Col::Holder if kind == ItemKind::Card => d.set(fields::CARDHOLDER, v),
            Col::Holder => d.custom("Name", v, false),
            Col::Number if !v.trim().is_empty() => d.card_number(v),
            Col::Number => {}
            Col::Cvv if kind == ItemKind::Card => d.set(fields::CVV, v),
            Col::Cvv => d.custom("Code", v, true),
            Col::Pin if kind == ItemKind::Card => d.set(fields::PIN, v),
            Col::Pin => d.custom("PIN", v, true),
            Col::Expiry if kind == ItemKind::Card && !v.trim().is_empty() => d.expiry(v),
            Col::Expiry => d.custom("Expiry date", v, false),
            Col::ExpMonth => {
                if !v.trim().is_empty() {
                    d.exp_parts(v, "");
                }
            }
            Col::ExpYear => {
                if !v.trim().is_empty() {
                    d.exp_parts("", v);
                }
            }
            Col::Type => {
                // Only worth keeping where it says something new (passport,
                // bank account); "login" and the like are the kind itself.
                let plain = [
                    "login",
                    "password",
                    "note",
                    "securenote",
                    "card",
                    "creditcard",
                ];
                if !matches!(kind, ItemKind::Login) && !plain.contains(&kind_text.as_str()) {
                    d.custom("Type", v, false);
                    if first(Col::Title).is_empty() {
                        d.set(fields::TITLE, v);
                    }
                }
            }
            Col::Ignore => {}
            Col::Other(label) => d.custom(label, v, false),
        }
    }
    // A row cut short or too long (an unquoted comma) must not lose text.
    for v in row.iter().skip(cols.len()) {
        d.custom("Extra", v, true);
    }
    out.add(d)
}

/// One address, or several separated by commas or line breaks. A comma can
/// be part of an address, so only split where every part is one.
fn split_urls(d: &mut Draft, v: &str) {
    let parts: Vec<&str> = v.split([',', '\n']).map(str::trim).collect();
    if parts.len() > 1 && parts.iter().all(|p| p.contains("://")) {
        for p in parts {
            d.url(p);
        }
    } else {
        d.url(v);
    }
}

/// Bitwarden's `fields` column: one `label: value` per line.
fn field_lines(d: &mut Draft, v: &str) {
    for l in v.lines() {
        match l.split_once(": ") {
            Some((k, v)) => d.custom(k, v, false),
            None => d.custom("Field", l, false),
        }
    }
}

/// A LastPass credit card: `label:value` lines, `Notes:` runs to the end.
fn lastpass_card(title: &str, folder: &str, body: &str) -> Draft {
    let mut d = Draft::new(ItemKind::Card);
    d.set(fields::TITLE, title);
    d.custom("Folder", folder, false);
    let mut rest = body;
    while !rest.is_empty() {
        let (l, next) = rest.split_once('\n').unwrap_or((rest, ""));
        let (k, v) = l.split_once(':').unwrap_or(("Notes", l));
        let v = v.trim();
        // LastPass writes an empty date as a lone comma.
        let empty = v.chars().all(|c| c == ',');
        match k.trim() {
            "NoteType" | "Language" => {}
            "Notes" => {
                let at = if l.contains(':') { k.len() + 1 } else { 0 };
                d.set(fields::NOTES, rest[at..].trim());
                break;
            }
            _ if empty => {}
            "Name on Card" => d.set(fields::CARDHOLDER, v),
            "Number" => d.card_number(v),
            "Security Code" => d.set(fields::CVV, v),
            "Expiration Date" => d.expiry(v),
            k => d.custom(k, v, false),
        }
        rest = next;
    }
    d
}
