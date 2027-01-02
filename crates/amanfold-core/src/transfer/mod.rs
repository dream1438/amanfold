//! Moving data in and out: import from other password managers and browsers,
//! and export.
//!
//! Files are parsed here, on the device, and never leave it: an import turns
//! into ordinary encrypted items before anything is uploaded.
//!
//! An import file is untrusted input (someone may send a person a crafted
//! "export"), so parsing has hard size limits, never panics, and cannot
//! produce the apps' own control items. Whatever a format has that Amanfold
//! has no field for is kept as a custom field; anything that cannot be
//! brought over is listed in [`ImportFile::notices`], so the person knows
//! before they delete their old vault.

mod csv;
mod export;
mod json;
mod table;
mod zip;

use std::collections::{BTreeMap, HashMap};

use zeroize::{Zeroize, Zeroizing};

pub use export::{ExportFile, ExportFormat, MIN_BACKUP_PASSWORD, export};

use crate::{
    Error, Result, card,
    hlc::Hlc,
    item::{Item, ItemKind, fields, is_concealed_by_default},
    secret::SecretString,
    site,
    sync::{self, EncryptedRecord, MAX_ITEM_BYTES},
    totp::Totp,
    vault::Vault,
};

/// Largest file accepted.
pub const MAX_FILE_BYTES: usize = 40 * 1024 * 1024;
/// Most items taken from one file.
pub const MAX_IMPORT_ITEMS: usize = 20_000;
/// Most text one item may hold, leaving room for the record's own overhead.
const MAX_DRAFT_BYTES: usize = MAX_ITEM_BYTES - 128 * 1024;
/// Most fields one item may hold.
const MAX_DRAFT_FIELDS: usize = 1000;

/// Something in the file that was not brought over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// The item was imported, but its passkey was not.
    Passkey,
    /// The item was imported, but its attached files were not.
    Attachment,
    /// The item is too large and was left out.
    TooLarge,
    /// The item was in the other app's trash and was left out.
    Trashed,
    /// The item had no content and was left out.
    Empty,
}

impl NoticeKind {
    /// Stable name for the apps.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Attachment => "attachment",
            Self::TooLarge => "too_large",
            Self::Trashed => "trashed",
            Self::Empty => "empty",
        }
    }
}

/// A notice about one item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The item's title.
    pub title: SecretString,
    /// What was left behind.
    pub kind: NoticeKind,
}

/// One field of a [`Draft`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct DraftField {
    name: String,
    value: SecretString,
    concealed: bool,
}

/// An item read from a file, not yet in a vault.
#[derive(Debug, Clone)]
pub struct Draft {
    kind: ItemKind,
    fields: Vec<DraftField>,
}

/// Labels whose values are hidden until revealed.
fn secret_label(label: &str) -> bool {
    let l = label.to_lowercase();
    [
        "password",
        "passcode",
        "passphrase",
        "secret",
        "private key",
        "cvv",
        "cvc",
        "security code",
        "card number",
        "ssn",
        "social security",
        "recovery code",
    ]
    .iter()
    .any(|s| l.contains(s))
        || l.split(|c: char| !c.is_alphanumeric()).any(|w| w == "pin")
}

impl Draft {
    fn new(kind: ItemKind) -> Self {
        Self {
            kind,
            fields: Vec::new(),
        }
    }

    /// Kind of item.
    pub fn kind(&self) -> ItemKind {
        self.kind
    }

    /// Current value of a field.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.expose())
    }

    fn push(&mut self, name: String, value: &str, concealed: bool) {
        self.fields.push(DraftField {
            name,
            value: value.into(),
            concealed,
        });
    }

    /// Set a standard field. Empty values are ignored; a second value for
    /// the same field is kept as a custom field.
    fn set(&mut self, name: &str, value: &str) {
        // A password may start or end with a space; nothing else should.
        let value = if matches!(name, fields::PASSWORD | fields::NOTES) {
            value
        } else {
            value.trim()
        };
        if value.trim().is_empty() && name != fields::PASSWORD || value.is_empty() {
            return;
        }
        match self.get(name) {
            None => self.push(name.to_owned(), value, is_concealed_by_default(name)),
            Some(v) if v == value => {}
            Some(_) => self.custom(name, value, is_concealed_by_default(name)),
        }
    }

    /// Add a custom field, numbering repeated labels.
    fn custom(&mut self, label: &str, value: &str, concealed: bool) {
        if value.trim().is_empty() {
            return;
        }
        let label = match label.trim() {
            "" => "Field",
            l => l,
        };
        let base = format!("{}{label}", fields::CUSTOM_PREFIX);
        let mut name = base.clone();
        let mut n = 2;
        while let Some(v) = self.get(&name) {
            if v == value || self.fields.len() > MAX_DRAFT_FIELDS {
                return;
            }
            name = format!("{base} {n}");
            n += 1;
        }
        self.push(name, value, concealed || secret_label(label));
    }

    fn url(&mut self, value: &str) {
        let value = value.trim();
        if value.is_empty() || self.urls().any(|u| u == value) {
            return;
        }
        let n = self.urls().count();
        let name = match n {
            0 => fields::URL.to_owned(),
            n => format!("{}.{}", fields::URL, n + 1),
        };
        self.push(name, value, false);
    }

    fn urls(&self) -> impl Iterator<Item = &str> {
        self.fields
            .iter()
            .filter(|f| is_url_field(&f.name))
            .map(|f| f.value.expose())
    }

    /// A one-time code secret, or a custom field if Amanfold cannot use it.
    fn totp(&mut self, value: &str) {
        if Totp::parse(value).is_ok() && self.get(fields::TOTP).is_none() {
            self.set(fields::TOTP, value);
        } else {
            self.custom("One-time code", value, true);
        }
    }

    /// A card number. One that fails its checksum is kept as it is, in a
    /// custom field, because the card fields only hold valid numbers.
    fn card_number(&mut self, value: &str) {
        match card::normalise_number(value) {
            Ok(n) => self.set(fields::CARD_NUMBER, &n),
            Err(_) => self.custom("Card number", value, true),
        }
    }

    fn expiry(&mut self, value: &str) {
        match parse_expiry(value) {
            Some((m, y)) => {
                self.set(fields::EXP_MONTH, &m.to_string());
                self.set(fields::EXP_YEAR, &y.to_string());
            }
            None => self.custom("Expiry date", value, false),
        }
    }

    fn exp_parts(&mut self, month: &str, year: &str) {
        match card::parse_month(month) {
            Ok(m) => self.set(fields::EXP_MONTH, &m.to_string()),
            Err(_) => self.custom("Expiry month", month, false),
        }
        match card::parse_year(year) {
            Ok(y) => self.set(fields::EXP_YEAR, &y.to_string()),
            Err(_) => self.custom("Expiry year", year, false),
        }
    }

    fn is_empty(&self) -> bool {
        self.fields.iter().all(|f| f.name == fields::TITLE)
    }

    fn size(&self) -> usize {
        self.fields
            .iter()
            .map(|f| f.name.len() + f.value.expose().len() + 64)
            .sum()
    }

    fn title(&self) -> SecretString {
        self.get(fields::TITLE).unwrap_or("").into()
    }

    fn build(&self, at: Hlc) -> Result<Item> {
        let mut i = Item::new(self.kind, at);
        for f in &self.fields {
            if f.concealed {
                i.set_concealed(&f.name, f.value.expose(), at)?;
            } else {
                i.set(&f.name, f.value.expose(), at)?;
            }
        }
        Ok(i)
    }
}

fn is_url_field(name: &str) -> bool {
    name == fields::URL
        || name
            .strip_prefix("url.")
            .is_some_and(|n| n.parse::<u32>().is_ok())
}

/// Month and year from the forms other apps write: `07/29`, `7/2029`,
/// `2029-07`, `2029-07-31`, `072029`, `202907`, `0729`, `July,2029`.
fn parse_expiry(s: &str) -> Option<(u8, u16)> {
    let parts: Vec<&str> = s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .collect();
    let month = |p: &str| {
        card::parse_month(p).ok().or_else(|| {
            let p = p.to_lowercase();
            const NAMES: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            NAMES
                .iter()
                .position(|n| p.starts_with(n))
                .map(|i| i as u8 + 1)
        })
    };
    let year = |p: &str| card::parse_year(p).ok();
    match parts.as_slice() {
        [y, m] | [y, m, _] if y.len() == 4 && year(y).is_some() => Some((month(m)?, year(y)?)),
        [m, y] => Some((month(m)?, year(y)?)),
        [one] if one.is_ascii() && one.bytes().all(|b| b.is_ascii_digit()) => match one.len() {
            6 if year(&one[..4]).is_some() => Some((month(&one[4..])?, year(&one[..4])?)),
            6 => Some((month(&one[..2])?, year(&one[2..])?)),
            4 => Some((month(&one[..2])?, year(&one[2..])?)),
            _ => None,
        },
        _ => None,
    }
}

/// Collects drafts while a file is read, applying the limits.
#[derive(Debug, Default)]
struct Collector {
    items: Vec<Draft>,
    notices: Vec<Notice>,
}

impl Collector {
    fn notice(&mut self, title: SecretString, kind: NoticeKind) {
        self.notices.push(Notice { title, kind });
    }

    fn add(&mut self, mut d: Draft) -> Result<()> {
        // Control items of the apps never come from a file.
        if d.get(fields::VAULT_INFO).is_some() {
            return Ok(());
        }
        if d.is_empty() {
            if d.get(fields::TITLE).is_some() {
                self.notice(d.title(), NoticeKind::Empty);
            }
            return Ok(());
        }
        if d.get(fields::TITLE).is_none() {
            let t = d
                .urls()
                .find_map(site::saved_site)
                .map(|s| s.display_host)
                .or_else(|| d.get(fields::USERNAME).map(str::to_owned));
            d.set(fields::TITLE, t.as_deref().unwrap_or("Imported item"));
        }
        if d.size() > MAX_DRAFT_BYTES || d.fields.len() > MAX_DRAFT_FIELDS {
            self.notice(d.title(), NoticeKind::TooLarge);
            return Ok(());
        }
        if self.items.len() >= MAX_IMPORT_ITEMS {
            return Err(Error::Import("too_large"));
        }
        self.items.push(d);
        Ok(())
    }
}

/// A file read for import. Nothing is in a vault yet.
#[derive(Debug)]
pub struct ImportFile {
    /// Name of the app it came from, for display.
    pub source: &'static str,
    /// Items found.
    pub items: Vec<Draft>,
    /// What was left behind.
    pub notices: Vec<Notice>,
}

/// Whether `data` is an Amanfold encrypted backup, which needs its password.
pub fn needs_password(data: &[u8]) -> bool {
    export::is_backup(data)
}

/// Read a file exported from a password manager or a browser. The format is
/// recognised from the content, never from the file name.
pub fn read(data: &[u8], password: Option<&str>) -> Result<ImportFile> {
    if data.len() > MAX_FILE_BYTES {
        return Err(Error::Import("too_large"));
    }
    let mut out = Collector::default();
    let source = if export::is_backup(data) {
        let pw = password.ok_or(Error::Import("needs_password"))?;
        export::read_backup(data, pw, &mut out)?;
        "Amanfold"
    } else if data.starts_with(b"PK\x03\x04") {
        read_archive(data, &mut out)?
    } else {
        let text = decode_text(data)?;
        let start = text.trim_start();
        if start.starts_with("-----BEGIN PGP") {
            return Err(Error::Import("encrypted"));
        } else if start.starts_with('{') {
            json::read(&text, &mut out)?
        } else {
            table::read(&text, false, &mut out)?
        }
    };
    if out.items.is_empty() && out.notices.is_empty() {
        return Err(Error::Import("empty"));
    }
    Ok(ImportFile {
        source,
        items: out.items,
        notices: out.notices,
    })
}

/// A ZIP archive: 1Password (`.1pux`), Proton Pass or Dashlane.
fn read_archive(data: &[u8], out: &mut Collector) -> Result<&'static str> {
    let z = zip::Archive::open(data)?;
    if let Some(e) = z.find(|n| n == "export.data") {
        return json::read(&decode_text(&z.read(e)?)?, out);
    }
    if let Some(e) = z.find(|n| n.ends_with("data.json")) {
        return json::read(&decode_text(&z.read(e)?)?, out);
    }
    if z.find(|n| n.ends_with(".pgp")).is_some() {
        return Err(Error::Import("encrypted"));
    }
    let mut source = None;
    let mut total = 0usize;
    for e in z.entries().filter(|e| {
        let n = e.name.to_ascii_lowercase();
        n.ends_with(".csv") && !n.starts_with("__macosx")
    }) {
        let text = decode_text(&z.read(e)?)?;
        total += text.len();
        if total > zip::MAX_ENTRY_BYTES {
            return Err(Error::Import("too_large"));
        }
        if text.trim().is_empty() {
            continue;
        }
        let s = table::read(&text, true, out)?;
        if source.is_none() || s != table::GENERIC {
            source = Some(s);
        }
    }
    source.ok_or(Error::Import("unknown_format"))
}

/// UTF-8 (with or without a byte-order mark) or UTF-16 with one. Anything
/// else is refused: guessing could silently corrupt a password.
fn decode_text(data: &[u8]) -> Result<Zeroizing<String>> {
    let utf16 = |b: &[u8], f: fn([u8; 2]) -> u16| {
        if b.len() % 2 != 0 {
            return Err(Error::Import("not_text"));
        }
        let mut units: Vec<u16> = b.chunks_exact(2).map(|c| f([c[0], c[1]])).collect();
        let s = String::from_utf16(&units).map_err(|_| Error::Import("not_text"));
        units.zeroize();
        s
    };
    let s = match data {
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes)?,
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes)?,
        _ => {
            let b = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
            core::str::from_utf8(b)
                .map_err(|_| Error::Import("not_text"))?
                .to_owned()
        }
    };
    let s = Zeroizing::new(s);
    if s.contains('\0') {
        return Err(Error::Import("not_text"));
    }
    Ok(s)
}

/// What [`import_into`] did.
#[derive(Debug)]
pub struct Imported {
    /// Records to upload, one per new item.
    pub records: Vec<EncryptedRecord>,
    /// Items left out because the vault already has everything in them.
    pub duplicates: usize,
    /// Items that could not be saved.
    pub failed: usize,
}

/// Values of an item, for finding duplicates.
struct Known {
    values: BTreeMap<String, SecretString>,
    hosts: Vec<String>,
}

type Key = (ItemKind, SecretString, SecretString);

fn url_key(u: &str) -> String {
    site::saved_site(u).map_or_else(|| u.to_owned(), |s| s.host)
}

fn known<'a>(kind: ItemKind, values: impl Iterator<Item = (&'a str, &'a str)>) -> (Key, Known) {
    let mut k = Known {
        values: BTreeMap::new(),
        hosts: Vec::new(),
    };
    for (name, v) in values {
        if is_url_field(name) {
            k.hosts.push(url_key(v));
        } else {
            k.values.insert(name.to_owned(), v.into());
        }
    }
    let of = |n: &str| k.values.get(n).cloned().unwrap_or_default();
    let key = match kind {
        ItemKind::Login => (kind, of(fields::USERNAME), of(fields::PASSWORD)),
        ItemKind::Card => (kind, of(fields::CARD_NUMBER), SecretString::default()),
        _ => (kind, of(fields::TITLE), of(fields::NOTES)),
    };
    (key, k)
}

impl Known {
    /// `self` already holds everything `new` has. A login's or card's title
    /// may differ: two apps often name the same account differently.
    fn covers(&self, kind: ItemKind, new: &Known) -> bool {
        let named = matches!(kind, ItemKind::Login | ItemKind::Card);
        // Two untitled, address-less logins are not "the same account".
        let same_title = self.values.get(fields::TITLE) == new.values.get(fields::TITLE);
        let title_ok = same_title || (named && (!new.hosts.is_empty() || kind == ItemKind::Card));
        title_ok
            && new.hosts.iter().all(|h| self.hosts.contains(h))
            && new
                .values
                .iter()
                .filter(|(n, _)| n.as_str() != fields::TITLE)
                .all(|(n, v)| self.values.get(n) == Some(v))
    }
}

/// Items stop being added once the vault would take this much on the server
/// (which allows 40 MiB): past that, no later edit could be synced either.
const MAX_VAULT_BYTES: usize = 36 * 1024 * 1024;

/// Add a file's items to `vault`. Items the vault already has are skipped,
/// so importing the same file twice changes nothing. `tick` gives each item
/// its timestamp.
pub fn import_into(vault: &mut Vault, file: &ImportFile, tick: impl FnMut() -> Hlc) -> Imported {
    import_up_to(vault, file, tick, MAX_VAULT_BYTES)
}

fn import_up_to(
    vault: &mut Vault,
    file: &ImportFile,
    mut tick: impl FnMut() -> Hlc,
    max_bytes: usize,
) -> Imported {
    let mut bytes: usize = vault.all_items().map(sync::sealed_size).sum();
    let mut seen: HashMap<Key, Vec<Known>> = HashMap::new();
    for i in vault.all_items().filter(|i| !i.is_deleted()) {
        let (key, k) = known(
            i.kind(),
            i.fields()
                .iter()
                .filter_map(|(n, f)| f.value.as_str().map(|v| (n.as_str(), v))),
        );
        seen.entry(key).or_default().push(k);
    }
    let mut out = Imported {
        records: Vec::with_capacity(file.items.len()),
        duplicates: 0,
        failed: 0,
    };
    for d in &file.items {
        let (key, k) = known(
            d.kind,
            d.fields.iter().map(|f| (f.name.as_str(), f.value.expose())),
        );
        let same = seen.entry(key).or_default();
        if same.iter().any(|s| s.covers(d.kind, &k)) {
            out.duplicates += 1;
            continue;
        }
        let Ok(item) = d.build(tick()) else {
            out.failed += 1;
            continue;
        };
        let size = sync::sealed_size(&item);
        if bytes + size > max_bytes {
            out.failed += 1;
            continue;
        }
        match vault.save(item) {
            Ok(r) => {
                bytes += size;
                out.records.push(r);
                same.push(k);
            }
            Err(_) => out.failed += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests;
