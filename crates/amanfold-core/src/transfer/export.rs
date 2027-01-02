//! Export: an encrypted backup, or readable files for other apps.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error, Result,
    aead::{self, Context, Envelope},
    item::{FieldValue, Item, ItemKind, fields},
    kdf::{self, KdfParams, SALT_LEN},
    secret::{SecretString, random_uuid},
    site,
    sync::{from_cbor, to_cbor},
};

use super::{Collector, Draft, DraftField, csv, is_url_field};

/// Shortest password accepted for an encrypted backup. Unlike the account,
/// a backup has no Secret Key behind it.
pub const MIN_BACKUP_PASSWORD: usize = 10;

const MAGIC: &[u8] = b"AMANFOLD-BACKUP-1\n";

/// What to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// Everything, encrypted with a password. Amanfold can read it back.
    Backup,
    /// Readable JSON in Bitwarden's layout, which most password managers
    /// import: logins, cards, notes and custom fields.
    Json,
    /// Readable CSV that browsers import: logins only.
    Csv,
}

/// A finished export.
pub struct ExportFile {
    /// File contents.
    pub data: Zeroizing<Vec<u8>>,
    /// Items in it.
    pub items: usize,
    /// Items the format cannot hold.
    pub left_out: usize,
}

#[derive(Serialize, Deserialize)]
struct Header {
    kdf: KdfParams,
    #[serde(with = "serde_bytes")]
    salt: Vec<u8>,
    body: Envelope,
}

#[derive(Serialize, Deserialize)]
struct BackupItem {
    kind: ItemKind,
    fields: Vec<(String, SecretString, bool)>,
}

fn context(h: &KdfParams, salt: &[u8]) -> Context {
    Context::new("backup-file")
        .with(&h.memory_kib.to_be_bytes())
        .with(&h.iterations.to_be_bytes())
        .with(&h.lanes.to_be_bytes())
        .with(salt)
}

/// Write `items` to a file. Items in the trash and the apps' own control
/// items are never included. `password` is for [`ExportFormat::Backup`].
pub fn export(items: &[Item], format: ExportFormat, password: Option<&str>) -> Result<ExportFile> {
    let items: Vec<&Item> = items
        .iter()
        .filter(|i| !i.is_deleted() && i.get(fields::VAULT_INFO).is_none())
        .collect();
    match format {
        ExportFormat::Backup => backup(&items, password.unwrap_or("")),
        ExportFormat::Json => Ok(bitwarden(&items)),
        ExportFormat::Csv => Ok(browser(&items)),
    }
}

// ---------------------------------------------------------------------------
// Encrypted backup
// ---------------------------------------------------------------------------

fn backup(items: &[&Item], password: &str) -> Result<ExportFile> {
    if password.chars().count() < MIN_BACKUP_PASSWORD {
        return Err(Error::InvalidArgument("backup password too short"));
    }
    let body: Vec<BackupItem> = items
        .iter()
        .map(|i| BackupItem {
            kind: i.kind(),
            fields: i
                .fields()
                .iter()
                .filter_map(|(n, f)| match &f.value {
                    FieldValue::Text(v) => Some((n.clone(), v.clone(), false)),
                    FieldValue::Concealed(v) => Some((n.clone(), v.clone(), true)),
                    FieldValue::Removed => None,
                })
                .collect(),
        })
        .collect();
    let params = KdfParams::DEFAULT;
    let salt = kdf::new_salt();
    let key = kdf::derive_backup_key(password, &salt, &params)?;
    let header = Header {
        kdf: params,
        salt: salt.to_vec(),
        body: aead::seal(&key, &context(&params, &salt), &to_cbor(&body)),
    };
    let mut data = Zeroizing::new(MAGIC.to_vec());
    data.extend_from_slice(&to_cbor(&header));
    Ok(ExportFile {
        data,
        items: items.len(),
        left_out: 0,
    })
}

pub(super) fn is_backup(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

pub(super) fn read_backup(data: &[u8], password: &str, out: &mut Collector) -> Result<()> {
    let damaged = |_| Error::Import("damaged");
    let h: Header = from_cbor(data.get(MAGIC.len()..).unwrap_or(&[])).map_err(damaged)?;
    let salt: [u8; SALT_LEN] = h
        .salt
        .as_slice()
        .try_into()
        .map_err(|_| Error::Import("damaged"))?;
    // Costs outside the floor and ceiling are refused before any work.
    let key = kdf::derive_backup_key(password, &salt, &h.kdf)?;
    let body = aead::open(&key, &context(&h.kdf, &salt), &h.body)?;
    let items: Vec<BackupItem> = from_cbor(&body).map_err(damaged)?;
    for i in items {
        out.add(Draft {
            kind: i.kind,
            fields: i
                .fields
                .into_iter()
                .map(|(name, value, concealed)| DraftField {
                    name,
                    value,
                    concealed,
                })
                .collect(),
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Readable files
// ---------------------------------------------------------------------------

/// A URL as other apps write it: Bitwarden knows Android apps by package
/// only, without the signing certificate.
fn plain_url(u: &str) -> String {
    match site::android_app_package(u) {
        Some(pkg) => format!("androidapp://{pkg}"),
        None => u.to_owned(),
    }
}

fn urls(i: &Item) -> Vec<String> {
    let mut named: Vec<(u32, String)> = i
        .fields()
        .iter()
        .filter(|(n, _)| is_url_field(n))
        .filter_map(|(n, f)| {
            let at = n.strip_prefix("url.").map_or(1, |n| n.parse().unwrap_or(1));
            f.value.as_str().map(|v| (at, plain_url(v)))
        })
        .collect();
    named.sort_by_key(|(at, _)| *at);
    named.into_iter().map(|(_, u)| u).collect()
}

fn bitwarden(items: &[&Item]) -> ExportFile {
    let mut left_out = 0;
    let list: Vec<Value> = items
        .iter()
        .filter_map(|i| {
            let get = |n: &str| i.get(n).map_or(Value::Null, Value::from);
            let (ty, key, body, used): (_, _, _, &[&str]) = match i.kind() {
                ItemKind::Login => (
                    1,
                    "login",
                    json!({
                        "uris": urls(i).iter().map(|u| json!({"match": null, "uri": u})).collect::<Vec<_>>(),
                        "username": get(fields::USERNAME),
                        "password": get(fields::PASSWORD),
                        "totp": get(fields::TOTP),
                    }),
                    &[fields::USERNAME, fields::PASSWORD, fields::TOTP],
                ),
                ItemKind::Card => (
                    3,
                    "card",
                    json!({
                        "cardholderName": get(fields::CARDHOLDER),
                        "brand": null,
                        "number": get(fields::CARD_NUMBER),
                        "expMonth": get(fields::EXP_MONTH),
                        "expYear": get(fields::EXP_YEAR),
                        "code": get(fields::CVV),
                    }),
                    &[
                        fields::CARDHOLDER,
                        fields::CARD_NUMBER,
                        fields::EXP_MONTH,
                        fields::EXP_YEAR,
                        fields::CVV,
                    ],
                ),
                ItemKind::SecureNote | ItemKind::Identity => {
                    (2, "secureNote", json!({"type": 0}), &[])
                }
                // No other app can use a passkey from this layout.
                ItemKind::Passkey => {
                    left_out += 1;
                    return None;
                }
            };
            let login = i.kind() == ItemKind::Login;
            let extra: Vec<Value> = i
                .fields()
                .iter()
                .filter(|(n, _)| {
                    let n = n.as_str();
                    !used.contains(&n)
                        && n != fields::TITLE
                        && n != fields::NOTES
                        && !(login && is_url_field(n))
                })
                .filter_map(|(n, f)| {
                    let hidden = matches!(f.value, FieldValue::Concealed(_));
                    let name = n.strip_prefix(fields::CUSTOM_PREFIX).unwrap_or(n);
                    f.value
                        .as_str()
                        .map(|v| json!({"name": name, "value": v, "type": u8::from(hidden)}))
                })
                .collect();
            let mut o = json!({
                "id": random_uuid().to_string(),
                "organizationId": null,
                "folderId": null,
                "type": ty,
                "reprompt": 0,
                "name": i.get(fields::TITLE).unwrap_or(""),
                "notes": get(fields::NOTES),
                "favorite": false,
                "fields": extra,
                "collectionIds": null,
            });
            o[key] = body;
            Some(o)
        })
        .collect();
    let n = list.len();
    let doc = super::json::Secret(json!({"encrypted": false, "folders": [], "items": list}));
    let data = serde_json::to_vec_pretty(&doc.0).expect("JSON values always serialise");
    ExportFile {
        data: Zeroizing::new(data),
        items: n,
        left_out,
    }
}

/// The columns Chrome, Edge, Firefox and Safari all accept. Values are
/// written exactly as they are, also ones starting with `=`: changing them
/// for spreadsheets would change passwords.
fn browser(items: &[&Item]) -> ExportFile {
    let mut out = String::new();
    csv::write_row(&mut out, &["name", "url", "username", "password", "note"]);
    let mut n = 0;
    for i in items.iter().filter(|i| i.kind() == ItemKind::Login) {
        let get = |n: &str| i.get(n).unwrap_or("");
        let u = urls(i);
        csv::write_row(
            &mut out,
            &[
                get(fields::TITLE),
                u.first().map_or("", String::as_str),
                get(fields::USERNAME),
                get(fields::PASSWORD),
                get(fields::NOTES),
            ],
        );
        n += 1;
    }
    let data = Zeroizing::new(out.as_bytes().to_vec());
    out.zeroize();
    ExportFile {
        data,
        items: n,
        left_out: items.len() - n,
    }
}
