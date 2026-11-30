//! Vaults: creation, verified sync, compare-and-swap commits and key rotation.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use amanfold_core::{
    FORMAT_VERSION,
    keys::PublicKeys,
    manifest::{self, SignedManifest},
    sync::{EncryptedRecord, MAX_ITEM_BYTES, from_cbor, to_cbor},
    vault::VaultGrant,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState, Authed,
    error::{ApiError, ApiResult},
    lists, now_secs,
    store::{self, Role},
    wire::B64,
};

type St = State<Arc<AppState>>;

/// Largest stored record: the biggest padded item plus envelope overhead.
pub const MAX_RECORD_BYTES: usize = MAX_ITEM_BYTES + 128 * 1024;
/// Most records in one commit.
pub const MAX_RECORDS_PER_COMMIT: usize = 50_000;
/// Most vaults one account may own.
pub const MAX_OWNED_VAULTS: i64 = 500;

pub(crate) fn caller_keys(c: &Connection, account: &Uuid) -> ApiResult<PublicKeys> {
    let (pk, _) = store::account_keys(c, account)?.ok_or(ApiError::Unauthorized)?;
    Ok(from_cbor(&pk)?)
}

/// The caller's role in a vault; `NotFound` for non-members so vault ids
/// cannot be probed.
pub(crate) fn require_member(
    c: &Connection,
    vault: &Uuid,
    account: &Uuid,
    need_active: bool,
) -> ApiResult<(store::VaultRow, Role, bool)> {
    let (role, active) = store::membership(c, vault, account)?.ok_or(ApiError::NotFound)?;
    let row = store::vault(c, vault)?.ok_or(ApiError::NotFound)?;
    if need_active && !active {
        return Err(ApiError::Forbidden(
            "waiting for the vault key to be shared",
        ));
    }
    Ok((row, role, active))
}

/// Parse an uploaded grant and check its envelope (not its signature: only
/// the recipient can verify that, and does).
pub(crate) fn parse_grant(
    b: &[u8],
    vault: &Uuid,
    epoch: u32,
    granter: &PublicKeys,
) -> ApiResult<(VaultGrant, Vec<u8>)> {
    let g: VaultGrant = from_cbor(b)?;
    if g.format != FORMAT_VERSION {
        return Err(ApiError::BadRequest("unsupported grant format"));
    }
    if g.vault_id != *vault {
        return Err(ApiError::BadRequest("grant is for another vault"));
    }
    if g.epoch != epoch {
        return Err(ApiError::BadRequest("grant is for another key epoch"));
    }
    if g.granter != *granter {
        return Err(ApiError::BadRequest("grant must be made by the uploader"));
    }
    if g.signature.len() != 64 {
        return Err(ApiError::BadRequest("grant signature"));
    }
    let canon = to_cbor(&g).to_vec();
    Ok((g, canon))
}

/// Check an uploaded manifest: signed by `signer`, for this vault, epoch and
/// sequence number.
fn parse_manifest(
    b: &[u8],
    vault: &Uuid,
    epoch: u32,
    current_seq: u64,
    signer: &PublicKeys,
) -> ApiResult<(SignedManifest, Vec<u8>)> {
    let m: SignedManifest = from_cbor(b)?;
    if m.body.signer != *signer {
        return Err(ApiError::BadRequest(
            "manifest must be signed by the uploader",
        ));
    }
    m.verify(std::slice::from_ref(signer))
        .map_err(|_| ApiError::BadRequest("manifest signature"))?;
    if m.body.vault_id != *vault {
        return Err(ApiError::BadRequest("manifest is for another vault"));
    }
    if m.body.seq != current_seq + 1 {
        return Err(ApiError::Conflict { seq: current_seq });
    }
    if m.body.epoch != epoch {
        // A writer on an old key: it must sync, take the new grant and retry.
        return Err(ApiError::Conflict { seq: current_seq });
    }
    let canon = to_cbor(&m).to_vec();
    Ok((m, canon))
}

struct Upload {
    item_id: Uuid,
    digest: [u8; 32],
    bytes: Vec<u8>,
}

/// Check uploaded records: each must be for this vault and epoch, listed in
/// the manifest with exactly its digest, and not too large.
fn parse_records(recs: &[B64], vault: &Uuid, m: &SignedManifest) -> ApiResult<Vec<Upload>> {
    if recs.len() > MAX_RECORDS_PER_COMMIT {
        return Err(ApiError::TooLarge("too many records in one request"));
    }
    let mut seen = BTreeSet::new();
    recs.iter()
        .map(|b| {
            if b.0.len() > MAX_RECORD_BYTES {
                return Err(ApiError::TooLarge("record"));
            }
            let r: EncryptedRecord = from_cbor(&b.0)?;
            if r.format != FORMAT_VERSION {
                return Err(ApiError::BadRequest("unsupported record format"));
            }
            if r.vault_id != *vault || r.key_epoch != m.body.epoch {
                return Err(ApiError::BadRequest(
                    "record is for another vault or key epoch",
                ));
            }
            if !seen.insert(r.item_id) {
                return Err(ApiError::BadRequest("record uploaded twice"));
            }
            let digest = manifest::record_digest(&r);
            if m.body.entries.get(&r.item_id).map(|d| d.0) != Some(digest) {
                return Err(ApiError::BadRequest("record does not match the manifest"));
            }
            Ok(Upload {
                item_id: r.item_id,
                digest,
                bytes: to_cbor(&r).to_vec(),
            })
        })
        .collect()
}

/// After writing, the stored records must be exactly what the manifest lists.
fn check_stored_matches(c: &Connection, vault: &Uuid, m: &SignedManifest) -> ApiResult<u64> {
    let mut s =
        c.prepare("SELECT item_id, digest, length(record) FROM records WHERE vault_id = ?1")?;
    let mut stored = BTreeMap::new();
    let mut bytes = 0u64;
    for row in s.query_map(params![vault.as_bytes()], |r| {
        Ok((
            store::uuid_col(r.get(0)?),
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (id, d, n) = row?;
        bytes += n as u64;
        stored.insert(id, d);
    }
    if stored.len() != m.body.entries.len()
        || m.body
            .entries
            .iter()
            .any(|(id, d)| stored.get(id).map(Vec::as_slice) != Some(&d.0[..]))
    {
        return Err(ApiError::BadRequest(
            "manifest does not match the vault: sync first, and never drop items",
        ));
    }
    Ok(bytes)
}

fn vault_json(id: &Uuid, row: &store::VaultRow, role: Role, active: bool) -> Value {
    json!({
        "vault_id": id,
        "owner_id": row.owner_id,
        "role": role,
        "active": active,
        "epoch": row.epoch,
        "seq": row.seq,
        "needs_rotation": row.needs_rotation,
        "bytes": row.bytes,
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /v1/vaults` body.
#[derive(Deserialize)]
pub struct CreateReq {
    /// The owner's grant to itself (from `Account::create_vault`).
    grant: B64,
    /// The vault's first member list, naming just the owner (from
    /// `Account::sign_member_list`). Optional for older apps.
    #[serde(default)]
    member_list: Option<B64>,
}

/// `POST /v1/vaults`: create a vault owned by the caller.
pub async fn create(
    State(st): St,
    a: Authed,
    Json(req): Json<CreateReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let id = st
        .db(move |c| {
            let me = caller_keys(c, &a.account_id)?;
            let g: VaultGrant = from_cbor(&req.grant.0)?;
            let (g, canon) = parse_grant(&req.grant.0, &g.vault_id, 0, &me)?;
            if g.recipient != me {
                return Err(ApiError::BadRequest("the first grant must be to the owner"));
            }
            let owned: i64 = c.query_row(
                "SELECT count(*) FROM vaults WHERE owner_id = ?1",
                params![a.account_id.as_bytes()],
                |r| r.get(0),
            )?;
            if owned >= MAX_OWNED_VAULTS {
                return Err(ApiError::TooLarge("too many vaults"));
            }
            let tx = c.transaction()?;
            let now = now_secs() as i64;
            let n = tx.execute(
                "INSERT OR IGNORE INTO vaults (id, owner_id, epoch, created_at) VALUES (?1, ?2, 0, ?3)",
                params![g.vault_id.as_bytes(), a.account_id.as_bytes(), now],
            )?;
            if n == 0 {
                return Err(ApiError::Exists("vault"));
            }
            tx.execute(
                "INSERT INTO members (vault_id, account_id, role, active, added_at) VALUES (?1, ?2, 'owner', 1, ?3)",
                params![g.vault_id.as_bytes(), a.account_id.as_bytes(), now],
            )?;
            tx.execute(
                "INSERT INTO grants (vault_id, account_id, epoch, body) VALUES (?1, ?2, 0, ?3)",
                params![g.vault_id.as_bytes(), a.account_id.as_bytes(), canon],
            )?;
            if let Some(l) = &req.member_list {
                let expected = [(me, Role::Owner)];
                let (l, lc) = lists::check(&tx, &g.vault_id, &l.0, &me, 0, &expected, 0)?;
                lists::store(&tx, &g.vault_id, &l, &lc)?;
            }
            tx.commit()?;
            Ok(g.vault_id)
        })
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "vault_id": id }))))
}

/// `GET /v1/vaults`: vaults the caller belongs to.
pub async fn list(State(st): St, a: Authed) -> ApiResult<Json<Value>> {
    let v = st
        .read(move |c| {
            // One query: devices poll this, so no per-vault lookups.
            let mut s = c.prepare(
                "SELECT v.id, m.role, m.active, v.owner_id, v.epoch, v.seq, v.bytes, v.needs_rotation
                 FROM members m JOIN vaults v ON v.id = m.vault_id
                 WHERE m.account_id = ?1 ORDER BY m.added_at",
            )?;
            let rows = s
                .query_map(params![a.account_id.as_bytes()], |r| {
                    Ok((
                        store::uuid_col(r.get(0)?),
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        store::VaultRow {
                            owner_id: store::uuid_col(r.get(3)?),
                            epoch: r.get::<_, i64>(4)? as u32,
                            seq: r.get::<_, i64>(5)? as u64,
                            manifest: None,
                            bytes: r.get::<_, i64>(6)? as u64,
                            needs_rotation: r.get::<_, i64>(7)? != 0,
                        },
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut out = Vec::with_capacity(rows.len());
            for (id, role, active, row) in rows {
                out.push(vault_json(&id, &row, Role::parse(&role)?, active));
            }
            Ok(out)
        })
        .await?;
    Ok(Json(json!({ "vaults": v })))
}

/// `GET /v1/vaults/{id}`: the vault's state and the caller's grants (every
/// epoch, oldest first, so a device can open an old cache and then move to
/// the newest key).
pub async fn get(State(st): St, a: Authed, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let v = st
        .read(move |c| {
            let (row, role, active) = require_member(c, &id, &a.account_id, false)?;
            let mut s = c.prepare(
                "SELECT epoch, body FROM grants WHERE vault_id = ?1 AND account_id = ?2 ORDER BY epoch",
            )?;
            let grants = s
                .query_map(params![id.as_bytes(), a.account_id.as_bytes()], |r| {
                    Ok(json!({ "epoch": r.get::<_, i64>(0)?, "grant": B64(r.get(1)?) }))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let mut v = vault_json(&id, &row, role, active);
            v["grants"] = Value::Array(grants);
            v["member_list_version"] = json!(lists::version(c, &id)?);
            Ok(v)
        })
        .await?;
    Ok(Json(v))
}

/// `GET /v1/vaults/{id}/sync` query.
#[derive(Deserialize)]
pub struct SyncQuery {
    /// Sequence number this device last synced; 0 or absent for everything.
    since: Option<u64>,
    /// Member list version this device has; lists newer than it come back.
    members_since: Option<u64>,
    /// Ask for one page of records (apps from this version on). Without
    /// it the whole answer comes at once, as older apps expect.
    #[serde(default)]
    paged: bool,
    /// Next page: the `next` cursor of the previous page.
    after: Option<Uuid>,
    /// Next page: the `seq` of the first page. If the vault changed since,
    /// the answer is `409 conflict` and the device starts over.
    at: Option<u64>,
}

/// Most records in one page.
pub const PAGE_RECORDS: usize = 500;
/// Page size in record bytes: a page stops after the record that crosses
/// it, so a page holds at least one record however large.
pub const PAGE_BYTES: usize = 2 * 1024 * 1024;

/// `GET /v1/vaults/{id}/sync?since=N&members_since=V&paged=true`: the
/// current signed manifest, the records written after manifest `N`, and the
/// member lists newer than `V`.
///
/// Paged: records come in item-id order, at most [`PAGE_RECORDS`] or about
/// [`PAGE_BYTES`] at a time. While `more` is true, ask again with
/// `after=<next>&at=<seq>` (same `since`); member lists come only on the
/// first page. Collect every page, then pass it all to `LocalVault::sync`.
/// Unpaged (older apps): everything in one answer.
pub async fn sync(
    State(st): St,
    a: Authed,
    Path(id): Path<Uuid>,
    Query(q): Query<SyncQuery>,
) -> ApiResult<Json<Value>> {
    let since = q.since.unwrap_or(0).min(i64::MAX as u64) as i64;
    let v = st
        .read(move |c| {
            let (row, _, _) = require_member(c, &id, &a.account_id, true)?;
            if q.at.is_some_and(|at| at != row.seq) {
                return Err(ApiError::Conflict { seq: row.seq });
            }
            if q.after.is_some() && (q.at.is_none() || !q.paged) {
                return Err(ApiError::BadRequest("a next page needs paged=true and at"));
            }
            let first = q.after.is_none();
            let mut records = Vec::new();
            let mut next = None;
            // Up to date (the common case when a device polls): no records.
            if since < row.seq as i64 {
                let after = q.after.map(|u| u.as_bytes().to_vec()).unwrap_or_default();
                let mut s = c.prepare_cached(
                    "SELECT item_id, record FROM records WHERE vault_id = ?1 AND seq > ?2 AND item_id > ?3 ORDER BY item_id",
                )?;
                let mut rows = s.query(params![id.as_bytes(), since, after])?;
                let mut bytes = 0usize;
                while let Some(r) = rows.next()? {
                    if q.paged && (records.len() >= PAGE_RECORDS || bytes >= PAGE_BYTES) {
                        next = records.last().map(|(id, _): &(Uuid, B64)| *id);
                        break;
                    }
                    let item = store::uuid_col(r.get(0)?);
                    let rec: Vec<u8> = r.get(1)?;
                    bytes += rec.len();
                    records.push((item, B64(rec)));
                }
            }
            let records: Vec<B64> = records.into_iter().map(|(_, r)| r).collect();
            let mut v = json!({
                "epoch": row.epoch,
                "seq": row.seq,
                "manifest": row.manifest.map(B64),
                "records": records,
                "more": next.is_some(),
                "next": next,
                "member_list_version": lists::version(c, &id)?,
            });
            if first {
                v["member_lists"] = json!(lists::since(c, &id, q.members_since.unwrap_or(0))?);
            }
            Ok(v)
        })
        .await?;
    Ok(Json(v))
}

/// `POST /v1/vaults/{id}/commit` body.
#[derive(Deserialize)]
pub struct CommitReq {
    /// From `LocalVault::sign_manifest`, signed after the records below.
    manifest: B64,
    /// Changed records (`SavedItem.record`).
    #[serde(default)]
    records: Vec<B64>,
}

/// What a write is checked against, read before the write starts.
struct Before {
    row: store::VaultRow,
    role: Role,
    me: PublicKeys,
}

/// Charge an upload to the account's volume budget (whole MiB, rounded up).
fn charge_upload(
    st: &AppState,
    a: &Authed,
    manifest: &B64,
    records: &[B64],
    grants: &[B64],
) -> ApiResult<()> {
    let bytes: usize = manifest.0.len()
        + records.iter().map(|r| r.0.len()).sum::<usize>()
        + grants.iter().map(|g| g.0.len()).sum::<usize>();
    let mib = bytes.div_ceil(1024 * 1024).max(1);
    st.limiter.hit_n(
        &format!("upload-mib:{}", a.account_id),
        st.cfg.limits.upload_mib_account,
        u32::try_from(mib).unwrap_or(u32::MAX),
    )
}

/// Read the vault and the caller's keys (on a reader), then check the
/// upload (signatures, CBOR, digests) on a blocking thread holding no
/// database lock. Only the short write that follows takes the writer, so
/// a large upload never stalls everyone else's requests.
async fn prepare<T, F>(st: &AppState, a: Authed, id: Uuid, check: F) -> ApiResult<(Before, T)>
where
    T: Send + 'static,
    F: FnOnce(&Before) -> ApiResult<T> + Send + 'static,
{
    let before = st
        .read(move |c| {
            let (row, role, _) = require_member(c, &id, &a.account_id, true)?;
            let me = caller_keys(c, &a.account_id)?;
            Ok(Before { row, role, me })
        })
        .await?;
    tokio::task::spawn_blocking(move || {
        let t = check(&before)?;
        Ok((before, t))
    })
    .await
    .map_err(|e| ApiError::Internal(format!("check task: {e}")))?
}

/// Inside the write transaction: the vault must be exactly as it was when
/// the upload was checked (compare-and-swap), and the caller still a
/// member with the same role.
fn still_current(
    c: &Connection,
    id: &Uuid,
    a: &Authed,
    before: &Before,
) -> ApiResult<store::VaultRow> {
    let (row, role, _) = require_member(c, id, &a.account_id, true)?;
    if role != before.role {
        return Err(ApiError::Conflict { seq: row.seq });
    }
    if row.seq != before.row.seq || row.epoch != before.row.epoch {
        return Err(ApiError::Conflict { seq: row.seq });
    }
    Ok(row)
}

/// The vault's new size must fit both the vault and the owner's account
/// quota (all vaults the owner holds, shared ones included).
fn check_quota(
    c: &Connection,
    cfg: &crate::Config,
    id: &Uuid,
    owner: &Uuid,
    bytes: u64,
) -> ApiResult<()> {
    if bytes > cfg.max_vault_bytes {
        return Err(ApiError::TooLarge("vault storage limit reached"));
    }
    let others: i64 = c.query_row(
        "SELECT coalesce(sum(bytes), 0) FROM vaults WHERE owner_id = ?1 AND id != ?2",
        params![owner.as_bytes(), id.as_bytes()],
        |r| r.get(0),
    )?;
    if (others.max(0) as u64).saturating_add(bytes) > cfg.max_account_bytes {
        return Err(ApiError::TooLarge("account storage limit reached"));
    }
    Ok(())
}

/// `POST /v1/vaults/{id}/commit`: upload changed records and the new signed
/// manifest atomically. The manifest's sequence number must be exactly one
/// more than the stored one; otherwise `409 conflict` with the current
/// number, and the device syncs and retries.
pub async fn commit(
    State(st): St,
    a: Authed,
    Path(id): Path<Uuid>,
    Json(req): Json<CommitReq>,
) -> ApiResult<Json<Value>> {
    charge_upload(&st, &a, &req.manifest, &req.records, &[])?;
    let (before, (m, canon, uploads)) = prepare(&st, a, id, move |b| {
        if !b.role.can_write() {
            return Err(ApiError::Forbidden("read-only member"));
        }
        let (m, canon) = parse_manifest(&req.manifest.0, &id, b.row.epoch, b.row.seq, &b.me)?;
        let uploads = parse_records(&req.records, &id, &m)?;
        Ok((m, canon, uploads))
    })
    .await?;
    let cfg = st.cfg.clone();
    let seq = st
        .db(move |c| {
            let tx = c.transaction()?;
            let row = still_current(&tx, &id, &a, &before)?;
            let seq = m.body.seq;
            {
                let mut put = tx.prepare_cached(
                    "INSERT INTO records (vault_id, item_id, seq, digest, record) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (vault_id, item_id) DO UPDATE SET seq = ?3, digest = ?4, record = ?5",
                )?;
                for u in &uploads {
                    put.execute(params![id.as_bytes(), u.item_id.as_bytes(), seq as i64, u.digest.to_vec(), u.bytes])?;
                }
            }
            let bytes = check_stored_matches(&tx, &id, &m)?;
            check_quota(&tx, &cfg, &id, &row.owner_id, bytes)?;
            tx.execute(
                "UPDATE vaults SET seq = ?1, manifest = ?2, bytes = ?3 WHERE id = ?4",
                params![seq as i64, canon, bytes as i64, id.as_bytes()],
            )?;
            tx.commit()?;
            Ok(seq)
        })
        .await?;
    Ok(Json(json!({ "seq": seq })))
}

/// `POST /v1/vaults/{id}/rotate` body.
#[derive(Deserialize)]
pub struct RotateReq {
    /// Manifest for the new epoch (after `LocalVault::rotate_key`).
    manifest: B64,
    /// Every record, re-encrypted under the new key.
    records: Vec<B64>,
    /// A new-epoch grant for every remaining member with access, including
    /// the uploader.
    grants: Vec<B64>,
    /// The vault's next member list, naming exactly the remaining members,
    /// signed after `LocalVault::rotate_key` so it proves the new key.
    /// Required once the vault has member lists.
    #[serde(default)]
    member_list: Option<B64>,
}

/// `POST /v1/vaults/{id}/rotate`: replace the vault key after removing a
/// member. Atomic: every record, the manifest and the remaining members'
/// grants change together.
pub async fn rotate(
    State(st): St,
    a: Authed,
    Path(id): Path<Uuid>,
    Json(req): Json<RotateReq>,
) -> ApiResult<Json<Value>> {
    charge_upload(&st, &a, &req.manifest, &req.records, &req.grants)?;
    let (before, (m, canon, uploads, grants, list)) = prepare(&st, a, id, move |b| {
        if !b.role.can_manage() {
            return Err(ApiError::Forbidden(
                "only owners and managers rotate the key",
            ));
        }
        let new_epoch = b.row.epoch + 1;
        let (m, canon) = parse_manifest(&req.manifest.0, &id, new_epoch, b.row.seq, &b.me)?;
        let uploads = parse_records(&req.records, &id, &m)?;
        if uploads.len() != m.body.entries.len() {
            return Err(ApiError::BadRequest("rotation must re-upload every record"));
        }
        // Every item the vault had must still be there.
        if let Some(old) = &b.row.manifest {
            let old: SignedManifest = from_cbor(old)?;
            if old
                .body
                .entries
                .keys()
                .any(|k| !m.body.entries.contains_key(k))
            {
                return Err(ApiError::BadRequest("rotation dropped an item"));
            }
        }
        // Grants keyed by the recipient's canonical public keys.
        let mut grants = BTreeMap::new();
        for g in &req.grants {
            let (g, canon) = parse_grant(&g.0, &id, new_epoch, &b.me)?;
            if grants
                .insert(to_cbor(&g.recipient).to_vec(), canon)
                .is_some()
            {
                return Err(ApiError::BadRequest("two grants for one member"));
            }
        }
        Ok((m, canon, uploads, grants, req.member_list))
    })
    .await?;
    let cfg = st.cfg.clone();
    let (epoch, seq) = st
        .db(move |c| {
            let tx = c.transaction()?;
            let row = still_current(&tx, &id, &a, &before)?;
            let new_epoch = row.epoch + 1;
            // Remaining members with access must each get exactly one grant.
            let mut s = tx.prepare(
                "SELECT m.account_id, a.public_keys FROM members m JOIN accounts a ON a.id = m.account_id
                 WHERE m.vault_id = ?1 AND m.active = 1",
            )?;
            let mut members: BTreeMap<Vec<u8>, Uuid> = BTreeMap::new();
            for r in s.query_map(params![id.as_bytes()], |r| {
                Ok((store::uuid_col(r.get(0)?), r.get::<_, Vec<u8>>(1)?))
            })? {
                let (acc, pk) = r?;
                let pk: PublicKeys = from_cbor(&pk)?;
                members.insert(to_cbor(&pk).to_vec(), acc);
            }
            drop(s);
            let mut by_account = BTreeMap::new();
            for (recipient, g) in grants {
                let acc = members
                    .get(&recipient)
                    .ok_or(ApiError::BadRequest("grant for someone who is not a member"))?;
                if by_account.insert(*acc, g).is_some() {
                    return Err(ApiError::BadRequest("two grants for one member"));
                }
            }
            if by_account.len() != members.len() {
                return Err(ApiError::BadRequest("every remaining member needs a new grant"));
            }
            match &list {
                Some(l) => {
                    let expected = lists::expected_with(&tx, &id, None)?;
                    let (l, lc) = lists::check(&tx, &id, &l.0, &before.me, new_epoch, &expected, row.seq)?;
                    lists::store(&tx, &id, &l, &lc)?;
                }
                None if lists::version(&tx, &id)? > 0 => {
                    return Err(ApiError::BadRequest(
                        "a new member list is needed: update the app",
                    ));
                }
                None => {}
            }
            tx.execute("DELETE FROM records WHERE vault_id = ?1", params![id.as_bytes()])?;
            let seq = m.body.seq;
            {
                let mut put = tx.prepare_cached(
                    "INSERT INTO records (vault_id, item_id, seq, digest, record) VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for u in &uploads {
                    put.execute(params![id.as_bytes(), u.item_id.as_bytes(), seq as i64, u.digest.to_vec(), u.bytes])?;
                }
            }
            let bytes = check_stored_matches(&tx, &id, &m)?;
            check_quota(&tx, &cfg, &id, &row.owner_id, bytes)?;
            for (acc, g) in &by_account {
                tx.execute(
                    "INSERT INTO grants (vault_id, account_id, epoch, body) VALUES (?1, ?2, ?3, ?4)",
                    params![id.as_bytes(), acc.as_bytes(), new_epoch as i64, g],
                )?;
            }
            tx.execute(
                "UPDATE vaults SET epoch = ?1, seq = ?2, manifest = ?3, bytes = ?4, needs_rotation = 0 WHERE id = ?5",
                params![new_epoch as i64, seq as i64, canon, bytes as i64, id.as_bytes()],
            )?;
            tx.commit()?;
            Ok((new_epoch, seq))
        })
        .await?;
    tracing::info!(vault = %id, epoch, "vault key rotated");
    Ok(Json(json!({ "epoch": epoch, "seq": seq })))
}

/// `DELETE /v1/vaults/{id}`: delete a vault and everything in it (owner only).
pub async fn delete(State(st): St, a: Authed, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    st.db(move |c| {
        let (_, role, _) = require_member(c, &id, &a.account_id, false)?;
        if role != Role::Owner {
            return Err(ApiError::Forbidden("only the owner deletes a vault"));
        }
        c.execute("DELETE FROM vaults WHERE id = ?1", params![id.as_bytes()])?;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
