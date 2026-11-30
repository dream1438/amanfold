//! Signed member lists (see `amanfold_core::members`).
//!
//! The server keeps every list of a vault, so a device that has never seen
//! them can check the whole history. It accepts a new list only from an
//! owner or manager, only if it follows the newest one by the same rules
//! devices apply, and only if it names exactly the members who have access
//! once the change is made, with the roles the server holds. Devices do
//! not take the server's word for any of this; the checks here keep an
//! honest server's lists in step with its member table.

use std::sync::Arc;

use amanfold_core::{
    Error as CoreError,
    keys::PublicKeys,
    members::{MemberRole, SignedMemberList},
    sync::{from_cbor, to_cbor},
};
use axum::{
    Json,
    extract::{Path, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    AppState, Authed,
    error::{ApiError, ApiResult},
    store::{self, Role},
    vaults::{caller_keys, require_member},
    wire::B64,
};

/// Largest accepted member list.
pub const MAX_LIST_BYTES: usize = 256 * 1024;

/// The newest list of a vault and its version, if it has one.
pub fn current(c: &Connection, vault: &Uuid) -> ApiResult<Option<SignedMemberList>> {
    let body: Option<Vec<u8>> = c
        .query_row(
            "SELECT body FROM member_lists WHERE vault_id = ?1 ORDER BY version DESC LIMIT 1",
            params![vault.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    body.map(|b| Ok(from_cbor(&b)?)).transpose()
}

/// Version of the newest list (0: none).
pub fn version(c: &Connection, vault: &Uuid) -> ApiResult<u64> {
    let v: i64 = c.query_row(
        "SELECT coalesce(max(version), 0) FROM member_lists WHERE vault_id = ?1",
        params![vault.as_bytes()],
        |r| r.get(0),
    )?;
    Ok(v as u64)
}

/// Lists newer than `since`, oldest first.
pub fn since(c: &Connection, vault: &Uuid, since: u64) -> ApiResult<Vec<B64>> {
    let mut s = c.prepare_cached(
        "SELECT body FROM member_lists WHERE vault_id = ?1 AND version > ?2 ORDER BY version",
    )?;
    let rows = s
        .query_map(
            params![vault.as_bytes(), since.min(i64::MAX as u64) as i64],
            |r| Ok(B64(r.get(0)?)),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Members with access (active), and their roles.
pub fn active_members(c: &Connection, vault: &Uuid) -> ApiResult<Vec<(Uuid, PublicKeys, Role)>> {
    let mut s = c.prepare(
        "SELECT m.account_id, a.public_keys, m.role FROM members m JOIN accounts a ON a.id = m.account_id
         WHERE m.vault_id = ?1 AND m.active = 1",
    )?;
    let rows = s
        .query_map(params![vault.as_bytes()], |r| {
            Ok((
                store::uuid_col(r.get(0)?),
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(id, pk, role)| Ok((id, from_cbor(&pk)?, Role::parse(&role)?)))
        .collect()
}

fn core_role(r: Role) -> MemberRole {
    match r {
        Role::Owner => MemberRole::Owner,
        Role::Manager => MemberRole::Manager,
        Role::Writer => MemberRole::Writer,
        Role::Reader => MemberRole::Reader,
    }
}

/// Whether the newest list names `keys` with `role`.
pub fn lists_member(
    c: &Connection,
    vault: &Uuid,
    keys: &PublicKeys,
    role: Role,
) -> ApiResult<bool> {
    Ok(current(c, vault)?.is_some_and(|l| l.role_of(keys) == Some(core_role(role))))
}

/// Check an uploaded list: made by `signer`, for key epoch `epoch`, the
/// next after the stored one (or the first), and naming exactly `expected`.
/// A list that no longer follows the newest one (someone else changed the
/// members first) is a conflict: sync and retry.
pub fn check(
    c: &Connection,
    vault: &Uuid,
    bytes: &[u8],
    signer: &PublicKeys,
    epoch: u32,
    expected: &[(PublicKeys, Role)],
    seq: u64,
) -> ApiResult<(SignedMemberList, Vec<u8>)> {
    if bytes.len() > MAX_LIST_BYTES {
        return Err(ApiError::TooLarge("member list"));
    }
    let l: SignedMemberList = from_cbor(bytes)?;
    if l.body.vault_id != *vault {
        return Err(ApiError::BadRequest("member list is for another vault"));
    }
    if l.body.signer != *signer {
        return Err(ApiError::BadRequest(
            "member list must be signed by the uploader",
        ));
    }
    if l.body.epoch != epoch {
        return Err(ApiError::Conflict { seq });
    }
    let follows = match current(c, vault)? {
        Some(cur) => l.check_follows(&cur),
        None => l.check_first(),
    };
    match follows {
        Ok(()) => {}
        Err(CoreError::Rollback(_)) => return Err(ApiError::Conflict { seq }),
        Err(_) => return Err(ApiError::BadRequest("member list not allowed")),
    }
    let matches = l.body.members.len() == expected.len()
        && expected
            .iter()
            .all(|(k, r)| l.role_of(k) == Some(core_role(*r)));
    if !matches {
        return Err(ApiError::BadRequest(
            "member list must name exactly the members with access",
        ));
    }
    let canon = to_cbor(&l).to_vec();
    Ok((l, canon))
}

/// Store a checked list.
pub fn store(c: &Connection, vault: &Uuid, l: &SignedMemberList, canon: &[u8]) -> ApiResult<()> {
    c.execute(
        "INSERT INTO member_lists (vault_id, version, epoch, body) VALUES (?1, ?2, ?3, ?4)",
        params![
            vault.as_bytes(),
            l.body.version as i64,
            l.body.epoch as i64,
            canon
        ],
    )?;
    Ok(())
}

/// The members with access, with one change applied.
pub fn expected_with(
    c: &Connection,
    vault: &Uuid,
    change: Option<(Uuid, PublicKeys, Role)>,
) -> ApiResult<Vec<(PublicKeys, Role)>> {
    let mut v: Vec<(Uuid, PublicKeys, Role)> = active_members(c, vault)?;
    if let Some((id, k, r)) = change {
        v.retain(|(a, _, _)| *a != id);
        v.push((id, k, r));
    }
    Ok(v.into_iter().map(|(_, k, r)| (k, r)).collect())
}

/// `POST /v1/vaults/{id}/member-lists` body.
#[derive(Deserialize)]
pub struct ListReq {
    /// From `Account::sign_member_list`.
    member_list: B64,
}

/// `POST /v1/vaults/{id}/member-lists`: publish a new member list naming
/// exactly the members with access now (owners and managers). Used to give
/// a vault made before member lists its first one (owner), and after a
/// member leaves or is removed, so devices stop trusting them at once.
pub async fn publish(
    State(st): State<Arc<AppState>>,
    a: Authed,
    Path(id): Path<Uuid>,
    Json(req): Json<ListReq>,
) -> ApiResult<Json<Value>> {
    let version = st
        .db(move |c| {
            let tx = c.transaction()?;
            let (row, role, _) = require_member(&tx, &id, &a.account_id, true)?;
            if !role.can_manage() {
                return Err(ApiError::Forbidden(
                    "only owners and managers sign member lists",
                ));
            }
            let me = caller_keys(&tx, &a.account_id)?;
            let expected = expected_with(&tx, &id, None)?;
            let (l, canon) = check(
                &tx,
                &id,
                &req.member_list.0,
                &me,
                row.epoch,
                &expected,
                row.seq,
            )?;
            store(&tx, &id, &l, &canon)?;
            tx.commit()?;
            Ok(l.body.version)
        })
        .await?;
    Ok(Json(json!({ "member_list_version": version })))
}
