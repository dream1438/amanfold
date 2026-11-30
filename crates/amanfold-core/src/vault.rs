//! Vaults: vault keys, grants to members, and a local replica that merges
//! remote changes.
//!
//! A vault key is delivered to each member (including the owner's own
//! account) as a [`VaultGrant`]: the key sealed to the member's X25519 public
//! key and signed by the granter's Ed25519 key. The recipient checks the
//! signature against a granter key it already trusts (its own, or one whose
//! fingerprint was verified), so a malicious server cannot slip in its own
//! vault key or substitute a member's public key.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    Error, FORMAT_VERSION, Result,
    aead::{self, Context, Envelope, KEY_LEN, SymmetricKey},
    hlc::MAX_FORWARD_DRIFT_MS,
    item::Item,
    keys::{self, AccountKeys, PublicKeys, Sealed},
    manifest,
    members::{Member, SignedMemberList, check_chain},
    sync::{self, EncryptedRecord},
};

/// A vault's symmetric key and its generation number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKey {
    id: Uuid,
    epoch: u32,
    key: SymmetricKey,
}

impl VaultKey {
    /// A key for a new vault.
    pub fn generate() -> Self {
        Self {
            id: crate::secret::random_uuid(),
            epoch: 0,
            key: keys::new_symmetric_key(),
        }
    }
    /// Vault id.
    pub fn id(&self) -> Uuid {
        self.id
    }
    /// Key generation (incremented on every rotation).
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
    pub(crate) fn key(&self) -> &SymmetricKey {
        &self.key
    }
    /// The next key generation for the same vault (used when removing a member).
    pub fn next(&self) -> Self {
        Self {
            id: self.id,
            epoch: self.epoch.saturating_add(1),
            key: keys::new_symmetric_key(),
        }
    }
}

/// A vault key delivered to one member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultGrant {
    /// Format version.
    pub format: u16,
    /// Vault id.
    pub vault_id: Uuid,
    /// Key generation.
    pub epoch: u32,
    /// Who it is for.
    pub recipient: PublicKeys,
    /// Who created it.
    pub granter: PublicKeys,
    /// The vault key, sealed to the recipient.
    pub sealed: Sealed,
    /// Granter's signature over all of the above.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

fn grant_ctx(vault: &Uuid, epoch: u32) -> Context {
    Context::new("vault-grant")
        .with(vault.as_bytes())
        .with(&epoch.to_be_bytes())
}

fn grant_signed_bytes(g: &VaultGrant) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&g.format.to_be_bytes());
    m.extend_from_slice(g.vault_id.as_bytes());
    m.extend_from_slice(&g.epoch.to_be_bytes());
    m.extend_from_slice(&g.recipient.encryption);
    m.extend_from_slice(&g.recipient.signing);
    m.extend_from_slice(&g.granter.encryption);
    m.extend_from_slice(&g.granter.signing);
    m.extend_from_slice(&g.sealed.ephemeral);
    m.extend_from_slice(g.sealed.body.as_bytes());
    m
}

/// Give `recipient` access to a vault key.
pub fn grant(
    vault: &VaultKey,
    granter: &AccountKeys,
    recipient: &PublicKeys,
) -> Result<VaultGrant> {
    let ctx = grant_ctx(&vault.id, vault.epoch);
    let sealed = keys::seal_to(recipient, &ctx, vault.key.expose())?;
    let mut g = VaultGrant {
        format: FORMAT_VERSION,
        vault_id: vault.id,
        epoch: vault.epoch,
        recipient: *recipient,
        granter: granter.public(),
        sealed,
        signature: Vec::new(),
    };
    g.signature = granter.sign(&ctx, &grant_signed_bytes(&g)).to_vec();
    Ok(g)
}

/// Open a grant addressed to `me`, made by `trusted_granter`.
pub fn accept(g: &VaultGrant, me: &AccountKeys, trusted_granter: &PublicKeys) -> Result<VaultKey> {
    if g.format != FORMAT_VERSION {
        return Err(Error::Malformed("unsupported grant format"));
    }
    // The last epoch could never be rotated again (`next` would overflow).
    if g.epoch == u32::MAX {
        return Err(Error::Malformed("vault key epoch out of range"));
    }
    if g.granter != *trusted_granter {
        return Err(Error::BadSignature);
    }
    if g.recipient != me.public() {
        return Err(Error::Decrypt);
    }
    let ctx = grant_ctx(&g.vault_id, g.epoch);
    let sig: [u8; 64] = g
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::BadSignature)?;
    trusted_granter.verify(&ctx, &grant_signed_bytes(g), &sig)?;
    let raw = me.open_sealed(&ctx, &g.sealed)?;
    let arr: [u8; KEY_LEN] = raw.as_slice().try_into().map_err(|_| Error::Decrypt)?;
    Ok(VaultKey {
        id: g.vault_id,
        epoch: g.epoch,
        key: SymmetricKey::from_array(arr),
    })
}

/// A decrypted local copy of a vault.
#[derive(Debug)]
pub struct Vault {
    key: VaultKey,
    items: BTreeMap<Uuid, (Item, SymmetricKey)>,
    /// Digest of the newest record this device uploaded or accepted, per item.
    digests: BTreeMap<Uuid, [u8; 32]>,
    /// Items listed in a verified manifest: the server may never drop these.
    confirmed: BTreeSet<Uuid>,
    /// Record digest per item in the last manifest this device accepted from
    /// the server. A later manifest that lists a different version must come
    /// with that record, so the server cannot hide a newer version of an
    /// item this device already has.
    base: BTreeMap<Uuid, [u8; 32]>,
    /// The last manifest this device signed, until the server accepts it.
    pending: Option<(u64, BTreeMap<Uuid, [u8; 32]>)>,
    /// Highest manifest sequence number accepted (rollback protection).
    last_seq: Option<u64>,
    /// Items whose newest server record this device could not read or merge
    /// (for example another member reused an item id with another kind, or
    /// sent a record that does not decrypt). They are set aside instead of
    /// failing the whole sync; their digest is kept so this device's
    /// manifests still list the server's version and nothing is dropped.
    quarantined: BTreeSet<Uuid>,
    /// Manifests for this vault carry key proofs (one was seen or made), so
    /// one without a proof is refused. Manifests from app versions before
    /// the proof are accepted only until then.
    key_proofs: bool,
    /// The newest signed member list this device accepted, if the vault has
    /// one. From then on it alone decides who may write and who may hand
    /// out a new key; the server cannot take it back.
    members: Option<SignedMemberList>,
}

impl Vault {
    /// An empty local vault.
    pub fn new(key: VaultKey) -> Self {
        Self {
            key,
            items: BTreeMap::new(),
            digests: BTreeMap::new(),
            confirmed: BTreeSet::new(),
            base: BTreeMap::new(),
            pending: None,
            last_seq: None,
            quarantined: BTreeSet::new(),
            key_proofs: false,
            members: None,
        }
    }

    /// The vault key.
    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    /// Look up an item.
    pub fn get(&self, id: &Uuid) -> Option<&Item> {
        self.items.get(id).map(|(i, _)| i)
    }

    /// Items not in the trash.
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.items
            .values()
            .map(|(i, _)| i)
            .filter(|i| !i.is_deleted())
    }

    /// All items including trashed ones.
    pub fn all_items(&self) -> impl Iterator<Item = &Item> {
        self.items.values().map(|(i, _)| i)
    }

    /// Save a local edit (merged with any existing copy). Returns the record
    /// to upload.
    pub fn save(&mut self, item: Item) -> Result<EncryptedRecord> {
        // Merge before touching the map, so a failed merge loses nothing.
        let (merged, ik) = match self.items.get(&item.id()) {
            Some((old, ik)) => (old.merge(&item)?, ik.clone()),
            None => (item, keys::new_symmetric_key()),
        };
        let rec = sync::encrypt_item(&self.key, &merged, &ik)?;
        self.digests
            .insert(merged.id(), manifest::record_digest(&rec));
        self.items.insert(merged.id(), (merged, ik));
        Ok(rec)
    }

    /// Items set aside because their server record could not be read or
    /// merged (see [`Vault::sync_verified`]). Apps should say so, so the
    /// person can ask the vault's owner to check them.
    pub fn quarantined(&self) -> impl Iterator<Item = &Uuid> {
        self.quarantined.iter()
    }

    /// Apply a record downloaded from the server. Returns a record to upload
    /// if the local copy had changes the server did not. `now_ms` is this
    /// device's clock: timestamps more than [`MAX_FORWARD_DRIFT_MS`] ahead of
    /// it are pulled back first, so a member cannot pin a field (or the
    /// trash flag) with a far-future edit.
    pub fn apply_remote(
        &mut self,
        rec: &EncryptedRecord,
        now_ms: u64,
    ) -> Result<Option<EncryptedRecord>> {
        let (mut remote, rik) = sync::decrypt_item(&self.key, rec)?;
        let limit = now_ms.saturating_add(MAX_FORWARD_DRIFT_MS);
        let clamped = remote.clamp_future(limit);
        // Merge and encrypt first: if either fails, the replica is unchanged.
        let (merged, upload) = match self.items.get(&remote.id()) {
            None if clamped => {
                let up = sync::encrypt_item(&self.key, &remote, &rik)?;
                (remote, Some(up))
            }
            None => (remote, None),
            Some((local, _)) => {
                let mut merged = local.merge(&remote)?;
                // Older local copies may hold far-future stamps from before
                // this check existed.
                let local_clamped = merged.clamp_future(limit);
                let upload = if clamped || local_clamped || merged != remote {
                    Some(sync::encrypt_item(&self.key, &merged, &rik)?)
                } else {
                    None
                };
                (merged, upload)
            }
        };
        let digest = match &upload {
            Some(up) => manifest::record_digest(up),
            None => manifest::record_digest(rec),
        };
        self.digests.insert(merged.id(), digest);
        self.quarantined.remove(&merged.id());
        self.items.insert(merged.id(), (merged, rik));
        Ok(upload)
    }

    /// Rotate to a new vault key (after removing a member). Every item gets a
    /// fresh item key and is re-encrypted, so a removed member who kept old
    /// item keys cannot read future edits. Returns the records to upload; the
    /// caller then issues new grants to the remaining members only.
    pub fn rotate(&mut self) -> Result<Vec<EncryptedRecord>> {
        if self.key.epoch() >= u32::MAX - 1 {
            return Err(Error::InvalidArgument("vault key epoch out of range"));
        }
        let next = self.key.next();
        let mut out = Vec::with_capacity(self.items.len());
        for (item, ik) in self.items.values_mut() {
            *ik = keys::new_symmetric_key();
            let rec = sync::encrypt_item(&next, item, ik)?;
            self.digests
                .insert(item.id(), manifest::record_digest(&rec));
            out.push(rec);
        }
        self.key = next;
        self.key_proofs = true;
        // Rotation replaces every record on the server, so unreadable
        // records set aside by sync are dropped with the old key.
        for id in std::mem::take(&mut self.quarantined) {
            if !self.items.contains_key(&id) {
                self.digests.remove(&id);
                self.confirmed.remove(&id);
                self.base.remove(&id);
            }
        }
        Ok(out)
    }

    /// Sign a manifest of this device's view of the vault, to upload with
    /// its records. The server must accept it only if `seq` is exactly one
    /// more than the manifest it currently holds (compare-and-swap), so two
    /// writers cannot both win; the loser syncs again and retries.
    ///
    /// Nothing is recorded as confirmed until [`Vault::commit_accepted`]: if
    /// the server refuses (another device wrote first), the rollback state is
    /// untouched and the next sync works normally.
    pub fn sign_manifest(&mut self, author: &AccountKeys) -> manifest::SignedManifest {
        // `sync_verified` never accepts u64::MAX, so this cannot overflow.
        let seq = self.last_seq.map_or(1, |s| s.saturating_add(1));
        let m = manifest::SignedManifest::sign(&self.key, seq, self.digests.clone(), author);
        self.pending = Some((seq, self.digests.clone()));
        m
    }

    /// The server accepted the manifest from the last [`Vault::sign_manifest`].
    /// Records its sequence number and items as confirmed, so the next write
    /// can follow without a sync in between.
    pub fn commit_accepted(&mut self) -> Result<()> {
        let (seq, entries) = self
            .pending
            .take()
            .ok_or(Error::InvalidArgument("no signed manifest is waiting"))?;
        if self.last_seq.is_some_and(|s| seq <= s) {
            return Err(Error::InvalidArgument(
                "a newer manifest was already accepted",
            ));
        }
        self.last_seq = Some(seq);
        self.confirmed.extend(entries.keys().copied());
        self.base = entries;
        Ok(())
    }

    /// Verified sync: apply records downloaded from the server against the
    /// vault's signed manifest.
    ///
    /// * `manifest` must be signed by one of `trusted_writers` (the members
    ///   with write access, whose keys came from verified grants).
    /// * Its sequence number must not go backwards (rollback).
    /// * Every downloaded record must be the exact version the manifest lists.
    /// * Every item the manifest lists, and every item a previous manifest
    ///   listed, must be present afterwards (omission).
    ///
    /// Returns records to upload (local changes the server lacked); upload
    /// them, then [`Vault::sign_manifest`].
    pub fn sync_verified(
        &mut self,
        manifest: &manifest::SignedManifest,
        changed: &[EncryptedRecord],
        trusted_writers: &[PublicKeys],
        now_ms: u64,
    ) -> Result<Vec<EncryptedRecord>> {
        let listed;
        let trusted_writers = match &self.members {
            Some(l) => {
                if l.body.epoch != self.key.epoch() {
                    return Err(Error::Rollback("member list does not match the vault key"));
                }
                listed = l.writers();
                &listed[..]
            }
            None => trusted_writers,
        };
        let body = manifest.verify(trusted_writers)?;
        if body.vault_id != self.key.id() {
            return Err(Error::Malformed("manifest for another vault"));
        }
        if body.epoch < self.key.epoch() {
            return Err(Error::Rollback("manifest uses an old vault key"));
        }
        if body.epoch > self.key.epoch() {
            return Err(Error::Malformed(
                "vault key rotated: fetch the new grant first",
            ));
        }
        if manifest.has_key_proof() {
            manifest.check_key_proof(&self.key)?;
        } else if self.key_proofs {
            return Err(Error::BadSignature);
        }
        // A manifest at the last sequence number would leave no next one to
        // sign: refuse it rather than wrap or panic later.
        if body.seq == u64::MAX {
            return Err(Error::Malformed("manifest sequence number out of range"));
        }
        if self.last_seq.is_some_and(|s| body.seq < s) {
            return Err(Error::Rollback("manifest older than one already seen"));
        }
        for rec in changed {
            if body.entries.get(&rec.item_id).map(|d| d.0) != Some(manifest::record_digest(rec)) {
                return Err(Error::Rollback("record does not match the manifest"));
            }
        }
        if self
            .confirmed
            .iter()
            .any(|id| !body.entries.contains_key(id))
        {
            return Err(Error::Rollback("server dropped an item"));
        }
        // A listed version this device has not seen, and was not sent, means
        // the server is hiding a newer edit (which this device would then
        // overwrite on its next upload).
        let sent: BTreeSet<Uuid> = changed.iter().map(|r| r.item_id).collect();
        for (id, d) in &body.entries {
            if sent.contains(id) || !self.items.contains_key(id) {
                continue;
            }
            let known = self.base.get(id) == Some(&d.0) || self.digests.get(id) == Some(&d.0);
            if !known {
                return Err(Error::Rollback(
                    "server withheld a newer version of an item",
                ));
            }
        }
        // Every record here is listed in a manifest a trusted writer signed,
        // so one that cannot be read or merged came from a member (or a
        // buggy client), not the server. Set it aside rather than blocking
        // sync for everyone; the local copy, if any, stays as it was.
        let mut uploads = Vec::new();
        for rec in changed {
            match self.apply_remote(rec, now_ms) {
                Ok(Some(up)) => uploads.push(up),
                Ok(None) => {}
                Err(Error::Merge(_) | Error::Decrypt | Error::Malformed(_)) => {
                    self.digests
                        .insert(rec.item_id, manifest::record_digest(rec));
                    self.quarantined.insert(rec.item_id);
                }
                Err(e) => return Err(e),
            }
        }
        if body
            .entries
            .keys()
            .any(|id| !self.items.contains_key(id) && !self.quarantined.contains(id))
        {
            return Err(Error::Rollback("server withheld an item"));
        }
        self.last_seq = Some(body.seq);
        self.confirmed.extend(body.entries.keys().copied());
        self.base = body.entries.iter().map(|(k, d)| (*k, d.0)).collect();
        self.pending = None;
        self.key_proofs |= manifest.has_key_proof();
        Ok(uploads)
    }
}

/// Plaintext of the local cache, sealed by [`Vault::export_cache`].
#[derive(Serialize, Deserialize)]
struct CacheBody {
    format: u16,
    vault_id: Uuid,
    epoch: u32,
    items: Vec<CachedItem>,
    digests: Vec<(Uuid, manifest::RecordDigest)>,
    confirmed: Vec<Uuid>,
    last_seq: Option<u64>,
    #[serde(default)]
    base: Vec<(Uuid, manifest::RecordDigest)>,
    #[serde(default)]
    quarantined: Vec<Uuid>,
    #[serde(default)]
    key_proofs: bool,
    #[serde(default)]
    members: Option<SignedMemberList>,
}

#[derive(Serialize, Deserialize)]
struct CachedItem {
    item: Item,
    #[serde(with = "serde_bytes")]
    key: [u8; KEY_LEN],
}

impl Drop for CachedItem {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

fn cache_ctx(id: &Uuid, epoch: u32) -> Context {
    Context::new("vault-cache")
        .with(id.as_bytes())
        .with(&epoch.to_be_bytes())
}

impl Vault {
    /// Encrypt this replica for the device's own storage, so the vault opens
    /// offline and keeps its rollback state (manifest sequence number and
    /// confirmed items) across app restarts.
    pub fn export_cache(&self) -> Envelope {
        let body = CacheBody {
            format: FORMAT_VERSION,
            vault_id: self.key.id(),
            epoch: self.key.epoch(),
            items: self
                .items
                .values()
                .map(|(item, ik)| CachedItem {
                    item: item.clone(),
                    key: *ik.expose(),
                })
                .collect(),
            digests: self
                .digests
                .iter()
                .map(|(k, v)| (*k, manifest::RecordDigest(*v)))
                .collect(),
            confirmed: self.confirmed.iter().copied().collect(),
            last_seq: self.last_seq,
            base: self
                .base
                .iter()
                .map(|(k, v)| (*k, manifest::RecordDigest(*v)))
                .collect(),
            quarantined: self.quarantined.iter().copied().collect(),
            key_proofs: self.key_proofs,
            members: self.members.clone(),
        };
        aead::seal(
            self.key.key(),
            &cache_ctx(&self.key.id(), self.key.epoch()),
            &sync::to_cbor(&body),
        )
    }

    /// Reopen a replica saved with [`Vault::export_cache`] under the same key.
    pub fn from_cache(key: VaultKey, cache: &Envelope) -> Result<Self> {
        let raw = aead::open(key.key(), &cache_ctx(&key.id(), key.epoch()), cache)?;
        let body: CacheBody = sync::from_cbor(&raw)?;
        if body.format != FORMAT_VERSION || body.vault_id != key.id() || body.epoch != key.epoch() {
            return Err(Error::Malformed("vault cache"));
        }
        let mut v = Vault::new(key);
        for c in &body.items {
            v.items.insert(
                c.item.id(),
                (c.item.clone(), SymmetricKey::from_array(c.key)),
            );
        }
        v.digests = body.digests.iter().map(|(k, d)| (*k, d.0)).collect();
        v.confirmed = body.confirmed.iter().copied().collect();
        v.last_seq = body.last_seq;
        v.base = body.base.iter().map(|(k, d)| (*k, d.0)).collect();
        v.quarantined = body.quarantined.iter().copied().collect();
        v.key_proofs = body.key_proofs;
        v.members = body.members;
        Ok(v)
    }

    /// Switch to a newer key generation that another member created with
    /// [`Vault::rotate`] (delivered as a new grant). Keeps local items and the
    /// rollback state. Every local item key is replaced, so edits made before
    /// the new records arrive are not readable with the old keys a removed
    /// member may have kept.
    ///
    /// The new key is taken only together with the vault's current
    /// `manifest`: signed by one of `trusted_writers`, for exactly the new
    /// key's epoch, not older than one already seen, and with a key proof
    /// made with the new key. A grant alone is not enough, so a member cannot
    /// plant a far-future key that devices would switch to after the member
    /// is removed: once removed, they are no longer a trusted writer and
    /// cannot sign the manifest that would make it current.
    pub fn rekey(
        &mut self,
        next: VaultKey,
        manifest: &manifest::SignedManifest,
        trusted_writers: &[PublicKeys],
    ) -> Result<()> {
        if next.id() != self.key.id() {
            return Err(Error::InvalidArgument("key for another vault"));
        }
        if next.epoch() <= self.key.epoch() {
            return Err(Error::Rollback("vault key is not newer"));
        }
        let listed;
        let trusted_writers = match &self.members {
            Some(l) => {
                // A rotation publishes a list under the new key with it.
                if l.body.epoch != next.epoch() {
                    return Err(Error::Rollback(
                        "new vault key came without a member list for it",
                    ));
                }
                l.check_key_proof(&next)?;
                listed = l.writers();
                &listed[..]
            }
            None => trusted_writers,
        };
        let body = manifest.verify(trusted_writers)?;
        if body.vault_id != next.id() || body.epoch != next.epoch() {
            return Err(Error::Rollback(
                "new vault key is not the one the vault's manifest uses",
            ));
        }
        if self.last_seq.is_some_and(|s| body.seq < s) {
            return Err(Error::Rollback("manifest older than one already seen"));
        }
        manifest.check_key_proof(&next)?;
        for (_, ik) in self.items.values_mut() {
            *ik = keys::new_symmetric_key();
        }
        self.key = next;
        self.key_proofs = true;
        Ok(())
    }

    /// The newest signed member list this device accepted.
    pub fn member_list(&self) -> Option<&SignedMemberList> {
        self.members.as_ref()
    }

    /// Version of [`Vault::member_list`], 0 if the vault has none yet. Ask
    /// the server for lists newer than this.
    pub fn member_list_version(&self) -> u64 {
        self.members.as_ref().map_or(0, |l| l.body.version)
    }

    /// Check that `granter` may hand out a new key for this vault: an owner
    /// or manager in its member list. Vaults without a list leave this to
    /// the app (owners and managers whose safety number was compared).
    pub fn check_rotation_granter(&self, granter: &PublicKeys) -> Result<()> {
        match &self.members {
            Some(l) if !l.can_manage(granter) => Err(Error::BadSignature),
            _ => Ok(()),
        }
    }

    /// Sign the vault's next member list (its first, if it has none) with
    /// `members` as everyone who has access, under the current key. Upload
    /// it; once the server accepts it, pass it to [`Vault::update_members`].
    pub fn sign_member_list(
        &self,
        author: &AccountKeys,
        members: Vec<Member>,
    ) -> Result<SignedMemberList> {
        SignedMemberList::sign(&self.key, self.members.as_ref(), author, members)
    }

    /// Take the member lists the server returned.
    ///
    /// `lists` are the lists newer than [`Vault::member_list_version`] (or
    /// every list, from the first, when this device has none), oldest first,
    /// and `server_version` the newest version the server says it holds.
    ///
    /// * With a list already: each new one must follow the one before it
    ///   (see [`SignedMemberList::check_follows`]), the last must be
    ///   `server_version`, and the server may not go back to an older
    ///   version or none.
    /// * Without one: the whole chain must check out, one of the lists must
    ///   be signed by one of `anchors` (this account, the member who shared
    ///   the vault with it, or contacts whose safety number was compared),
    ///   and the newest list made under this device's key must prove that
    ///   key. Otherwise the server could have made the history up.
    ///
    /// Lists made under this device's key epoch are checked against the key
    /// (a list under a newer key is checked when that key is taken, in
    /// [`Vault::rekey`]). Returns whether anything changed.
    pub fn update_members(
        &mut self,
        lists: &[SignedMemberList],
        server_version: u64,
        anchors: &[PublicKeys],
    ) -> Result<bool> {
        let have = self.member_list_version();
        if server_version < have {
            return Err(Error::Rollback("server went back to an older member list"));
        }
        let new: Vec<&SignedMemberList> = lists.iter().filter(|l| l.body.version > have).collect();
        if server_version == have {
            return if new.is_empty() {
                Ok(false)
            } else {
                Err(Error::Rollback("member list newer than the server says"))
            };
        }
        if new.last().map(|l| l.body.version) != Some(server_version) {
            return Err(Error::Rollback("server withheld a member list"));
        }
        match &self.members {
            Some(cur) => {
                let mut prev = cur;
                for l in &new {
                    l.check_follows(prev)?;
                    prev = l;
                }
            }
            None => {
                let chain: Vec<SignedMemberList> = new.iter().map(|l| (*l).clone()).collect();
                check_chain(&chain)?;
                if !chain.iter().any(|l| anchors.contains(&l.body.signer)) {
                    return Err(Error::BadSignature);
                }
            }
        }
        for l in &new {
            if l.body.vault_id != self.key.id() {
                return Err(Error::Malformed("member list for another vault"));
            }
        }
        let last = *new.last().expect("checked above");
        if last.body.epoch < self.key.epoch() {
            return Err(Error::Rollback("member list is older than the vault key"));
        }
        for l in new.iter().filter(|l| l.body.epoch == self.key.epoch()) {
            l.check_key_proof(&self.key)?;
        }
        self.members = Some(last.clone());
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hlc::{Clock, Hlc},
        item::fields,
    };

    #[test]
    fn last_sequence_number_and_epoch_are_refused() {
        let owner = AccountKeys::generate();
        let vk = VaultKey::generate();
        let mut v = Vault::new(vk.clone());
        let m = manifest::SignedManifest::sign(&vk, u64::MAX, BTreeMap::new(), &owner);
        assert!(matches!(
            v.sync_verified(&m, &[], &[owner.public()], u64::MAX),
            Err(Error::Malformed(_))
        ));
        let mut v = Vault::new(VaultKey {
            id: vk.id(),
            epoch: u32::MAX - 1,
            key: keys::new_symmetric_key(),
        });
        assert!(v.rotate().is_err());
    }

    #[test]
    fn grant_to_self_and_member() {
        let owner = AccountKeys::generate();
        let member = AccountKeys::generate();
        let vk = VaultKey::generate();
        let g_self = grant(&vk, &owner, &owner.public()).unwrap();
        assert_eq!(accept(&g_self, &owner, &owner.public()).unwrap(), vk);
        let g = grant(&vk, &owner, &member.public()).unwrap();
        assert_eq!(accept(&g, &member, &owner.public()).unwrap(), vk);
        // Not addressed to owner.
        assert!(accept(&g, &owner, &owner.public()).is_err());
    }

    #[test]
    fn forged_grant_rejected() {
        let owner = AccountKeys::generate();
        let member = AccountKeys::generate();
        let server = AccountKeys::generate();
        let vk = VaultKey::generate();
        // Server makes its own grant with its own key.
        let forged = grant(&VaultKey::generate(), &server, &member.public()).unwrap();
        assert_eq!(
            accept(&forged, &member, &owner.public()).unwrap_err(),
            Error::BadSignature
        );
        // Server relabels the granter field.
        let mut relabelled = forged.clone();
        relabelled.granter = owner.public();
        assert_eq!(
            accept(&relabelled, &member, &owner.public()).unwrap_err(),
            Error::BadSignature
        );
        // Server tampers with a genuine grant's epoch.
        let mut g = grant(&vk, &owner, &member.public()).unwrap();
        g.epoch = 9;
        assert!(accept(&g, &member, &owner.public()).is_err());
    }

    #[test]
    fn two_devices_converge() {
        let vk = VaultKey::generate();
        let mut phone = Vault::new(vk.clone());
        let mut laptop = Vault::new(vk.clone());
        let mut pc = Clock::new(1);
        let mut lc = Clock::new(2);

        let item =
            Item::login("Bank", "eslam", "p0", "https://bank.example", pc.tick(1000)).unwrap();
        let id = item.id();
        let r1 = phone.save(item).unwrap();
        assert!(laptop.apply_remote(&r1, u64::MAX).unwrap().is_none());

        // Offline edits on both.
        let mut a = phone.get(&id).unwrap().clone();
        a.set(fields::PASSWORD, "p1", pc.tick(2000)).unwrap();
        let ra = phone.save(a).unwrap();
        let mut b = laptop.get(&id).unwrap().clone();
        b.set(fields::USERNAME, "eslam2", lc.tick(2001)).unwrap();
        let rb = laptop.save(b).unwrap();

        // Server received phone's first. Laptop pulls it, merges, re-uploads.
        let up = laptop
            .apply_remote(&ra, u64::MAX)
            .unwrap()
            .expect("laptop has newer username");
        phone.apply_remote(&rb, u64::MAX).unwrap();
        phone.apply_remote(&up, u64::MAX).unwrap();
        let (p, l) = (phone.get(&id).unwrap(), laptop.get(&id).unwrap());
        assert_eq!(p, l);
        assert_eq!(p.get(fields::PASSWORD), Some("p1"));
        assert_eq!(p.get(fields::USERNAME), Some("eslam2"));
    }

    #[test]
    fn rotation_re_keys_everything() {
        let owner = AccountKeys::generate();
        let removed = AccountKeys::generate();
        let mut v = Vault::new(VaultKey::generate());
        let old_key = v.key().clone();
        let t = Hlc {
            millis: 1,
            counter: 0,
            device: 1,
        };
        let old_rec = v
            .save(Item::note("family", "wifi password", t).unwrap())
            .unwrap();
        let new_recs = v.rotate().unwrap();
        assert_eq!(v.key().epoch(), 1);
        assert_ne!(new_recs[0].item_key, old_rec.item_key);
        // Removed member's old key cannot open new records.
        assert!(sync::decrypt_item(&old_key, &new_recs[0]).is_err());
        // Old item key does not open the new payload either.
        let (_, old_ik) = sync::decrypt_item(&old_key, &old_rec).unwrap();
        let mut forged = new_recs[0].clone();
        forged.item_key = crate::aead::wrap_key(
            old_key.key(),
            &Context::new("item-key")
                .with(old_key.id().as_bytes())
                .with(&1u32.to_be_bytes())
                .with(forged.item_id.as_bytes()),
            &old_ik,
        );
        assert!(sync::decrypt_item(v.key(), &forged).is_err());
        // Remaining member gets the new key.
        let g = grant(v.key(), &owner, &owner.public()).unwrap();
        assert_eq!(accept(&g, &owner, &owner.public()).unwrap().epoch(), 1);
        let _ = removed;
    }

    #[test]
    fn cache_round_trip_keeps_rollback_state() {
        let owner = AccountKeys::generate();
        let mut v = Vault::new(VaultKey::generate());
        let mut c = Clock::new(1);
        v.save(Item::note("a", "secret body", c.tick(1)).unwrap())
            .unwrap();
        let m = v.sign_manifest(&owner);
        v.commit_accepted().unwrap();
        let cache = v.export_cache();
        let mut back = Vault::from_cache(v.key().clone(), &cache).unwrap();
        assert_eq!(back.items().count(), 1);
        assert_eq!(back.last_seq, Some(1));
        assert_eq!(back.confirmed, v.confirmed);
        assert_eq!(back.digests, v.digests);
        assert_eq!(back.base, v.base);
        // The restored replica still rejects a replay of an older manifest.
        let _ = back.sign_manifest(&owner);
        back.commit_accepted().unwrap();
        assert!(matches!(
            back.sync_verified(&m, &[], &[owner.public()], u64::MAX),
            Err(Error::Rollback(_))
        ));
        // Wrong key or tampering fails.
        assert!(Vault::from_cache(VaultKey::generate(), &cache).is_err());
        assert!(Vault::from_cache(v.key().next(), &cache).is_err());
        let mut raw = cache.as_bytes().to_vec();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let bad = Envelope::from_bytes(raw).unwrap();
        assert!(Vault::from_cache(v.key().clone(), &bad).is_err());
    }

    #[test]
    fn rekey_after_someone_else_rotates() {
        let owner = AccountKeys::generate();
        let trusted = [owner.public()];
        let mut a = Vault::new(VaultKey::generate());
        let mut b = Vault::new(a.key().clone());
        let mut c = Clock::new(1);
        let rec = a.save(Item::note("a", "x", c.tick(1)).unwrap()).unwrap();
        b.apply_remote(&rec, u64::MAX).unwrap();
        let old_ik = b.items.values().next().unwrap().1.clone();
        let recs = a.rotate().unwrap();
        let m = a.sign_manifest(&owner);
        // The new key needs the manifest that uses it.
        let stale = Vault::new(b.key().clone()).sign_manifest(&owner);
        assert!(b.rekey(a.key().clone(), &stale, &trusted).is_err());
        assert!(b.rekey(a.key().clone(), &m, &[]).is_err());
        assert!(b.rekey(a.key().clone(), &m, &trusted).is_ok());
        assert_ne!(b.items.values().next().unwrap().1, old_ik);
        assert!(b.apply_remote(&recs[0], u64::MAX).unwrap().is_none());
        assert_eq!(b.items().count(), 1);
        // Older or foreign keys are refused.
        let older = b.key().clone();
        assert!(b.rekey(older, &m, &trusted).is_err());
        assert!(b.rekey(VaultKey::generate().next(), &m, &trusted).is_err());
    }

    mod member_lists {
        use super::*;
        use crate::members::{Member, MemberRole};

        fn mem(k: &AccountKeys, role: MemberRole) -> Member {
            Member {
                keys: k.public(),
                role,
            }
        }

        /// Owner with a writer `w`; both devices have taken the lists.
        struct Fam {
            owner: AccountKeys,
            w: AccountKeys,
            o_dev: Vault,
            w_dev: Vault,
            lists: Vec<SignedMemberList>,
        }

        fn fam() -> Fam {
            let owner = AccountKeys::generate();
            let w = AccountKeys::generate();
            let vk = VaultKey::generate();
            let mut o_dev = Vault::new(vk.clone());
            let mut w_dev = Vault::new(vk);
            let l1 = o_dev
                .sign_member_list(&owner, vec![mem(&owner, MemberRole::Owner)])
                .unwrap();
            o_dev
                .update_members(std::slice::from_ref(&l1), 1, &[owner.public()])
                .unwrap();
            let l2 = o_dev
                .sign_member_list(
                    &owner,
                    vec![mem(&owner, MemberRole::Owner), mem(&w, MemberRole::Writer)],
                )
                .unwrap();
            o_dev
                .update_members(std::slice::from_ref(&l2), 2, &[owner.public()])
                .unwrap();
            // The writer was granted the key by the owner, who signed l2.
            w_dev
                .update_members(&[l1.clone(), l2.clone()], 2, &[owner.public()])
                .unwrap();
            Fam {
                owner,
                w,
                o_dev,
                w_dev,
                lists: vec![l1, l2],
            }
        }

        #[test]
        fn only_listed_writers_sign_manifests() {
            let mut f = fam();
            let mut c = Clock::new(3);
            let rec = f
                .w_dev
                .save(Item::note("from w", "x", c.tick(10)).unwrap())
                .unwrap();
            let m = f.w_dev.sign_manifest(&f.w);
            // Caller-supplied writers no longer matter once there is a list:
            // w is a listed writer.
            f.o_dev.sync_verified(&m, &[rec], &[], u64::MAX).unwrap();
            assert_eq!(f.o_dev.items().count(), 1);
            let outsider = AccountKeys::generate();
            let forged = Vault::new(f.o_dev.key().clone()).sign_manifest(&outsider);
            assert_eq!(
                f.o_dev
                    .sync_verified(&forged, &[], &[outsider.public()], u64::MAX)
                    .unwrap_err(),
                Error::BadSignature
            );
        }

        #[test]
        fn removed_member_with_the_server_cannot_get_back_in() {
            let mut f = fam();
            let r = AccountKeys::generate();
            // Owner adds r as a manager, then removes them.
            let l3 = f
                .o_dev
                .sign_member_list(
                    &f.owner,
                    vec![
                        mem(&f.owner, MemberRole::Owner),
                        mem(&f.w, MemberRole::Writer),
                        mem(&r, MemberRole::Manager),
                    ],
                )
                .unwrap();
            f.o_dev
                .update_members(std::slice::from_ref(&l3), 3, &[])
                .unwrap();
            f.w_dev
                .update_members(std::slice::from_ref(&l3), 3, &[])
                .unwrap();
            let l4 = f
                .o_dev
                .sign_member_list(
                    &f.owner,
                    vec![
                        mem(&f.owner, MemberRole::Owner),
                        mem(&f.w, MemberRole::Writer),
                    ],
                )
                .unwrap();
            f.w_dev
                .update_members(std::slice::from_ref(&l4), 4, &[])
                .unwrap();
            // r, still a "verified contact" of w, signs a manifest with the
            // key they kept: refused, because the list no longer names them.
            let theirs = Vault::new(f.w_dev.key().clone()).sign_manifest(&r);
            assert_eq!(
                f.w_dev
                    .sync_verified(&theirs, &[], &[r.public()], u64::MAX)
                    .unwrap_err(),
                Error::BadSignature
            );
            // r forks the history from before their removal (they were a
            // manager in l3): devices that saw l4 refuse it.
            let mut fork_dev = Vault::new(f.w_dev.key().clone());
            fork_dev.members = Some(l3.clone());
            let fork = fork_dev
                .sign_member_list(
                    &r,
                    vec![
                        mem(&f.owner, MemberRole::Owner),
                        mem(&f.w, MemberRole::Writer),
                        mem(&r, MemberRole::Manager),
                    ],
                )
                .unwrap();
            assert!(
                !f.w_dev
                    .update_members(std::slice::from_ref(&fork), 4, &[])
                    .unwrap()
            );
            assert_eq!(f.w_dev.member_list(), Some(&l4));
            assert!(f.w_dev.update_members(&[fork], 5, &[]).is_err());
            // r makes a new key and grants it to w as "manager": refused,
            // r is not an owner or manager in w's list.
            assert_eq!(
                f.w_dev.check_rotation_granter(&r.public()).unwrap_err(),
                Error::BadSignature
            );
            assert!(f.w_dev.check_rotation_granter(&f.owner.public()).is_ok());
            // The server cannot roll the list back, or drop it.
            assert!(matches!(
                f.w_dev.update_members(&[], 3, &[]),
                Err(Error::Rollback(_))
            ));
            assert!(matches!(
                f.w_dev.update_members(&[], 0, &[]),
                Err(Error::Rollback(_))
            ));
            // Nor claim a newer list without sending it.
            assert!(matches!(
                f.w_dev.update_members(&[], 6, &[]),
                Err(Error::Rollback(_))
            ));
        }

        #[test]
        fn a_made_up_history_is_refused_on_first_sight() {
            let f = fam();
            // The server invents an owner and a chain listing the writer.
            let fake = AccountKeys::generate();
            let mut fake_dev = Vault::new(f.w_dev.key().clone());
            let l1 = fake_dev
                .sign_member_list(&fake, vec![mem(&fake, MemberRole::Owner)])
                .unwrap();
            fake_dev.members = Some(l1.clone());
            let l2 = fake_dev
                .sign_member_list(
                    &fake,
                    vec![mem(&fake, MemberRole::Owner), mem(&f.w, MemberRole::Writer)],
                )
                .unwrap();
            // A device of w that has no list yet trusts only w and the owner.
            let mut fresh = Vault::new(f.w_dev.key().clone());
            assert_eq!(
                fresh
                    .update_members(
                        &[l1.clone(), l2.clone()],
                        2,
                        &[f.w.public(), f.owner.public()]
                    )
                    .unwrap_err(),
                Error::BadSignature
            );
            // Without the vault key, the proof gives it away too.
            let mut other = Vault::new(VaultKey::generate());
            other.key.id = f.w_dev.key().id();
            assert!(
                other
                    .update_members(&[l1, l2], 2, &[fake.public()])
                    .is_err()
            );
            // The real history is taken.
            fresh
                .update_members(&f.lists, 2, &[f.owner.public()])
                .unwrap();
            assert_eq!(fresh.member_list_version(), 2);
            // A partial chain is not.
            let mut fresh2 = Vault::new(f.w_dev.key().clone());
            assert!(
                fresh2
                    .update_members(&f.lists[1..], 2, &[f.owner.public()])
                    .is_err()
            );
        }

        #[test]
        fn rotation_carries_a_list_under_the_new_key() {
            let mut f = fam();
            f.o_dev
                .save(Item::note("a", "x", Clock::new(1).tick(5)).unwrap())
                .unwrap();
            let _recs = f.o_dev.rotate().unwrap();
            let m = f.o_dev.sign_manifest(&f.owner);
            let l3 = f
                .o_dev
                .sign_member_list(&f.owner, f.lists[1].body.members.clone())
                .unwrap();
            assert_eq!(l3.body.epoch, 1);
            f.o_dev
                .update_members(std::slice::from_ref(&l3), 3, &[])
                .unwrap();
            let next = f.o_dev.key().clone();
            // The writer takes the list first, then the key with it.
            assert!(f.w_dev.rekey(next.clone(), &m, &[]).is_err());
            f.w_dev
                .update_members(std::slice::from_ref(&l3), 3, &[])
                .unwrap();
            f.w_dev.check_rotation_granter(&f.owner.public()).unwrap();
            f.w_dev.rekey(next.clone(), &m, &[]).unwrap();
            assert_eq!(f.w_dev.key().epoch(), 1);
            // The list survives the cache.
            let back = Vault::from_cache(next, &f.w_dev.export_cache()).unwrap();
            assert_eq!(back.member_list_version(), 3);
        }

        #[test]
        fn rotation_list_must_prove_the_new_key() {
            let mut f = fam();
            f.o_dev.rotate().unwrap();
            let m = f.o_dev.sign_manifest(&f.owner);
            // A list for epoch 1 made with some other key.
            let mut liar = Vault::new(f.o_dev.key().clone());
            liar.key.key = keys::new_symmetric_key();
            liar.members = Some(f.lists[1].clone());
            let l3 = liar
                .sign_member_list(&f.owner, f.lists[1].body.members.clone())
                .unwrap();
            f.w_dev.update_members(&[l3], 3, &[]).unwrap();
            assert_eq!(
                f.w_dev.rekey(f.o_dev.key().clone(), &m, &[]).unwrap_err(),
                Error::BadSignature
            );
        }
    }

    #[test]
    fn a_planted_future_key_is_not_taken_without_a_trusted_manifest() {
        let owner = AccountKeys::generate();
        let removed = AccountKeys::generate();
        let vk = VaultKey::generate();
        let mut victim = Vault::new(vk.clone());
        // While still a member, `removed` makes a far-future key and a
        // manifest that proves it, and a misbehaving server keeps both.
        let mut far = vk.clone();
        for _ in 0..1000 {
            far = far.next();
        }
        let mut theirs = Vault::new(far.clone());
        let planted = theirs.sign_manifest(&removed);
        // After removal only the owner is a trusted writer.
        assert!(
            victim
                .rekey(far.clone(), &planted, &[owner.public()])
                .is_err()
        );
        // A trusted writer's manifest for that epoch, but proven with
        // another key (the owner's real one), does not make it current either.
        let mut real = far.clone();
        real.key = keys::new_symmetric_key();
        let owners = Vault::new(real).sign_manifest(&owner);
        assert!(matches!(
            victim.rekey(far, &owners, &[owner.public()]),
            Err(Error::BadSignature)
        ));
        assert_eq!(victim.key().epoch(), 0);
    }

    #[test]
    fn manifests_must_prove_the_vault_key_once_proofs_are_seen() {
        let owner = AccountKeys::generate();
        let trusted = [owner.public()];
        let vk = VaultKey::generate();
        let mut writer = Vault::new(vk.clone());
        let mut reader = Vault::new(vk.clone());
        // A trusted signer without the vault key (a forged proof) is refused.
        let mut forged = writer.sign_manifest(&owner);
        forged.key_proof = vec![0; 32];
        assert!(matches!(
            reader.sync_verified(&forged, &[], &trusted, 1),
            Err(Error::BadSignature)
        ));
        // A manifest from before proofs existed is accepted, until a proven
        // one has been seen.
        let mut legacy = writer.sign_manifest(&owner);
        legacy.key_proof.clear();
        reader.sync_verified(&legacy, &[], &trusted, 1).unwrap();
        let proven = writer.sign_manifest(&owner);
        reader.sync_verified(&proven, &[], &trusted, 1).unwrap();
        // The cache keeps that across restarts.
        let mut reader = Vault::from_cache(vk, &reader.export_cache()).unwrap();
        assert!(matches!(
            reader.sync_verified(&legacy, &[], &trusted, 1),
            Err(Error::BadSignature)
        ));
    }

    #[test]
    fn failed_merge_keeps_the_local_item() {
        // A member with write access sends a record that reuses an existing
        // item id with a different kind. The merge is refused and the local
        // item must survive untouched.
        let vk = VaultKey::generate();
        let mut v = Vault::new(vk.clone());
        let mut c = Clock::new(1);
        let note = Item::note("mine", "keep me", c.tick(1)).unwrap();
        let id = note.id();
        v.save(note).unwrap();
        let before = v.export_cache();
        let hostile = Item::with_id(id, crate::item::ItemKind::Login, c.tick(2));
        let rec = sync::encrypt_item(&vk, &hostile, &keys::new_symmetric_key()).unwrap();
        assert!(matches!(
            v.apply_remote(&rec, u64::MAX),
            Err(Error::Merge(_))
        ));
        assert!(matches!(v.save(hostile), Err(Error::Merge(_))));
        assert_eq!(v.get(&id).unwrap().get(fields::NOTES), Some("keep me"));
        let after = Vault::from_cache(vk.clone(), &v.export_cache()).unwrap();
        let orig = Vault::from_cache(vk, &before).unwrap();
        assert_eq!(after.digests, orig.digests);
    }

    #[test]
    fn unmergeable_record_is_quarantined_not_blocking() {
        let owner = AccountKeys::generate();
        let vk = VaultKey::generate();
        let mut v = Vault::new(vk.clone());
        let mut c = Clock::new(1);
        let note = Item::note("mine", "keep me", c.tick(1)).unwrap();
        let id = note.id();
        v.save(note).unwrap();
        let good = Item::note("other", "fine", c.tick(2)).unwrap();
        let good_id = good.id();
        let good_rec = sync::encrypt_item(&vk, &good, &keys::new_symmetric_key()).unwrap();
        // Another member reuses the id with another kind.
        let hostile = Item::with_id(id, crate::item::ItemKind::Login, c.tick(3));
        let bad_rec = sync::encrypt_item(&vk, &hostile, &keys::new_symmetric_key()).unwrap();
        let entries: BTreeMap<Uuid, [u8; 32]> = [
            (id, manifest::record_digest(&bad_rec)),
            (good_id, manifest::record_digest(&good_rec)),
        ]
        .into();
        let m = manifest::SignedManifest::sign(&vk, 1, entries.clone(), &owner);
        v.sync_verified(&m, &[bad_rec, good_rec], &[owner.public()], 10)
            .unwrap();
        // The good item arrived, the local copy is untouched, the bad one is
        // set aside, and the next manifest still lists the server's version.
        assert!(v.get(&good_id).is_some());
        assert_eq!(v.get(&id).unwrap().get(fields::NOTES), Some("keep me"));
        assert_eq!(v.quarantined().collect::<Vec<_>>(), vec![&id]);
        assert_eq!(v.digests, entries);
        let back = Vault::from_cache(vk.clone(), &v.export_cache()).unwrap();
        assert_eq!(back.quarantined().count(), 1);
        // A later sync of the same manifest still passes.
        let mut back = back;
        back.sync_verified(&m, &[], &[owner.public()], 10).unwrap();
    }

    #[test]
    fn unreadable_new_record_is_quarantined_and_dropped_on_rotation() {
        let owner = AccountKeys::generate();
        let vk = VaultKey::generate();
        let mut v = Vault::new(vk.clone());
        let mut c = Clock::new(1);
        let it = Item::note("x", "y", c.tick(1)).unwrap();
        let id = it.id();
        // Encrypted under another vault's key: does not decrypt here.
        let rec = sync::encrypt_item(&VaultKey::generate(), &it, &keys::new_symmetric_key())
            .map(|mut r| {
                r.item_id = id;
                r
            })
            .unwrap();
        let entries: BTreeMap<Uuid, [u8; 32]> = [(id, manifest::record_digest(&rec))].into();
        let m = manifest::SignedManifest::sign(&vk, 1, entries, &owner);
        v.sync_verified(&m, &[rec], &[owner.public()], 10).unwrap();
        assert!(v.get(&id).is_none());
        assert_eq!(v.quarantined().count(), 1);
        v.rotate().unwrap();
        assert_eq!(v.quarantined().count(), 0);
        assert!(!v.digests.contains_key(&id));
        assert!(!v.confirmed.contains(&id));
    }

    #[test]
    fn far_future_remote_edit_is_clamped_and_reuploaded() {
        let vk = VaultKey::generate();
        let mut v = Vault::new(vk.clone());
        let mut c = Clock::new(1);
        let now = 1_000_000;
        let item = Item::login("Bank", "u", "mine", "", c.tick(now)).unwrap();
        let id = item.id();
        v.save(item.clone()).unwrap();
        let mut evil = item;
        let far = Hlc {
            millis: now + 365 * 86_400_000,
            counter: 0,
            device: 9,
        };
        evil.set(fields::PASSWORD, "pinned", far).unwrap();
        let rec = sync::encrypt_item(&vk, &evil, &keys::new_symmetric_key()).unwrap();
        let up = v.apply_remote(&rec, now).unwrap();
        assert!(up.is_some(), "clamped copy is uploaded");
        let f = &v.get(&id).unwrap().fields()[fields::PASSWORD];
        assert!(f.modified.millis <= now + MAX_FORWARD_DRIFT_MS);
        // An honest edit after the drift window wins again.
        let mut mine = v.get(&id).unwrap().clone();
        let later = Hlc {
            millis: now + MAX_FORWARD_DRIFT_MS + 1,
            counter: 0,
            device: 1,
        };
        mine.set(fields::PASSWORD, "fixed", later).unwrap();
        v.save(mine).unwrap();
        assert_eq!(v.get(&id).unwrap().get(fields::PASSWORD), Some("fixed"));
    }
}
