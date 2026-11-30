//! Signed member lists: who belongs to a shared vault, and in what role.
//!
//! Manifests ([`crate::manifest`]) say *what* a vault holds; a member list
//! says *who* may change it. Without one, apps had to learn each vault's
//! members and roles from the server, so a server colluding with a removed
//! member could keep presenting that person as a writer or manager (R11,
//! O11, O17 in `docs/SECURITY.md`).
//!
//! A member list names every member with access (their public keys and
//! role), the vault's current key epoch, and a version number. Lists form a
//! hash chain: each one carries the digest of the one before it and is
//! signed by an owner or manager *of the previous list*, so authority can
//! only come from the vault's owner, through people the owner or a manager
//! added. The rules a device enforces on every step:
//!
//! * the first list (version 1) is signed by its one owner;
//! * every later list is signed by an owner or manager of the list before
//!   it, has the next version, links to it by digest and never moves to an
//!   older key epoch (nor skips one);
//! * the owner never changes;
//! * a manager may remove anyone but the owner, and add, remove or change
//!   writers and readers, but never add or promote a manager.
//!
//! Each list also carries a key proof (an HMAC under the vault key of its
//! epoch), like a manifest. A device that has never seen the vault's lists
//! takes the whole chain only if someone it already trusts (itself, the
//! member who shared the vault with it, or a contact whose safety number it
//! compared) signed one of them, and checks the proof with its own copy of
//! the key: the server, which holds no vault key, cannot make up a history.
//!
//! Once a device has a list, the server cannot take it back (a lower
//! version, or none at all, is refused), and only the list's owners,
//! managers and writers are accepted as manifest signers: a removed member
//! is out on every device that has seen their removal.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Error, FORMAT_VERSION, Result,
    aead::Context,
    keys::{AccountKeys, PublicKeys},
    sync::to_cbor,
    vault::VaultKey,
};

/// Most members one list may name.
pub const MAX_MEMBERS: usize = 1000;

/// A member's role in a shared vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    /// Created the vault. Exactly one, and it never changes.
    Owner,
    /// Shares the vault, removes members and rotates its key.
    Manager,
    /// Reads and writes items.
    Writer,
    /// Reads items.
    Reader,
}

impl MemberRole {
    /// May sign manifests (owners, managers and writers).
    pub fn can_write(self) -> bool {
        !matches!(self, MemberRole::Reader)
    }
    /// May sign member lists and hand out new vault keys.
    pub fn can_manage(self) -> bool {
        matches!(self, MemberRole::Owner | MemberRole::Manager)
    }
    /// Text form, as the server uses it.
    pub fn as_str(self) -> &'static str {
        match self {
            MemberRole::Owner => "owner",
            MemberRole::Manager => "manager",
            MemberRole::Writer => "writer",
            MemberRole::Reader => "reader",
        }
    }
    /// Parse the text form.
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "owner" => MemberRole::Owner,
            "manager" => MemberRole::Manager,
            "writer" => MemberRole::Writer,
            "reader" => MemberRole::Reader,
            _ => return Err(Error::InvalidArgument("unknown role")),
        })
    }
}

/// One member of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The member's account keys.
    pub keys: PublicKeys,
    /// Their role.
    pub role: MemberRole,
}

fn sort_key(k: &PublicKeys) -> ([u8; 32], [u8; 32]) {
    (k.signing, k.encryption)
}

/// The signed content of a member list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberListBody {
    /// Format version.
    pub format: u16,
    /// Vault id.
    pub vault_id: Uuid,
    /// 1 for the first list, then one more each time.
    pub version: u64,
    /// The vault key epoch this list was made under.
    pub epoch: u32,
    /// Digest of the previous list (all zero for the first).
    #[serde(with = "serde_bytes")]
    pub prev: [u8; 32],
    /// Every member with access, sorted by signing key, each once.
    pub members: Vec<Member>,
    /// Who signed it.
    pub signer: PublicKeys,
}

/// A member list and its signature, as stored by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMemberList {
    /// Signed content.
    pub body: MemberListBody,
    /// Ed25519 signature over the CBOR encoding of `body`.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// HMAC-SHA256 of the CBOR encoding of `body` under a key derived from
    /// the vault key of `body.epoch`.
    #[serde(with = "serde_bytes")]
    pub key_proof: Vec<u8>,
}

fn ctx() -> Context {
    Context::new("member-list")
}

fn key_proof(vault: &VaultKey, body_cbor: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(
        Some(b"amanfold/v1/member-list-key-proof"),
        vault.key().expose(),
    );
    let mut info = Vec::with_capacity(20);
    info.extend_from_slice(vault.id().as_bytes());
    info.extend_from_slice(&vault.epoch().to_be_bytes());
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *k)
        .expect("32 bytes is a valid HKDF length");
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&*k).expect("any key length");
    m.update(body_cbor);
    m.finalize().into_bytes().into()
}

impl SignedMemberList {
    /// Sign the next list after `prev` (or the first one, when `prev` is
    /// `None`) for `vault`'s current key. `members` may come in any order.
    /// Fails if `author` may not make this change.
    pub fn sign(
        vault: &VaultKey,
        prev: Option<&SignedMemberList>,
        author: &AccountKeys,
        mut members: Vec<Member>,
    ) -> Result<Self> {
        members.sort_by_key(|m| sort_key(&m.keys));
        let body = MemberListBody {
            format: FORMAT_VERSION,
            vault_id: vault.id(),
            version: prev.map_or(1, |p| p.body.version.saturating_add(1)),
            epoch: vault.epoch(),
            prev: prev.map_or([0; 32], SignedMemberList::digest),
            members,
            signer: author.public(),
        };
        let bytes = to_cbor(&body);
        let list = Self {
            signature: author.sign(&ctx(), &bytes).to_vec(),
            key_proof: key_proof(vault, &bytes).to_vec(),
            body,
        };
        match prev {
            None => list.check_first()?,
            Some(p) => list.check_follows(p)?,
        }
        Ok(list)
    }

    /// Digest of this list, as the next one links to it.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"amanfold/v1/member-list-digest")
            .chain_update(&*to_cbor(&self.body))
            .finalize()
            .into()
    }

    /// Check the format, the shape of the member list and the signature
    /// (not who signed it: see [`Self::check_first`], [`Self::check_follows`]).
    pub fn verify_signature(&self) -> Result<&MemberListBody> {
        let b = &self.body;
        if b.format != FORMAT_VERSION {
            return Err(Error::Malformed("unsupported member list format"));
        }
        if b.version == 0 || b.version == u64::MAX {
            return Err(Error::Malformed("member list version out of range"));
        }
        if b.members.len() > MAX_MEMBERS {
            return Err(Error::Malformed("member list too long"));
        }
        if b.members
            .windows(2)
            .any(|w| sort_key(&w[0].keys) >= sort_key(&w[1].keys))
        {
            return Err(Error::Malformed("member list not sorted or has duplicates"));
        }
        if b.members
            .iter()
            .filter(|m| m.role == MemberRole::Owner)
            .count()
            != 1
        {
            return Err(Error::Malformed("member list needs exactly one owner"));
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadSignature)?;
        b.signer.verify(&ctx(), &to_cbor(b), &sig)?;
        Ok(b)
    }

    /// Check that whoever made this list held `vault`, the key of its vault
    /// and epoch.
    pub fn check_key_proof(&self, vault: &VaultKey) -> Result<()> {
        if self.body.vault_id != vault.id() || self.body.epoch != vault.epoch() {
            return Err(Error::BadSignature);
        }
        let want = key_proof(vault, &to_cbor(&self.body));
        if self.key_proof.len() != 32 || !bool::from(want.ct_eq(&self.key_proof)) {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    /// The role of `keys` in this list.
    pub fn role_of(&self, keys: &PublicKeys) -> Option<MemberRole> {
        self.body
            .members
            .iter()
            .find(|m| m.keys == *keys)
            .map(|m| m.role)
    }

    /// The vault's owner.
    pub fn owner(&self) -> Option<PublicKeys> {
        self.body
            .members
            .iter()
            .find(|m| m.role == MemberRole::Owner)
            .map(|m| m.keys)
    }

    /// Members whose manifests are accepted: owner, managers and writers.
    pub fn writers(&self) -> Vec<PublicKeys> {
        self.body
            .members
            .iter()
            .filter(|m| m.role.can_write())
            .map(|m| m.keys)
            .collect()
    }

    /// Whether `keys` may hand out a new vault key: the owner or a manager.
    pub fn can_manage(&self, keys: &PublicKeys) -> bool {
        self.role_of(keys).is_some_and(MemberRole::can_manage)
    }

    /// Check that this is a valid first list: version 1, signed by its owner.
    pub fn check_first(&self) -> Result<()> {
        let b = self.verify_signature()?;
        if b.version != 1 || b.prev != [0; 32] {
            return Err(Error::Malformed("first member list must be version 1"));
        }
        if self.role_of(&b.signer) != Some(MemberRole::Owner) {
            return Err(Error::BadSignature);
        }
        Ok(())
    }

    /// Check that this list may follow `prev`: next version, linked by
    /// digest, same vault and owner, no older key epoch, and signed by an
    /// owner or manager of `prev` who is allowed to make every change in it.
    pub fn check_follows(&self, prev: &SignedMemberList) -> Result<()> {
        let b = self.verify_signature()?;
        let p = &prev.body;
        if b.vault_id != p.vault_id {
            return Err(Error::Malformed("member list for another vault"));
        }
        if b.version != p.version.saturating_add(1) || b.prev != prev.digest() {
            return Err(Error::Rollback("member list does not follow the last one"));
        }
        if b.epoch < p.epoch || b.epoch > p.epoch.saturating_add(1) {
            return Err(Error::Rollback("member list key epoch out of order"));
        }
        if self.owner() != prev.owner() {
            return Err(Error::BadSignature);
        }
        match prev.role_of(&b.signer) {
            Some(MemberRole::Owner) => Ok(()),
            Some(MemberRole::Manager) => {
                let keys = p.members.iter().chain(&b.members).map(|m| m.keys);
                for k in keys {
                    let old = prev.role_of(&k);
                    let new = self.role_of(&k);
                    let ok = old == new
                        || (new.is_none() && old != Some(MemberRole::Owner))
                        || (matches!(new, Some(MemberRole::Writer | MemberRole::Reader))
                            && matches!(old, None | Some(MemberRole::Writer | MemberRole::Reader)));
                    if !ok {
                        return Err(Error::BadSignature);
                    }
                }
                Ok(())
            }
            _ => Err(Error::BadSignature),
        }
    }
}

/// Check a whole chain, from the first list on.
pub fn check_chain(chain: &[SignedMemberList]) -> Result<()> {
    let (first, rest) = chain
        .split_first()
        .ok_or(Error::Malformed("empty member list chain"))?;
    first.check_first()?;
    let mut prev = first;
    for l in rest {
        l.check_follows(prev)?;
        prev = l;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(k: &AccountKeys, role: MemberRole) -> Member {
        Member {
            keys: k.public(),
            role,
        }
    }

    struct Fam {
        vk: VaultKey,
        owner: AccountKeys,
        manager: AccountKeys,
        writer: AccountKeys,
        reader: AccountKeys,
    }

    fn fam() -> (Fam, Vec<SignedMemberList>) {
        let f = Fam {
            vk: VaultKey::generate(),
            owner: AccountKeys::generate(),
            manager: AccountKeys::generate(),
            writer: AccountKeys::generate(),
            reader: AccountKeys::generate(),
        };
        let l1 =
            SignedMemberList::sign(&f.vk, None, &f.owner, vec![m(&f.owner, MemberRole::Owner)])
                .unwrap();
        let l2 = SignedMemberList::sign(
            &f.vk,
            Some(&l1),
            &f.owner,
            vec![
                m(&f.owner, MemberRole::Owner),
                m(&f.manager, MemberRole::Manager),
            ],
        )
        .unwrap();
        let l3 = SignedMemberList::sign(
            &f.vk,
            Some(&l2),
            &f.manager,
            vec![
                m(&f.owner, MemberRole::Owner),
                m(&f.manager, MemberRole::Manager),
                m(&f.writer, MemberRole::Writer),
                m(&f.reader, MemberRole::Reader),
            ],
        )
        .unwrap();
        (f, vec![l1, l2, l3])
    }

    #[test]
    fn honest_chain_checks_out() {
        let (f, chain) = fam();
        check_chain(&chain).unwrap();
        let last = chain.last().unwrap();
        last.check_key_proof(&f.vk).unwrap();
        let w = last.writers();
        assert!(w.contains(&f.writer.public()));
        assert!(!w.contains(&f.reader.public()));
        assert!(last.can_manage(&f.manager.public()));
        assert!(!last.can_manage(&f.writer.public()));
        let back: SignedMemberList = crate::sync::from_cbor(&to_cbor(last)).unwrap();
        assert_eq!(&back, last);
    }

    #[test]
    fn first_list_must_be_signed_by_its_owner() {
        let (f, _) = fam();
        // Signed by a "manager" who lists someone else as owner.
        let body = MemberListBody {
            format: FORMAT_VERSION,
            vault_id: f.vk.id(),
            version: 1,
            epoch: 0,
            prev: [0; 32],
            members: {
                let mut v = vec![
                    m(&f.owner, MemberRole::Owner),
                    m(&f.manager, MemberRole::Manager),
                ];
                v.sort_by_key(|x| sort_key(&x.keys));
                v
            },
            signer: f.manager.public(),
        };
        let bytes = to_cbor(&body);
        let l = SignedMemberList {
            signature: f.manager.sign(&ctx(), &bytes).to_vec(),
            key_proof: key_proof(&f.vk, &bytes).to_vec(),
            body,
        };
        assert_eq!(l.check_first().unwrap_err(), Error::BadSignature);
    }

    #[test]
    fn manager_limits() {
        let (f, chain) = fam();
        let l3 = chain.last().unwrap();
        let all = |extra: Vec<Member>| {
            let mut v = vec![
                m(&f.owner, MemberRole::Owner),
                m(&f.manager, MemberRole::Manager),
                m(&f.reader, MemberRole::Reader),
            ];
            v.extend(extra);
            v
        };
        // Promote a writer to manager: refused.
        assert_eq!(
            SignedMemberList::sign(
                &f.vk,
                Some(l3),
                &f.manager,
                all(vec![m(&f.writer, MemberRole::Manager)])
            )
            .unwrap_err(),
            Error::BadSignature
        );
        // Add a new manager: refused.
        let new = AccountKeys::generate();
        assert!(
            SignedMemberList::sign(
                &f.vk,
                Some(l3),
                &f.manager,
                all(vec![
                    m(&f.writer, MemberRole::Writer),
                    m(&new, MemberRole::Manager)
                ])
            )
            .is_err()
        );
        // Remove the owner: refused.
        assert!(
            SignedMemberList::sign(
                &f.vk,
                Some(l3),
                &f.manager,
                vec![
                    m(&f.manager, MemberRole::Owner),
                    m(&f.writer, MemberRole::Writer)
                ]
            )
            .is_err()
        );
        // Demote a writer to reader and remove nobody: fine.
        SignedMemberList::sign(
            &f.vk,
            Some(l3),
            &f.manager,
            all(vec![m(&f.writer, MemberRole::Reader)]),
        )
        .unwrap();
        // Remove the writer: fine.
        SignedMemberList::sign(&f.vk, Some(l3), &f.manager, all(vec![])).unwrap();
        // The owner may promote.
        SignedMemberList::sign(
            &f.vk,
            Some(l3),
            &f.owner,
            all(vec![m(&f.writer, MemberRole::Manager)]),
        )
        .unwrap();
    }

    #[test]
    fn writers_and_removed_members_cannot_sign() {
        let (f, chain) = fam();
        let l3 = chain.last().unwrap();
        let same = l3.body.members.clone();
        assert_eq!(
            SignedMemberList::sign(&f.vk, Some(l3), &f.writer, same.clone()).unwrap_err(),
            Error::BadSignature
        );
        // The owner removes the manager; the manager then cannot sign.
        let l4 = SignedMemberList::sign(
            &f.vk,
            Some(l3),
            &f.owner,
            same.iter()
                .copied()
                .filter(|x| x.keys != f.manager.public())
                .collect(),
        )
        .unwrap();
        assert!(SignedMemberList::sign(&f.vk, Some(&l4), &f.manager, same).is_err());
    }

    #[test]
    fn chain_links_are_checked() {
        let (f, chain) = fam();
        // Skipping a version, or forking from an older list, is refused.
        let fork = SignedMemberList::sign(
            &f.vk,
            Some(&chain[0]),
            &f.owner,
            vec![m(&f.owner, MemberRole::Owner)],
        )
        .unwrap();
        assert!(matches!(
            fork.check_follows(&chain[1]),
            Err(Error::Rollback(_))
        ));
        assert!(check_chain(&[chain[0].clone(), chain[2].clone()]).is_err());
        // Tampering breaks the signature.
        let mut t = chain[2].clone();
        t.body.members.retain(|x| x.role != MemberRole::Reader);
        assert_eq!(t.verify_signature().unwrap_err(), Error::BadSignature);
        // A key proof under another key is refused.
        assert!(chain[2].check_key_proof(&VaultKey::generate()).is_err());
        assert!(chain[2].check_key_proof(&f.vk.next()).is_err());
    }

    #[test]
    fn epochs_move_forward_one_at_a_time() {
        let (f, chain) = fam();
        let l3 = chain.last().unwrap();
        let next = f.vk.next();
        SignedMemberList::sign(&next, Some(l3), &f.owner, l3.body.members.clone()).unwrap();
        assert!(
            SignedMemberList::sign(&next.next(), Some(l3), &f.owner, l3.body.members.clone())
                .is_err()
        );
    }
}
