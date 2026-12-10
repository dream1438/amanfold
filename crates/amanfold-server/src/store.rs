//! SQLite storage. Everything the server keeps is listed in docs/SERVER.md;
//! none of it is vault plaintext.

use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};

/// Schema version this build writes (`PRAGMA user_version`).
pub const SCHEMA_VERSION: i64 = 5;

/// The current schema, for a new database.
///
/// Every table is STRICT (a column only takes values of its declared type)
/// and every id, hash and flag column carries a CHECK, so a bug in a handler
/// cannot store a malformed row: the write fails instead. Relations the
/// handlers rely on are foreign keys, so the database removes dependent rows
/// itself (removing a member removes their grants and the invitations they
/// sent). Emails are stored normalised (`normalize_email`), so lookups are
/// exact matches.
const SCHEMA: &str = r#"
CREATE TABLE accounts (
    id            BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),  -- account id (uuid bytes)
    email         TEXT NOT NULL UNIQUE                                -- normalised
                  CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    bundle        BLOB NOT NULL,         -- AccountBundle (CBOR): public keys + wrapped private keys
    public_keys   BLOB NOT NULL,         -- PublicKeys (CBOR), copied from the bundle for lookups
    opaque_record BLOB NOT NULL,         -- OPAQUE registration record
    created_at    INTEGER NOT NULL CHECK (created_at >= 0)
) STRICT;
-- No two accounts may share public keys: a copy of someone else's keys
-- would show the same safety number as theirs (S24).
CREATE UNIQUE INDEX IF NOT EXISTS accounts_public_keys ON accounts(public_keys);

CREATE TABLE sessions (
    id          BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    account_id  BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash  BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),  -- SHA-256 of the bearer token
    device_name TEXT NOT NULL CHECK (length(device_name) BETWEEN 1 AND 64),
    created_at  INTEGER NOT NULL CHECK (created_at >= 0),
    last_used   INTEGER NOT NULL CHECK (last_used >= created_at)
) STRICT;
CREATE INDEX sessions_account ON sessions(account_id, created_at);
CREATE INDEX sessions_created ON sessions(created_at);    -- purge: total lifetime
CREATE INDEX sessions_last_used ON sessions(last_used);   -- purge: idle lifetime

CREATE TABLE email_codes (
    email      TEXT NOT NULL
               CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    purpose    TEXT NOT NULL CHECK (purpose IN ('signup', 'recover')),
    code_hash  BLOB NOT NULL CHECK (length(code_hash) = 32),
    expires_at INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    PRIMARY KEY (email, purpose)
) STRICT;
CREATE INDEX email_codes_expiry ON email_codes(expires_at);

CREATE TABLE vaults (
    id             BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    owner_id       BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    epoch          INTEGER NOT NULL CHECK (epoch BETWEEN 0 AND 4294967295),
    seq            INTEGER NOT NULL DEFAULT 0 CHECK (seq >= 0),  -- sequence number of the stored manifest (0 = none)
    manifest       BLOB,                                         -- latest SignedManifest (CBOR)
    bytes          INTEGER NOT NULL DEFAULT 0 CHECK (bytes >= 0),  -- stored record bytes (quota)
    needs_rotation INTEGER NOT NULL DEFAULT 0 CHECK (needs_rotation IN (0, 1)),  -- a member was removed since the last rotation
    created_at     INTEGER NOT NULL,
    CHECK ((seq = 0) = (manifest IS NULL)),
    -- The owner is always a member (checked at commit, so the vault and its
    -- owner's membership can be inserted in either order).
    FOREIGN KEY (id, owner_id) REFERENCES members(vault_id, account_id) DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE INDEX vaults_owner ON vaults(owner_id);

CREATE TABLE records (
    vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    item_id  BLOB NOT NULL CHECK (length(item_id) = 16),
    seq      INTEGER NOT NULL CHECK (seq >= 1),             -- manifest seq that last wrote it
    digest   BLOB NOT NULL CHECK (length(digest) = 32),     -- manifest::record_digest
    record   BLOB NOT NULL,                                 -- EncryptedRecord (CBOR)
    PRIMARY KEY (vault_id, item_id)
) STRICT;
CREATE INDEX records_seq ON records(vault_id, seq);

CREATE TABLE members (
    vault_id   BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    account_id BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('owner', 'manager', 'writer', 'reader')),
    active     INTEGER NOT NULL CHECK (active IN (0, 1)),  -- 0 until a grant for the current epoch is uploaded
    added_at   INTEGER NOT NULL,
    PRIMARY KEY (vault_id, account_id)
) STRICT;
CREATE INDEX members_account ON members(account_id, added_at);
-- One owner per vault, and it is the account in vaults.owner_id.
CREATE UNIQUE INDEX members_one_owner ON members(vault_id) WHERE role = 'owner';
CREATE TRIGGER members_owner_insert BEFORE INSERT ON members
WHEN NEW.role = 'owner'
 AND NOT EXISTS (SELECT 1 FROM vaults WHERE id = NEW.vault_id AND owner_id = NEW.account_id)
BEGIN SELECT RAISE(ABORT, 'owner membership must match vaults.owner_id'); END;
CREATE TRIGGER members_owner_fixed BEFORE UPDATE OF vault_id, account_id, role ON members
WHEN OLD.role = 'owner' OR NEW.role = 'owner'
BEGIN SELECT RAISE(ABORT, 'the owner membership cannot change'); END;
CREATE TRIGGER vaults_owner_fixed BEFORE UPDATE OF id, owner_id ON vaults
WHEN NEW.id IS NOT OLD.id OR NEW.owner_id IS NOT OLD.owner_id
BEGIN SELECT RAISE(ABORT, 'a vault keeps its id and owner'); END;

CREATE TABLE grants (
    vault_id   BLOB NOT NULL,
    account_id BLOB NOT NULL,
    epoch      INTEGER NOT NULL CHECK (epoch BETWEEN 0 AND 4294967295),
    body       BLOB NOT NULL,            -- VaultGrant (CBOR), signed by the granter
    PRIMARY KEY (vault_id, account_id, epoch),
    -- Only members hold grants; removing a member removes them.
    FOREIGN KEY (vault_id, account_id) REFERENCES members(vault_id, account_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE member_lists (
    vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    version  INTEGER NOT NULL CHECK (version >= 1),
    epoch    INTEGER NOT NULL CHECK (epoch BETWEEN 0 AND 4294967295),  -- key epoch it was made under
    body     BLOB NOT NULL,          -- SignedMemberList (CBOR), signed by an owner or manager
    PRIMARY KEY (vault_id, version)
) STRICT;

CREATE TABLE invites (
    id         BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    vault_id   BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    email      TEXT NOT NULL
               CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    role       TEXT NOT NULL CHECK (role IN ('manager', 'writer', 'reader')),
    invited_by BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (vault_id, email),
    -- An invitation lapses when its sender leaves or is removed from the vault.
    FOREIGN KEY (vault_id, invited_by) REFERENCES members(vault_id, account_id) ON DELETE CASCADE
) STRICT;
CREATE INDEX invites_email ON invites(email, expires_at);
CREATE INDEX invites_sender ON invites(vault_id, invited_by);
CREATE INDEX invites_expiry ON invites(expires_at);

CREATE TABLE waitlist (
    email      TEXT NOT NULL PRIMARY KEY  -- normalised
               CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    lang       TEXT NOT NULL CHECK (lang IN ('en', 'ar')),
    plan       TEXT NOT NULL CHECK (plan IN ('free', 'premium', 'family', 'teams')),
    confirmed  INTEGER NOT NULL CHECK (confirmed IN (0, 1)),  -- 1 once the emailed link was opened
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),  -- SHA-256 of the link token
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX waitlist_pending ON waitlist(created_at) WHERE confirmed = 0;

CREATE TABLE waitlist_mail (
    email_hash BLOB NOT NULL PRIMARY KEY CHECK (length(email_hash) = 32),  -- SHA-256 of the normalised address
    sends      INTEGER NOT NULL CHECK (sends >= 0),          -- confirmation emails sent
    left_list  INTEGER NOT NULL CHECK (left_list IN (0, 1)),  -- 1: the address left; never mail it again
    first_at   INTEGER NOT NULL                              -- forgotten one year after this
) STRICT;
CREATE INDEX waitlist_mail_first ON waitlist_mail(first_at);

-- Addresses allowed to create an account while sign-up is invite-only
-- (AMANFOLD_SIGNUP=invite). A row is removed once its account exists.
CREATE TABLE beta_invites (
    email      TEXT NOT NULL PRIMARY KEY
               CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    lang       TEXT NOT NULL CHECK (lang IN ('en', 'ar')),
    source     TEXT NOT NULL CHECK (source IN ('waitlist', 'manual')),
    invited_at INTEGER NOT NULL
) STRICT;
"#;

/// Upgrades, in order: `UPGRADES[i]` takes a database from version `i + 1`
/// to `i + 2`. Version 1 is the first schema (milestone 4, before versions
/// were recorded: `user_version` 0 with tables present). Never edit an entry
/// once released; add a new one and bump [`SCHEMA_VERSION`].
const UPGRADES: &[&str] = &[
    // 1 -> 2: rebuild every table with the constraints and indexes above.
    // SQLite cannot add constraints in place, so the old tables are renamed,
    // the new ones created and the rows copied. Grants and invitations that
    // no longer belong to a member are unreachable and are not copied.
    r#"
DROP INDEX IF EXISTS sessions_account;
DROP INDEX IF EXISTS records_seq;
DROP INDEX IF EXISTS members_account;
DROP INDEX IF EXISTS invites_email;
ALTER TABLE accounts RENAME TO v1_accounts;
ALTER TABLE sessions RENAME TO v1_sessions;
ALTER TABLE email_codes RENAME TO v1_email_codes;
ALTER TABLE vaults RENAME TO v1_vaults;
ALTER TABLE records RENAME TO v1_records;
ALTER TABLE members RENAME TO v1_members;
ALTER TABLE grants RENAME TO v1_grants;
ALTER TABLE invites RENAME TO v1_invites;
ALTER TABLE waitlist RENAME TO v1_waitlist;
ALTER TABLE waitlist_mail RENAME TO v1_waitlist_mail;
@SCHEMA@
INSERT INTO accounts SELECT id, email, bundle, public_keys, opaque_record, created_at FROM v1_accounts;
INSERT INTO sessions SELECT id, account_id, token_hash, device_name, created_at, last_used FROM v1_sessions;
INSERT INTO email_codes SELECT email, purpose, code_hash, expires_at, attempts FROM v1_email_codes;
INSERT INTO vaults SELECT id, owner_id, epoch, seq, manifest, bytes, needs_rotation, created_at FROM v1_vaults;
INSERT INTO records SELECT vault_id, item_id, seq, digest, record FROM v1_records;
INSERT INTO members SELECT vault_id, account_id, role, active, added_at FROM v1_members;
INSERT INTO grants SELECT g.vault_id, g.account_id, g.epoch, g.body FROM v1_grants g
    JOIN v1_members m ON m.vault_id = g.vault_id AND m.account_id = g.account_id;
INSERT INTO invites SELECT i.id, i.vault_id, i.email, i.role, i.invited_by, i.expires_at FROM v1_invites i
    JOIN v1_members m ON m.vault_id = i.vault_id AND m.account_id = i.invited_by;
INSERT INTO waitlist SELECT email, lang, plan, confirmed, token_hash, created_at FROM v1_waitlist;
INSERT INTO waitlist_mail SELECT email_hash, sends, left_list, first_at FROM v1_waitlist_mail;
DROP TABLE v1_grants;
DROP TABLE v1_invites;
DROP TABLE v1_records;
DROP TABLE v1_members;
DROP TABLE v1_vaults;
DROP TABLE v1_sessions;
DROP TABLE v1_email_codes;
DROP TABLE v1_accounts;
DROP TABLE v1_waitlist;
DROP TABLE v1_waitlist_mail;
"#,
    // 2 -> 3: public keys are unique across accounts (S24).
    r#"
CREATE UNIQUE INDEX IF NOT EXISTS accounts_public_keys ON accounts(public_keys);
"#,
    // 3 -> 4: signed member lists (O11, O17). Vaults start without one; the
    // owner's app publishes the first. (A database upgraded from version 1
    // already has the table from the current schema.)
    r#"
CREATE TABLE IF NOT EXISTS member_lists (
    vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    version  INTEGER NOT NULL CHECK (version >= 1),
    epoch    INTEGER NOT NULL CHECK (epoch BETWEEN 0 AND 4294967295),  -- key epoch it was made under
    body     BLOB NOT NULL,          -- SignedMemberList (CBOR), signed by an owner or manager
    PRIMARY KEY (vault_id, version)
) STRICT;
"#,
    // 4 -> 5: invite-only sign-up for the public beta. (A database upgraded
    // from version 1 already has the table from the current schema.)
    r#"
CREATE TABLE IF NOT EXISTS beta_invites (
    email      TEXT NOT NULL PRIMARY KEY
               CHECK (email = lower(trim(email)) AND instr(email, '@') > 1 AND length(email) <= 254),
    lang       TEXT NOT NULL CHECK (lang IN ('en', 'ar')),
    source     TEXT NOT NULL CHECK (source IN ('waitlist', 'manual')),
    invited_at INTEGER NOT NULL
) STRICT;
"#,
];

/// Open (or create) the database at `path` (`:memory:` for tests) and bring
/// its schema up to [`SCHEMA_VERSION`].
pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let mut conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    // Readers never block the writer in WAL mode; keep the log from growing
    // without bound between checkpoints under constant traffic.
    conn.pragma_update(None, "journal_size_limit", 64 * 1024 * 1024)?;
    conn.pragma_update(None, "cache_size", -16_000)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    migrate(&mut conn)?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // Planner statistics for the indexes above; cheap, and bounded.
    conn.execute_batch("PRAGMA analysis_limit = 400; PRAGMA optimize;")?;
    Ok(conn)
}

/// Open a read-only connection to an existing database (opened with
/// [`open`] first). In WAL mode any number of these read at the same time
/// as the one writer.
pub fn open_reader(path: &str) -> rusqlite::Result<Connection> {
    use rusqlite::OpenFlags;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "cache_size", -16_000)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

fn schema_error(msg: String) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
        Some(msg),
    )
}

/// Create or upgrade the schema in one transaction. Foreign keys must be off
/// while tables are rebuilt (with them on, dropping an old table would
/// cascade-delete rows), so this runs before `open` turns them on, and checks
/// every relation with `foreign_key_check` before committing.
fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    // IMMEDIATE: a second process opening the same file (the `waitlist`
    // export) waits instead of upgrading at the same time.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(schema_error(format!(
            "database schema version {version} is newer than this server ({SCHEMA_VERSION}); \
             run a newer amanfold-server"
        )));
    }
    if version == 0 {
        let tables: i64 = tx.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'accounts'",
            [],
            |r| r.get(0),
        )?;
        if tables == 0 {
            tx.execute_batch(SCHEMA)?;
            version = SCHEMA_VERSION;
        } else {
            version = 1;
        }
    }
    while version < SCHEMA_VERSION {
        let step = UPGRADES[(version - 1) as usize].replace("@SCHEMA@", SCHEMA);
        tx.execute_batch(&step)?;
        version += 1;
    }
    tx.pragma_update(None, "user_version", version)?;
    {
        let mut s = tx.prepare("PRAGMA foreign_key_check")?;
        let mut rows = s.query([])?;
        if let Some(r) = rows.next()? {
            let table: String = r.get(0)?;
            let parent: String = r.get(2)?;
            return Err(schema_error(format!(
                "database has a {table} row whose {parent} row is missing"
            )));
        }
    }
    tx.commit()
}

/// Delete everything that has expired: sessions past their idle or total
/// lifetime, email codes and invitations past their expiry. Handlers already
/// refuse expired rows; this keeps the addresses and token hashes in them
/// from piling up. Returns how many rows went.
pub fn purge_expired(
    conn: &Connection,
    now: u64,
    session_max_secs: u64,
    session_idle_secs: u64,
) -> rusqlite::Result<usize> {
    let now = now.min(i64::MAX as u64) as i64;
    let max = now.saturating_sub(session_max_secs.min(i64::MAX as u64) as i64);
    let idle = now.saturating_sub(session_idle_secs.min(i64::MAX as u64) as i64);
    let mut n = conn.execute(
        "DELETE FROM sessions WHERE created_at <= ?1 OR last_used <= ?2",
        params![max, idle],
    )?;
    n += conn.execute(
        "DELETE FROM email_codes WHERE expires_at <= ?1",
        params![now],
    )?;
    n += conn.execute("DELETE FROM invites WHERE expires_at <= ?1", params![now])?;
    Ok(n)
}

/// Vault role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Created the vault; can share, remove members, rotate and delete.
    Owner,
    /// Can share with and remove writers and readers, and rotate.
    Manager,
    /// Can read and write items.
    Writer,
    /// Can read items. Enforced by the server only (see SECURITY.md O2).
    Reader,
}

impl Role {
    /// Text form.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Manager => "manager",
            Role::Writer => "writer",
            Role::Reader => "reader",
        }
    }
    /// Parse the text form.
    pub fn parse(s: &str) -> ApiResult<Self> {
        Ok(match s {
            "owner" => Role::Owner,
            "manager" => Role::Manager,
            "writer" => Role::Writer,
            "reader" => Role::Reader,
            _ => return Err(ApiError::Internal(format!("bad role {s}"))),
        })
    }
    /// May upload records and manifests.
    pub fn can_write(self) -> bool {
        !matches!(self, Role::Reader)
    }
    /// May invite, grant, remove and rotate.
    pub fn can_manage(self) -> bool {
        matches!(self, Role::Owner | Role::Manager)
    }
}

/// A vault row.
#[derive(Debug, Clone)]
pub struct VaultRow {
    /// Owner account.
    pub owner_id: Uuid,
    /// Current key epoch.
    pub epoch: u32,
    /// Current manifest sequence number (0 = none yet).
    pub seq: u64,
    /// Latest manifest.
    pub manifest: Option<Vec<u8>>,
    /// Stored record bytes.
    pub bytes: u64,
    /// A member was removed and the key has not been rotated since.
    pub needs_rotation: bool,
}

/// Load a vault.
pub fn vault(conn: &Connection, id: &Uuid) -> ApiResult<Option<VaultRow>> {
    Ok(conn
        .query_row(
            "SELECT owner_id, epoch, seq, manifest, bytes, needs_rotation FROM vaults WHERE id = ?1",
            params![id.as_bytes()],
            |r| {
                Ok(VaultRow {
                    owner_id: uuid_col(r.get::<_, Vec<u8>>(0)?),
                    epoch: r.get::<_, i64>(1)? as u32,
                    seq: r.get::<_, i64>(2)? as u64,
                    manifest: r.get(3)?,
                    bytes: r.get::<_, i64>(4)? as u64,
                    needs_rotation: r.get::<_, i64>(5)? != 0,
                })
            },
        )
        .optional()?)
}

/// A member's role and whether they hold a current grant.
pub fn membership(
    conn: &Connection,
    vault: &Uuid,
    account: &Uuid,
) -> ApiResult<Option<(Role, bool)>> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT role, active FROM members WHERE vault_id = ?1 AND account_id = ?2",
            params![vault.as_bytes(), account.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(r, a)| Ok((Role::parse(&r)?, a != 0))).transpose()
}

/// An account's public keys (CBOR) and email.
pub fn account_keys(conn: &Connection, id: &Uuid) -> ApiResult<Option<(Vec<u8>, String)>> {
    Ok(conn
        .query_row(
            "SELECT public_keys, email FROM accounts WHERE id = ?1",
            params![id.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Bytes stored in a uuid column.
pub fn uuid_col(b: Vec<u8>) -> Uuid {
    Uuid::from_slice(&b).unwrap_or_default()
}
