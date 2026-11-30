//! The database itself: schema version and upgrade, constraints, relations,
//! expiry purge, and that the queries the handlers run use an index.

use amanfold_server::store::{self, SCHEMA_VERSION};
use rusqlite::{Connection, params};

/// The first schema (milestone 4), exactly as servers before versioning
/// created it. Kept here to test the upgrade.
const V1: &str = r#"
CREATE TABLE accounts (id BLOB PRIMARY KEY, email TEXT NOT NULL UNIQUE, bundle BLOB NOT NULL,
    public_keys BLOB NOT NULL, opaque_record BLOB NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE sessions (id BLOB PRIMARY KEY, account_id BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE, device_name TEXT NOT NULL, created_at INTEGER NOT NULL, last_used INTEGER NOT NULL);
CREATE INDEX sessions_account ON sessions(account_id);
CREATE TABLE email_codes (email TEXT NOT NULL, purpose TEXT NOT NULL, code_hash BLOB NOT NULL,
    expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (email, purpose));
CREATE TABLE vaults (id BLOB PRIMARY KEY, owner_id BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL, seq INTEGER NOT NULL DEFAULT 0, manifest BLOB, bytes INTEGER NOT NULL DEFAULT 0,
    needs_rotation INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE records (vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE, item_id BLOB NOT NULL,
    seq INTEGER NOT NULL, digest BLOB NOT NULL, record BLOB NOT NULL, PRIMARY KEY (vault_id, item_id));
CREATE INDEX records_seq ON records(vault_id, seq);
CREATE TABLE members (vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    account_id BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, role TEXT NOT NULL,
    active INTEGER NOT NULL, added_at INTEGER NOT NULL, PRIMARY KEY (vault_id, account_id));
CREATE INDEX members_account ON members(account_id);
CREATE TABLE grants (vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    account_id BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, epoch INTEGER NOT NULL,
    body BLOB NOT NULL, PRIMARY KEY (vault_id, account_id, epoch));
CREATE TABLE invites (id BLOB PRIMARY KEY, vault_id BLOB NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    email TEXT NOT NULL, role TEXT NOT NULL, invited_by BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL, UNIQUE (vault_id, email));
CREATE INDEX invites_email ON invites(email);
CREATE TABLE waitlist (email TEXT PRIMARY KEY, lang TEXT NOT NULL, plan TEXT NOT NULL, confirmed INTEGER NOT NULL,
    token_hash BLOB NOT NULL UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE waitlist_mail (email_hash BLOB PRIMARY KEY, sends INTEGER NOT NULL, left_list INTEGER NOT NULL,
    first_at INTEGER NOT NULL);
"#;

const NOW: i64 = 1_800_000_000;

fn id(n: u8) -> Vec<u8> {
    vec![n; 16]
}

fn h(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn temp_db(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "amanfold-schema-{name}-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn remove_db(p: &std::path::Path) {
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", p.display()));
    }
}

fn version(c: &Connection) -> i64 {
    c.pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap()
}

fn count(c: &Connection, table: &str) -> i64 {
    c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Two accounts; vault 10 owned by 1 with 2 as a writer (grants at epoch 0).
fn seed(c: &Connection) {
    for (n, email) in [(1u8, "owner@example.com"), (2, "member@example.com")] {
        c.execute(
            "INSERT INTO accounts VALUES (?1, ?2, x'00', ?3, x'00', ?4)",
            params![id(n), email, vec![n], NOW],
        )
        .unwrap();
    }
    c.execute_batch("BEGIN").unwrap();
    c.execute(
        "INSERT INTO vaults (id, owner_id, epoch, created_at) VALUES (?1, ?2, 0, ?3)",
        params![id(10), id(1), NOW],
    )
    .unwrap();
    c.execute(
        "INSERT INTO members VALUES (?1, ?2, 'owner', 1, ?3)",
        params![id(10), id(1), NOW],
    )
    .unwrap();
    c.execute_batch("COMMIT").unwrap();
    c.execute(
        "INSERT INTO members VALUES (?1, ?2, 'writer', 1, ?3)",
        params![id(10), id(2), NOW + 1],
    )
    .unwrap();
    for n in [1u8, 2] {
        c.execute(
            "INSERT INTO grants VALUES (?1, ?2, 0, x'00')",
            params![id(10), id(n)],
        )
        .unwrap();
    }
}

#[test]
fn a_new_database_gets_the_current_version_and_reopens_unchanged() {
    let p = temp_db("new");
    {
        let c = store::open(p.to_str().unwrap()).unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION);
        seed(&c);
    }
    let c = store::open(p.to_str().unwrap()).unwrap();
    assert_eq!(version(&c), SCHEMA_VERSION);
    assert_eq!(count(&c, "accounts"), 2);
    assert_eq!(count(&c, "grants"), 2);
    let fk: bool = c
        .pragma_query_value(None, "foreign_keys", |r| r.get(0))
        .unwrap();
    assert!(fk, "foreign keys must be on after open");
    drop(c);
    remove_db(&p);
}

#[test]
fn a_milestone_4_database_is_upgraded_in_place() {
    let p = temp_db("v1");
    {
        let c = Connection::open(&p).unwrap();
        c.execute_batch(V1).unwrap();
        c.execute_batch(
            "INSERT INTO accounts VALUES (x'01010101010101010101010101010101', 'owner@example.com', x'aa', x'b1', x'cc', 5);
             INSERT INTO accounts VALUES (x'02020202020202020202020202020202', 'member@example.com', x'aa', x'b2', x'cc', 6);
             INSERT INTO accounts VALUES (x'03030303030303030303030303030303', 'gone@example.com', x'aa', x'b3', x'cc', 6);
             INSERT INTO sessions VALUES (x'04040404040404040404040404040404', x'01010101010101010101010101010101',
                 x'0505050505050505050505050505050505050505050505050505050505050505', 'Laptop', 7, 8);
             INSERT INTO email_codes VALUES ('new@example.com', 'signup',
                 x'0606060606060606060606060606060606060606060606060606060606060606', 99, 1);
             INSERT INTO vaults VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'01010101010101010101010101010101', 1, 2, x'dd', 3, 1, 9);
             INSERT INTO records VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 2,
                 x'0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c', x'ee');
             INSERT INTO members VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'01010101010101010101010101010101', 'owner', 1, 9);
             INSERT INTO members VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'02020202020202020202020202020202', 'reader', 0, 10);
             INSERT INTO grants VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'01010101010101010101010101010101', 1, x'ff');
             -- left over from a removed member: unreachable, not copied
             INSERT INTO grants VALUES (x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', x'03030303030303030303030303030303', 0, x'ff');
             INSERT INTO invites VALUES (x'0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d', x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a',
                 'friend@example.com', 'writer', x'01010101010101010101010101010101', 99);
             -- sent by someone no longer in the vault: lapses
             INSERT INTO invites VALUES (x'0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e', x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a',
                 'other@example.com', 'reader', x'03030303030303030303030303030303', 99);
             INSERT INTO waitlist VALUES ('w@example.com', 'ar', 'family', 1,
                 x'0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f', 11);
             INSERT INTO waitlist_mail VALUES (
                 x'1010101010101010101010101010101010101010101010101010101010101010', 1, 0, 11);",
        )
        .unwrap();
        assert_eq!(version(&c), 0);
    }
    let c = store::open(p.to_str().unwrap()).unwrap();
    assert_eq!(version(&c), SCHEMA_VERSION);
    for (table, n) in [
        ("accounts", 3),
        ("sessions", 1),
        ("email_codes", 1),
        ("vaults", 1),
        ("records", 1),
        ("members", 2),
        ("grants", 1),
        ("invites", 1),
        ("waitlist", 1),
        ("waitlist_mail", 1),
    ] {
        assert_eq!(count(&c, table), n, "{table}");
    }
    let (seq, bytes, rot): (i64, i64, i64) = c
        .query_row("SELECT seq, bytes, needs_rotation FROM vaults", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!((seq, bytes, rot), (2, 3, 1));
    let old_tables: i64 = c
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'v1_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old_tables, 0);
    // The new constraints hold on the upgraded file.
    assert!(
        c.execute(
            "UPDATE members SET role = 'admin' WHERE role = 'reader'",
            []
        )
        .is_err()
    );
    // Deleting the owner still cascades through everything.
    c.execute("DELETE FROM accounts WHERE id = ?1", params![id(1)])
        .unwrap();
    for t in [
        "vaults", "records", "members", "grants", "invites", "sessions",
    ] {
        assert_eq!(count(&c, t), 0, "{t}");
    }
    drop(c);
    remove_db(&p);
}

#[test]
fn a_database_from_a_newer_server_is_refused() {
    let p = temp_db("newer");
    {
        let c = store::open(p.to_str().unwrap()).unwrap();
        c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
    }
    let err = store::open(p.to_str().unwrap()).unwrap_err().to_string();
    assert!(err.contains("newer"), "{err}");
    remove_db(&p);
}

#[test]
fn malformed_rows_are_rejected() {
    let c = store::open(":memory:").unwrap();
    seed(&c);
    let bad = [
        // ids must be 16-byte uuids, and present
        "INSERT INTO accounts VALUES (x'01', 'x@example.com', x'00', x'00', x'00', 1)",
        "INSERT INTO accounts VALUES (NULL, 'x@example.com', x'00', x'00', x'00', 1)",
        // two accounts cannot share public keys (S24): seed gave account 1 x'01'
        "INSERT INTO accounts VALUES (zeroblob(16), 'x@example.com', x'00', x'01', x'00', 1)",
        // emails are stored normalised
        "INSERT INTO accounts VALUES (zeroblob(16), 'X@Example.com', x'00', x'00', x'00', 1)",
        "INSERT INTO accounts VALUES (zeroblob(16), 'no-at-sign', x'00', x'00', x'00', 1)",
        // STRICT: no text in a blob column, no text in an integer column
        "INSERT INTO accounts VALUES ('0123456789abcdef', 'x@example.com', x'00', x'00', x'00', 1)",
        "INSERT INTO accounts VALUES (zeroblob(16), 'x@example.com', x'00', x'00', x'00', 'soon')",
        // roles and flags
        "UPDATE members SET role = 'admin' WHERE role = 'writer'",
        "UPDATE members SET active = 2",
        "UPDATE vaults SET needs_rotation = 5",
        "UPDATE vaults SET epoch = -1",
        "UPDATE vaults SET epoch = 4294967296",
        // a manifest comes with a sequence number, and the other way round
        "UPDATE vaults SET seq = 1",
        "UPDATE vaults SET manifest = x'00'",
        // hashes are SHA-256
        "INSERT INTO email_codes VALUES ('x@example.com', 'signup', x'00', 1, 0)",
        "INSERT INTO email_codes VALUES ('x@example.com', 'other', zeroblob(32), 1, 0)",
        "INSERT INTO sessions VALUES (zeroblob(16), x'01010101010101010101010101010101', x'00', 'd', 1, 1)",
        // a session is not used before it is created
        "INSERT INTO sessions VALUES (zeroblob(16), x'01010101010101010101010101010101', zeroblob(32), 'd', 5, 4)",
        // invitations never offer ownership
        "INSERT INTO invites VALUES (zeroblob(16), x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a', 'x@example.com', 'owner',
            x'01010101010101010101010101010101', 1)",
        "INSERT INTO waitlist VALUES ('x@example.com', 'fr', 'free', 0, zeroblob(32), 1)",
    ];
    for sql in bad {
        assert!(c.execute(sql, []).is_err(), "accepted: {sql}");
    }
}

#[test]
fn ownership_and_membership_relations_hold() {
    let c = store::open(":memory:").unwrap();
    seed(&c);
    // One owner per vault, and it is vaults.owner_id.
    assert!(
        c.execute(
            "UPDATE members SET role = 'owner' WHERE account_id = ?1",
            params![id(2)]
        )
        .is_err()
    );
    assert!(
        c.execute(
            "UPDATE members SET role = 'writer' WHERE account_id = ?1",
            params![id(1)]
        )
        .is_err()
    );
    assert!(
        c.execute(
            "UPDATE vaults SET owner_id = ?1 WHERE id = ?2",
            params![id(2), id(10)]
        )
        .is_err()
    );
    // A vault without its owner's membership cannot be committed.
    assert!(
        c.execute(
            "INSERT INTO vaults (id, owner_id, epoch, created_at) VALUES (?1, ?2, 0, 1)",
            params![id(11), id(1)]
        )
        .is_err()
    );
    // ...and an owner membership must match the vault's owner.
    c.execute_batch("BEGIN").unwrap();
    c.execute(
        "INSERT INTO vaults (id, owner_id, epoch, created_at) VALUES (?1, ?2, 0, 1)",
        params![id(11), id(1)],
    )
    .unwrap();
    assert!(
        c.execute(
            "INSERT INTO members VALUES (?1, ?2, 'owner', 1, 1)",
            params![id(11), id(2)]
        )
        .is_err()
    );
    c.execute_batch("ROLLBACK").unwrap();
    // Grants only for members.
    c.execute(
        "INSERT INTO accounts VALUES (?1, 'third@example.com', x'00', x'00', x'00', 1)",
        params![id(3)],
    )
    .unwrap();
    assert!(
        c.execute(
            "INSERT INTO grants VALUES (?1, ?2, 0, x'00')",
            params![id(10), id(3)]
        )
        .is_err()
    );
    // Invitations only from members.
    assert!(
        c.execute(
            "INSERT INTO invites VALUES (?1, ?2, 'x@example.com', 'reader', ?3, 1)",
            params![id(20), id(10), id(3)]
        )
        .is_err()
    );
}

#[test]
fn removing_a_member_removes_their_grants_and_invitations() {
    let c = store::open(":memory:").unwrap();
    seed(&c);
    c.execute(
        "INSERT INTO invites VALUES (?1, ?2, 'friend@example.com', 'reader', ?3, ?4)",
        params![id(20), id(10), id(2), NOW + 100],
    )
    .unwrap();
    c.execute(
        "DELETE FROM members WHERE vault_id = ?1 AND account_id = ?2",
        params![id(10), id(2)],
    )
    .unwrap();
    let left: i64 = c
        .query_row(
            "SELECT count(*) FROM grants WHERE account_id = ?1",
            params![id(2)],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    assert_eq!(count(&c, "invites"), 0);
    assert_eq!(count(&c, "grants"), 1);
    // Deleting the vault takes the rest.
    c.execute("DELETE FROM vaults WHERE id = ?1", params![id(10)])
        .unwrap();
    for t in ["vaults", "members", "grants"] {
        assert_eq!(count(&c, t), 0, "{t}");
    }
}

#[test]
fn purge_deletes_only_what_expired() {
    let c = store::open(":memory:").unwrap();
    seed(&c);
    let (max, idle) = (1000u64, 100u64);
    let now = NOW as u64;
    let sessions = [
        (30u8, NOW - 50, NOW - 10),   // fresh: kept
        (31, NOW - 2000, NOW - 10),   // too old in total
        (32, NOW - 500, NOW - 200),   // idle too long
        (33, NOW - 1000, NOW - 1000), // exactly at the limit: gone (as the handler does)
    ];
    for (n, created, used) in sessions {
        c.execute(
            "INSERT INTO sessions VALUES (?1, ?2, ?3, 'd', ?4, ?5)",
            params![id(n), id(1), h(n), created, used],
        )
        .unwrap();
    }
    c.execute(
        "INSERT INTO email_codes VALUES ('a@example.com', 'signup', ?1, ?2, 0)",
        params![h(1), NOW + 60],
    )
    .unwrap();
    c.execute(
        "INSERT INTO email_codes VALUES ('b@example.com', 'recover', ?1, ?2, 0)",
        params![h(2), NOW - 1],
    )
    .unwrap();
    c.execute(
        "INSERT INTO invites VALUES (?1, ?2, 'c@example.com', 'reader', ?3, ?4)",
        params![id(40), id(10), id(1), NOW + 60],
    )
    .unwrap();
    c.execute(
        "INSERT INTO invites VALUES (?1, ?2, 'd@example.com', 'reader', ?3, ?4)",
        params![id(41), id(10), id(1), NOW - 1],
    )
    .unwrap();
    let n = store::purge_expired(&c, now, max, idle).unwrap();
    assert_eq!(n, 5);
    let kept: Vec<u8> = c
        .query_row("SELECT id FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, id(30));
    assert_eq!(count(&c, "email_codes"), 1);
    assert_eq!(count(&c, "invites"), 1);
    // Running again finds nothing.
    assert_eq!(store::purge_expired(&c, now, max, idle).unwrap(), 0);
}

/// Every query the handlers run on a request or in the purge looks rows up
/// through an index; none reads a whole table.
#[test]
fn hot_queries_use_indexes() {
    let c = store::open(":memory:").unwrap();
    seed(&c);
    let queries = [
        "SELECT id, account_id, created_at, last_used FROM sessions WHERE token_hash = ?1",
        "SELECT id, device_name, created_at, last_used FROM sessions WHERE account_id = ?1 ORDER BY created_at",
        "SELECT id, bundle, opaque_record FROM accounts WHERE email = ?1",
        "SELECT count(*) FROM vaults WHERE owner_id = ?1",
        "SELECT v.id, m.role, m.active, v.owner_id, v.epoch, v.seq, v.bytes, v.needs_rotation
         FROM members m JOIN vaults v ON v.id = m.vault_id WHERE m.account_id = ?1 ORDER BY m.added_at",
        "SELECT record FROM records WHERE vault_id = ?1 AND seq > ?2 ORDER BY item_id",
        "SELECT item_id, digest, length(record) FROM records WHERE vault_id = ?1",
        "SELECT epoch, body FROM grants WHERE vault_id = ?1 AND account_id = ?2 ORDER BY epoch",
        "SELECT m.account_id, a.email, m.role, m.active, a.public_keys FROM members m
         JOIN accounts a ON a.id = m.account_id WHERE m.vault_id = ?1 ORDER BY m.added_at",
        "SELECT i.id, i.vault_id, i.role, i.expires_at, i.invited_by, a.email, a.public_keys
         FROM invites i JOIN accounts a ON a.id = i.invited_by WHERE i.email = ?1 AND i.expires_at > ?2",
        "SELECT id, email, role, expires_at FROM invites WHERE vault_id = ?1 AND expires_at > ?2",
        "UPDATE vaults SET needs_rotation = 1 WHERE owner_id != ?1 AND id IN
         (SELECT vault_id FROM members WHERE account_id = ?1 AND active = 1)",
        "DELETE FROM invites WHERE email = ?1",
        "DELETE FROM email_codes WHERE email = ?1",
        // purge
        "DELETE FROM sessions WHERE created_at <= ?1 OR last_used <= ?2",
        "DELETE FROM email_codes WHERE expires_at <= ?1",
        "DELETE FROM invites WHERE expires_at <= ?1",
        "DELETE FROM waitlist WHERE confirmed = 0 AND created_at < ?1",
        "DELETE FROM waitlist_mail WHERE first_at < ?1",
    ];
    for q in queries {
        let mut s = c.prepare(&format!("EXPLAIN QUERY PLAN {q}")).unwrap();
        let n = s.parameter_count();
        let args: Vec<rusqlite::types::Value> =
            (0..n).map(|_| rusqlite::types::Value::Null).collect();
        let plan: Vec<String> = s
            .query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for step in &plan {
            assert!(
                !step.starts_with("SCAN "),
                "full table scan in {q:?}: {plan:?}"
            );
        }
    }
}
