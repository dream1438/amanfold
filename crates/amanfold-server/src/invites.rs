//! Invite-only sign-up for the public beta.
//!
//! With `AMANFOLD_SIGNUP=invite`, only addresses in `beta_invites` can create
//! an account. The operator invites people from the confirmed waitlist in
//! batches, or one by one, with the `amanfold-server invite` command; each
//! gets an email. Sign-up removes the row: the account is the record from
//! then on. Leaving the waitlist removes it too.

use rusqlite::{Connection, OptionalExtension, params};

use crate::now_secs;

/// Who may create an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignupMode {
    /// Anyone (self-hosted servers, development).
    #[default]
    Open,
    /// Only invited addresses.
    Invite,
}

impl SignupMode {
    /// Parse `AMANFOLD_SIGNUP`.
    pub fn parse(v: &str) -> Option<Self> {
        match v.trim().to_ascii_lowercase().as_str() {
            "open" => Some(Self::Open),
            "invite" => Some(Self::Invite),
            _ => None,
        }
    }

    /// As reported by `GET /v1/server`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Invite => "invite",
        }
    }
}

/// May `email` (normalised) create an account?
pub fn allowed(c: &Connection, mode: SignupMode, email: &str) -> rusqlite::Result<bool> {
    if mode == SignupMode::Open {
        return Ok(true);
    }
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM beta_invites WHERE email = ?1)",
        params![email],
        |r| r.get(0),
    )
}

/// Record an invitation. Returns false if the address was already invited
/// or already has an account (nothing changes then).
pub fn add(c: &Connection, email: &str, lang: &str, source: &str) -> rusqlite::Result<bool> {
    let has_account: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM accounts WHERE email = ?1)",
        params![email],
        |r| r.get(0),
    )?;
    if has_account {
        return Ok(false);
    }
    let n = c.execute(
        "INSERT OR IGNORE INTO beta_invites (email, lang, source, invited_at) VALUES (?1, ?2, ?3, ?4)",
        params![email, lang, source, now_secs() as i64],
    )?;
    Ok(n == 1)
}

/// Undo [`add`], when its email could not be sent.
pub fn remove(c: &Connection, email: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM beta_invites WHERE email = ?1", params![email])?;
    Ok(())
}

/// The next `n` confirmed waitlist sign-ups to invite, oldest first: not yet
/// invited and without an account. Each is `(email, lang)`.
pub fn next_from_waitlist(c: &Connection, n: u32) -> rusqlite::Result<Vec<(String, String)>> {
    let mut q = c.prepare(
        "SELECT w.email, w.lang FROM waitlist w
         WHERE w.confirmed = 1
           AND NOT EXISTS (SELECT 1 FROM beta_invites i WHERE i.email = w.email)
           AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.email = w.email)
         ORDER BY w.created_at, w.email
         LIMIT ?1",
    )?;
    q.query_map(params![n], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Counts for the operator: (open invitations, confirmed waitlist sign-ups
/// not yet invited, accounts).
pub fn stats(c: &Connection) -> rusqlite::Result<(i64, i64, i64)> {
    let invited = c.query_row("SELECT count(*) FROM beta_invites", [], |r| r.get(0))?;
    let waiting = c.query_row(
        "SELECT count(*) FROM waitlist w WHERE w.confirmed = 1
           AND NOT EXISTS (SELECT 1 FROM beta_invites i WHERE i.email = w.email)
           AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.email = w.email)",
        [],
        |r| r.get(0),
    )?;
    let accounts = c.query_row("SELECT count(*) FROM accounts", [], |r| r.get(0))?;
    Ok((invited, waiting, accounts))
}

/// Language of a waitlist entry, if the address is on it.
pub fn waitlist_lang(c: &Connection, email: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT lang FROM waitlist WHERE email = ?1",
        params![email],
        |r| r.get(0),
    )
    .optional()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store;

    #[test]
    fn invite_list_and_waitlist() {
        let c = store::open(":memory:").unwrap();
        assert!(allowed(&c, SignupMode::Open, "a@x.com").unwrap());
        assert!(!allowed(&c, SignupMode::Invite, "a@x.com").unwrap());
        for (e, confirmed, at) in [("a@x.com", 1, 3), ("b@x.com", 0, 1), ("c@x.com", 1, 2)] {
            c.execute(
                "INSERT INTO waitlist VALUES (?1, 'en', 'free', ?2, randomblob(32), ?3)",
                params![e, confirmed, at],
            )
            .unwrap();
        }
        // Oldest confirmed first; unconfirmed never.
        let next = next_from_waitlist(&c, 10).unwrap();
        assert_eq!(
            next.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            ["c@x.com", "a@x.com"]
        );
        assert!(add(&c, "c@x.com", "en", "waitlist").unwrap());
        assert!(!add(&c, "c@x.com", "en", "waitlist").unwrap());
        assert!(allowed(&c, SignupMode::Invite, "c@x.com").unwrap());
        assert_eq!(next_from_waitlist(&c, 10).unwrap().len(), 1);
        assert_eq!(stats(&c).unwrap(), (1, 1, 0));
        remove(&c, "c@x.com").unwrap();
        assert!(!allowed(&c, SignupMode::Invite, "c@x.com").unwrap());
        assert!(SignupMode::parse("INVITE") == Some(SignupMode::Invite));
        assert!(SignupMode::parse("closed").is_none());
    }
}
