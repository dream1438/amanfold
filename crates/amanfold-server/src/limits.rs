//! Fixed-window rate limits kept in memory (one server process). A
//! multi-instance deployment needs a shared store; see docs/SERVER.md.

use std::{collections::HashMap, sync::Mutex};

use crate::{error::ApiError, now_secs};

/// A rule: at most `max` hits per `window` seconds for one key.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Hits allowed per window.
    pub max: u32,
    /// Window length in seconds.
    pub window: u64,
}

impl Rule {
    /// `max` hits per `window` seconds.
    pub const fn new(max: u32, window: u64) -> Self {
        Self { max, window }
    }
}

/// Rate limits used by the API.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Pre-login lookups per client address.
    pub prelogin_ip: Rule,
    /// Login attempts per client address.
    pub login_ip: Rule,
    /// Unfinished login attempts per email address from one client address
    /// (protects one account from guessing). A successful login gives its
    /// attempt back, so only failed or abandoned ones count.
    pub login_email: Rule,
    /// Unfinished login attempts per email address from all client
    /// addresses together. Looser than `login_email`, so someone guessing
    /// from one place cannot lock the owner out from another (R17), while
    /// guessing from many places is still capped.
    pub login_email_any: Rule,
    /// Emails sent (sign-up, recovery) per address.
    pub mail_email: Rule,
    /// Emails requested per client address.
    pub mail_ip: Rule,
    /// Code and proof checks per client address.
    pub verify_ip: Rule,
    /// Invitations sent per account.
    pub invites_account: Rule,
    /// Waitlist confirmation emails per day across all addresses. Also
    /// counted in `mail_global`; keep it well below that so the waitlist
    /// cannot use up the mail that sign-up and recovery codes need.
    pub waitlist_global: Rule,
    /// Every email the server sends (codes, notices, vault invitations,
    /// waitlist), per day across all addresses. Set it just under the mail
    /// provider's daily sending limit: going over gets the mailbox blocked,
    /// and then no code arrives for anyone. Past it, requests that would
    /// send mail are answered 429 and tried again later.
    pub mail_global: Rule,
    /// Requests of any kind per client address (IPv6: per /64). Generous:
    /// a household or office behind one address shares it.
    pub api_ip: Rule,
    /// Requests per session token (one signed-in device).
    pub api_token: Rule,
    /// Upload volume per account, in MiB of request body (commits and key
    /// rotations), so one account cannot saturate disk and bandwidth.
    pub upload_mib_account: Rule,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            prelogin_ip: Rule::new(60, 60),
            login_ip: Rule::new(30, 300),
            login_email: Rule::new(10, 900),
            login_email_any: Rule::new(50, 900),
            mail_email: Rule::new(5, 3600),
            mail_ip: Rule::new(20, 3600),
            verify_ip: Rule::new(30, 300),
            invites_account: Rule::new(50, 86_400),
            waitlist_global: Rule::new(1000, 86_400),
            mail_global: Rule::new(5000, 86_400),
            api_ip: Rule::new(1200, 60),
            api_token: Rule::new(600, 60),
            upload_mib_account: Rule::new(512, 3600),
        }
    }
}

const MAX_KEYS: usize = 200_000;

/// Keys counted per client address (`login-ip:…`, `mail-ip:…`).
fn is_address_key(k: &str) -> bool {
    k.split_once(':')
        .is_some_and(|(kind, _)| kind.ends_with("-ip"))
}

/// One key's window.
#[derive(Clone, Copy)]
struct Window {
    start: u64,
    hits: u32,
    rule: Rule,
}

impl Window {
    fn expired(&self, now: u64) -> bool {
        now >= self.start.saturating_add(self.rule.window)
    }
    fn blocked(&self) -> bool {
        self.hits >= self.rule.max
    }
}

/// The counters.
#[derive(Default)]
pub struct RateLimiter {
    map: Mutex<HashMap<String, Window>>,
}

impl RateLimiter {
    /// Count one hit for `key`; fails once the rule's budget is spent.
    pub fn hit(&self, key: &str, rule: Rule) -> Result<(), ApiError> {
        self.hit_n(key, rule, 1)
    }

    /// Count `cost` hits for `key` at once (for budgets measured in bytes).
    /// Fails, counting nothing, if they do not all fit in what is left.
    pub fn hit_n(&self, key: &str, rule: Rule, cost: u32) -> Result<(), ApiError> {
        let now = now_secs();
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_KEYS && !map.contains_key(key) {
            // Drop windows that are over, each by its own rule.
            map.retain(|_, w| !w.expired(now));
            if map.len() >= MAX_KEYS {
                // Still full (a flood of fresh keys). Never refuse
                // everyone: forget the keys that are not blocked. If that
                // is not enough, forget blocked client addresses next, but
                // keep blocked per-email and per-account counters: those
                // protect one person's account from guessing, and a flood
                // must not be a way to reset them.
                map.retain(|_, w| w.blocked());
                if map.len() >= MAX_KEYS / 2 {
                    map.retain(|k, _| !is_address_key(k));
                }
                if map.len() >= MAX_KEYS / 2 {
                    // Only reachable with ~1M requests from many addresses;
                    // start over rather than run out of memory.
                    map.clear();
                }
            }
        }
        let w = map.entry(key.to_string()).or_insert(Window {
            start: now,
            hits: 0,
            rule,
        });
        w.rule = rule;
        if w.expired(now) {
            w.start = now;
            w.hits = 0;
        }
        if w.blocked() || w.hits.saturating_add(cost) > w.rule.max {
            return Err(ApiError::RateLimited);
        }
        w.hits += cost;
        Ok(())
    }

    /// Give back one hit on `key` (an attempt that turned out to be
    /// honest, such as a login that succeeded).
    pub fn refund(&self, key: &str) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = map.get_mut(key) {
            w.hits = w.hits.saturating_sub(1);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_enforced_per_key() {
        let l = RateLimiter::default();
        let r = Rule::new(2, 60);
        assert!(l.hit("a", r).is_ok());
        assert!(l.hit("a", r).is_ok());
        assert!(l.hit("a", r).is_err());
        assert!(l.hit("b", r).is_ok());
    }

    #[test]
    fn weighted_hits_must_fit_the_remaining_budget() {
        let l = RateLimiter::default();
        let r = Rule::new(10, 60);
        assert!(l.hit_n("a", r, 6).is_ok());
        assert!(l.hit_n("a", r, 5).is_err());
        assert!(l.hit_n("a", r, 4).is_ok());
        assert!(l.hit("a", r).is_err());
    }

    #[test]
    fn a_full_map_never_locks_everyone_out() {
        let l = RateLimiter::default();
        let r = Rule::new(60, 60);
        for i in 0..MAX_KEYS {
            l.hit(&format!("flood-{i}"), r).unwrap();
        }
        assert!(l.hit("fresh", r).is_ok());
        assert!(l.len() < MAX_KEYS);
        // A blocked key stays blocked through the clean-up.
        let tight = Rule::new(1, 3600);
        let l = RateLimiter::default();
        l.hit("bad", tight).unwrap();
        for i in 0..MAX_KEYS {
            l.hit(&format!("flood-{i}"), r).unwrap();
        }
        assert!(l.hit("bad", tight).is_err());
    }

    #[test]
    fn a_flood_of_blocked_addresses_keeps_per_email_limits() {
        let l = RateLimiter::default();
        let tight = Rule::new(1, 3600);
        l.hit("login-email:victim@example.com", tight).unwrap();
        assert!(l.hit("login-email:victim@example.com", tight).is_err());
        for i in 0..MAX_KEYS {
            let k = format!("login-ip:10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
            l.hit(&k, tight).unwrap();
            let _ = l.hit(&k, tight); // now blocked
        }
        l.hit("login-ip:fresh", tight).unwrap();
        assert!(l.hit("login-email:victim@example.com", tight).is_err());
    }
}
