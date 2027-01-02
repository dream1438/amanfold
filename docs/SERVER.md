# Amanfold sync server

`crates/amanfold-server` stores encrypted vaults, runs the server half of
OPAQUE login, and relays sharing between family and team members. It is
built on the same security core as the apps and sees **ciphertext only**.

> **Beta, not independently audited.** See [SECURITY.md](SECURITY.md).

## What it stores

| Table | Contents | Readable by the server? |
| --- | --- | --- |
| `accounts` | email, account bundle (public keys, KDF settings, salt, private keys wrapped twice), OPAQUE record | Email and public keys only. The private keys are wrapped under the master password + Secret Key, or the 256-bit recovery code. The OPAQUE record cannot be guessed against offline (it needs the Secret Key). |
| `sessions` | SHA-256 of each bearer token, device name, times | No token is stored. Deleted once expired (hourly purge). |
| `email_codes` | hash of the current sign-up or recovery code, expiry, attempt count | No. Deleted once expired (hourly purge), so addresses that never finished signing up are not kept. |
| `vaults` | owner, key epoch, latest signed manifest, size | Item ids and record digests only. |
| `records` | one encrypted, size-padded record per item | No. |
| `members`, `grants` | who belongs to which vault with which role; each member's vault key sealed to their public key and signed by the granter | No: grants open only with the member's private key. |
| `member_lists` | every signed member list of each shared vault: members' public keys and roles, key epoch, version, signature | Public keys and roles (the same as `members`). Signed by an owner or manager; the server cannot make or change one. |
| `invites` | email invited, role, inviter | Email and role. Deleted when accepted, declined, expired (hourly purge), or when the inviter leaves the vault. |
| `waitlist` | website beta sign-ups: email, language, plan of interest, confirmed or not, SHA-256 of the emailed link token, time | Yes (it is a mailing list). No IP address or browser details. Unconfirmed entries are deleted 7 days after the first request (hourly purge); leaving deletes the row. |
| `waitlist_mail` | SHA-256 of each address the waitlist has mailed, how many confirmation emails it got, whether it left | No (hash only). Kept one year, so the form cannot be used to mail someone repeatedly or after they left. |

No master password, Secret Key, recovery code, vault key, item key, item
title, URL, username, password or card number ever reaches the server.

## Database

SQLite, one file, WAL mode, `foreign_keys` and `secure_delete` on. The schema
lives in `crates/amanfold-server/src/store.rs`:

* **Versioned.** `PRAGMA user_version` records the schema version. On start
  the server upgrades an older file in one transaction (and checks every
  foreign key before committing), and refuses a file written by a newer
  server. Upgrades are append-only: never edit a released one. Version 3
  makes account public keys unique, so no account can copy another's keys
  (and its safety number). Version 4 adds `member_lists`.
* **Strict.** Every table is `STRICT`, ids must be 16-byte UUIDs, hashes
  32 bytes, roles, flags, languages and plans one of their allowed values,
  emails stored normalised. A handler bug fails the write instead of storing
  a malformed row.
* **Relations in the database.** Grants and sent invitations belong to a
  membership (removing a member removes both); every vault has exactly one
  owner membership, matching `vaults.owner_id`, which cannot change.
  Deleting an account or a vault cascades to everything that hangs off it.
* **Indexed.** Each lookup a request or the purge makes uses an index
  (`tests/schema.rs` checks the query plans).
* **SQL injection:** every statement is a fixed string with bound
  parameters; no SQL is built from request data.

## What it enforces

The apps verify everything themselves and assume the server may be hostile
(signed manifests, signed grants, pinned server key). The server's own checks
keep honest devices consistent and stop a buggy or malicious *member* from
corrupting a shared vault:

* **Login**: OPAQUE; unknown emails get fake but stable answers; rate limits
  per email and client address, per email overall (looser) and per address,
  with successful logins refunded so guessing cannot lock the owner out;
  single-use login state that expires in 2 minutes.
* **Sessions**: the bearer token is derived by both sides from the OPAQUE
  session key (`auth::api_token`), so it never travels in the login messages.
  Sessions expire after 30 days unused or 180 days in total; devices can be
  listed and signed out.
* **Sensitive account changes** (new password, new recovery code, deleting
  the account) need a fresh challenge signed with the account's private key.
  A stolen session token alone cannot lock someone out.
* **Commits** are compare-and-swap: a manifest is accepted only if its
  sequence number is exactly one more than the stored one, it is signed by
  the uploader's own account key, every uploaded record is listed in it with
  its exact digest, and afterwards the stored records are exactly what it
  lists (nothing dropped). Otherwise `409 conflict` (sync and retry) or `400`.
* **Roles**: owner, manager, writer, reader. Readers cannot commit (enforced
  by the server only, see SECURITY.md O2). Managers can share with and remove
  writers and readers; only the owner changes roles or deletes the vault.
* **Rotation** after removing a member replaces every record, the manifest
  and the grants in one transaction, and must give a new grant to exactly
  the remaining members with access.
* **Member lists** (see *Signed member lists* below): a new list must follow
  the newest one by the rules the apps check (signed by an owner or manager
  of the previous list, next version, linked by digest), and name exactly
  the members with access once the change is made, with their roles. Once a
  vault has lists, giving someone the key, changing an active member's role
  and rotating each need the next list in the same request.
* **Limits**: 2 MiB per request except commits and rotations (64 MiB);
  40 MiB of records per vault (a rotation re-uploads the whole vault in one
  request, base64 in JSON, so the vault must fit in 64 MiB with room to
  spare); 256 MiB across all vaults an account owns; 500 owned vaults per
  account; 50,000 records per request. See *Traffic and capacity* for
  request budgets.
* Every response has `Cache-Control: no-store`.

## API

JSON over HTTPS. Byte strings are unpadded base64url. Authenticated calls
send `Authorization: Bearer <base64url token>`. Errors are
`{"error": "<kind>", "message": "..."}` with kinds `bad_request`,
`unauthorized`, `verification_failed`, `forbidden`, `not_found`,
`conflict` (with `seq`), `exists`, `rate_limited`, `too_large`, `internal`.

### Sign up

1. `POST /v1/signup/email {email}` → `202`. Mails an 8-digit code (15
   minutes, 5 tries). If the address already has an account, its owner gets
   a notice instead; the answer is the same. When sign-up is invite-only
   (`AMANFOLD_SIGNUP=invite`) and the address has neither an invitation nor
   an account: `403 {error: "forbidden", message: "not_invited"}`; `start`
   and `finish` refuse it the same way. A successful sign-up uses up the
   invitation.
2. App: `createAccount(password)`.
3. `POST /v1/signup/start {email, code, account_id, request}` → `{response}`,
   where `request = registration.request()`.
4. `POST /v1/signup/finish {email, code, upload, bundle, device_name}` →
   `{account_id, session_id, api_token}`, where
   `upload = registration.finish(response)`.

### Sign in on a device

1. `POST /v1/prelogin {email}` → `{prelogin}`.
2. App: `LoginSession(prelogin, password, secretKey)`.
3. `POST /v1/login/start {email, request}` → `{login_id, response}`, where
   `request = session.start()`.
4. App: `out = session.finish(response, pinnedServerKey)`; fails on a wrong
   password or an impostor server before anything is sent.
5. `POST /v1/login/finish {login_id, finalization, device_name}` →
   `{account_id, session_id, bundle}`. The token is `out.apiToken`.
6. App: `account = session.unlock(bundle)`.

### Sessions and account

| Call | |
| --- | --- |
| `GET /v1/sessions` | Signed-in devices. |
| `DELETE /v1/sessions/current` | Sign out. |
| `DELETE /v1/sessions/{id}` | Sign out another device. |
| `GET /v1/account` | `{account_id, email, bundle}`. |
| `POST /v1/account/challenge {purpose}` | `{challenge}` for `change-password`, `rotate-recovery-code` or `delete-account`; sign it with `account.signChallenge(purpose, challenge)`. Valid 5 minutes, once. |
| `POST /v1/account/password/start {request}` | OPAQUE re-registration step 1 → `{response}`. |
| `POST /v1/account/password/finish {upload, bundle, challenge, signature}` | New password. Signs out every other device. Then `account.updateBundle(bundle)`. |
| `PUT /v1/account/recovery-code {bundle, challenge, signature}` | After `account.rotateRecoveryCode()`. Only the recovery copy may change. |
| `POST /v1/account/delete {challenge, signature}` | Deletes the account, its sessions, its memberships and every vault it owns. |

### Forgotten password

Needs the emailed code **and** the recovery kit (24 words + Secret Key).

1. `POST /v1/recovery/email {email}` → `202` (mail only if the account exists). Like sign-up and the waitlist, it answers before looking the address up, so the response time does not reveal whether it is known.
2. `POST /v1/recovery/start {email, code}` → `{account_id, bundle, challenge}`.
3. App: `acct = recoverAccount(bundle, words)`,
   `change = acct.changePassword(newPassword, secretKey)`,
   `signature = acct.signChallenge("recover", challenge)`.
4. `POST /v1/recovery/register {email, code, request}` → `{response}`.
5. `POST /v1/recovery/finish {email, code, upload, bundle, challenge, signature}`
   → `204`. Every device is signed out; sign in with the new password.

### Vaults and sync

| Call | |
| --- | --- |
| `POST /v1/vaults {grant, member_list?}` | Create a vault with the owner's own grant from `account.createVault()`. For a shared vault, also its first member list (`account.signMemberList(vault, [{me, owner}])`). |
| `GET /v1/vaults` | Vaults the caller belongs to, with role, epoch, seq, `needs_rotation`. |
| `GET /v1/vaults/{id}` | Same for one vault, plus the caller's grants for every epoch (oldest first) and `member_list_version`. |
| `GET /v1/vaults/{id}/sync?since=N&members_since=V&paged=true` | One page: `{epoch, seq, manifest, records, more, next, member_list_version}`, plus `member_lists` (lists newer than `V`, oldest first) on the first page. While `more`, ask again with `&after=<next>&at=<seq>`; `409` if the vault changed in between (start over). Without `paged`, everything in one answer (older apps). |
| `POST /v1/vaults/{id}/commit {manifest, records}` | Upload changes. `409 {seq}` if another device wrote first. |
| `POST /v1/vaults/{id}/rotate {manifest, records, grants, member_list?}` | New vault key after removing a member. `member_list` (signed after `rotateKey`, naming the remaining members) is required once the vault has lists. |
| `POST /v1/vaults/{id}/member-lists {member_list}` | Owner or manager: publish the next list, naming exactly the members with access now. Used for a vault's first list (owner, for vaults made before lists) and right after removing someone. |
| `DELETE /v1/vaults/{id}` | Owner only. |

A device's sync loop:

```text
r = GET /sync?since=<seq from last sync, or 0>&members_since=<vault.memberListVersion()>&paged=true
    (then every further page while r.more, collecting the records)
vault.updateMembers(r.member_lists, r.member_list_version, anchors)
if r.manifest: uploads = vault.sync(r.manifest, r.records, trustedWriters)
records = uploads + local edits since
m = vault.signManifest(account)
POST /commit {manifest: m, records}
  200 → vault.commitAccepted(); remember seq
  409 → start again (nothing is lost; the edits are re-signed next round)
```

If `r.epoch` is newer than `vault.epoch()`, fetch `GET /v1/vaults/{id}` and
call `account.acceptRotation(vault, newestGrant, granterKeys, r.manifest,
trustedWriters)` first (after `updateMembers`).

`anchors` are the keys the device already trusts: its own, the granter of
its grant, and contacts whose safety number was compared. `trustedWriters`
is the same list; once a vault has a member list the core ignores it and
uses the list's owner, managers and writers instead.

### Signed member lists

A shared vault's members and roles are in a chain of signed lists
(`amanfold_core::members`, SECURITY.md O11). Apps keep the newest list they
accepted; the server cannot roll it back, drop it, or invent one. When the
members change, the owner's or manager's app signs the next list with
`account.signMemberList(vault, members)`, naming everyone with access
afterwards (the active rows of `GET /members`, plus or minus the change),
sends it with the change, and on success calls
`vault.updateMembers([list], version + 1, [])`:

| Change | Where the list goes |
| --- | --- |
| New shared vault | `POST /v1/vaults` (`member_list`), owner only. |
| Vault made before lists | `POST /member-lists`, by the owner's app on its next sync. |
| Grant to a new member | `PUT /members/{account}/grant` (`member_list`). |
| Role change of an active member | `PUT /members/{account}/role` (`member_list`). |
| Member removed or left | `POST /member-lists` right after, then the rotation. |
| Rotation | `POST /rotate` (`member_list`, signed after `rotateKey`). |

### Sharing

1. `POST /v1/vaults/{id}/invites {email, role}` (owner or manager; role
   `manager`, `writer` or `reader`). An email goes out whether or not the
   address has an account.
2. Invitee: `GET /v1/invites` → each invite carries the inviter's public
   keys; compare safety numbers (`fingerprint(keys)`) in person or on a call.
   `POST /v1/invites/{id}/accept` → pending member.
3. Manager: `GET /v1/vaults/{id}/members` → each member's public keys and
   role. After comparing safety numbers,
   `PUT /v1/vaults/{id}/members/{account}/grant {grant}` with
   `account.grantVault(vault, theirKeys)`, and the vault's next member list
   adding them. The member is now active.
4. Member: `GET /v1/vaults/{id}`, `account.openVault(grant, granterKeys, null)`,
   then sync with the verified writers' keys as `trustedWriters`.

| Call | |
| --- | --- |
| `GET /v1/vaults/{id}/invites` | Open invitations (managers). |
| `DELETE /v1/invites/{id}` | Decline, or cancel. |
| `PUT /v1/vaults/{id}/members/{account}/role {role}` | Owner only. |
| `DELETE /v1/vaults/{id}/members/{account}` | Remove a member (active owner or manager only), or leave. Returns `needs_rotation`; an owner or manager device should then rotate. A removed or demoted manager's open invitations are deleted. |
| `GET /v1/vaults/{id}/members` | Members with roles and public keys. A member who is not active yet sees only the owner, managers and themselves. |

### Beta waitlist (website)

Double opt-in, called by the static site on amanfold.com. These three routes
are the only ones that answer CORS preflights, and only for the origins in
`AMANFOLD_ALLOWED_ORIGINS`. Bodies are limited to 4 KiB.

| Call | |
| --- | --- |
| `POST /v1/waitlist {email, lang?, plan?}` | `202 {}`. `lang` is `en` or `ar`; `plan` is `free`, `premium`, `family` or `teams` (anything else falls back to `en` / `free`). Mails a link to `{site}/[ar/]beta/confirm/#t=<token>` unless the address is already confirmed; the answer is the same either way. No email goes to an address that left the list or has already had 3 confirmation emails in the past year, and all waitlist mail shares a daily budget (1,000) separate from account mail, so the form cannot use up the quota sign-up and recovery codes need. Re-joining sends a new link but keeps the original 7-day expiry. The token sits in the URL fragment, so it never reaches the web server's logs. Rate limited per address and per client. |
| `POST /v1/waitlist/confirm {token}` | Sent when the person presses Confirm on the page, never on page load, so mail scanners cannot confirm. `{}`, or `verification_failed` for an unknown or expired (7 days) link. |
| `POST /v1/waitlist/leave {token}` | `{}`. Deletes the entry and marks the address (by hash) as never to be mailed again. |

`amanfold-server waitlist > waitlist.csv` prints the confirmed sign-ups
(email, language, plan, time) for whoever sends the beta invitations.

### Server info

`GET /v1/server` → `{server_identity, opaque_public_key, format, version,
email_verification, signup, last_backup?}` (`signup`: `"open"` or `"invite"`;
`last_backup`: Unix time of the last good backup or `null`, only with
`AMANFOLD_BACKUP_STATUS` set). Production apps ship the OPAQUE public key pinned; this
endpoint is for checks and for self-hosted servers.

## Running it

For production (TLS, backups, monitoring, DNS) see [DEPLOY.md](DEPLOY.md).

```sh
cargo build -p amanfold-server --release
target/release/amanfold-server keygen > /secure/amanfold-secrets.json
# stderr shows the OPAQUE public key to pin in the apps
AMANFOLD_SECRETS_FILE=/secure/amanfold-secrets.json \
AMANFOLD_DB=/var/lib/amanfold/amanfold.db \
AMANFOLD_SMTP_URL='smtps://user:password@smtp.example.com' \
AMANFOLD_MAIL_FROM='Amanfold <no-reply@amanfold.com>' \
AMANFOLD_TRUST_PROXY=1 \
target/release/amanfold-server serve
```

| Variable | Default | |
| --- | --- | --- |
| `AMANFOLD_LISTEN` | `127.0.0.1:8080` | Listen address. Put a TLS reverse proxy (Caddy, nginx) in front. |
| `AMANFOLD_DB` | `amanfold.db` | SQLite file (WAL mode). Back it up with `sqlite3 .backup`. |
| `AMANFOLD_SECRETS_FILE` | required | From `keygen`. Losing it forces every user to sign in again with a new pinned key; leaking it lets someone impersonate the server (but not read vaults). Keep it in a secret manager, readable only by the service. |
| `AMANFOLD_SMTP_URL`, `AMANFOLD_MAIL_FROM` | | Any SMTP provider; TLS required. |
| `AMANFOLD_TRUST_PROXY` | `0` | `1` only behind a proxy that sets `X-Forwarded-For`; the rightmost address is used. |
| `AMANFOLD_DEV` | `0` | `1` writes emails (with codes) to the log instead of sending. Never in production. |
| `AMANFOLD_NO_EMAIL_VERIFICATION` | `0` | `1` for a private self-hosted server: sign-up and recovery skip the email code (recovery still needs the recovery kit). Anyone who can reach the server can then tell whether an address has an account, so keep it behind a VPN or firewall; the server logs a warning at start. |
| `AMANFOLD_SITE_URL` | `https://amanfold.com` | Website, used in waitlist email links. |
| `AMANFOLD_ALLOWED_ORIGINS` | | Comma-separated origins allowed to call the waitlist from a browser, e.g. `https://amanfold.com,https://www.amanfold.com`. Empty: no CORS. |
| `AMANFOLD_BACKUP_STATUS` | | File the backup job writes the time of each good backup to (Unix seconds). Reported as `last_backup` in `GET /v1/server` so monitoring notices when backups stop. |
| `AMANFOLD_MAX_IN_FLIGHT` | `256` | Requests handled at once. Past this the server answers `503 {"error":"busy"}` with `Retry-After: 2` immediately. |
| `AMANFOLD_DB_READERS` | `4` | Read-only SQLite connections used beside the single writer. |
| `AMANFOLD_THREADS` | CPUs available | Async worker threads. Follows the container's CPU limit by default. |
| `AMANFOLD_BLOCKING_THREADS` | `32` | Threads for database work and checking uploads. |
| `RUST_LOG` | `info` | Logs never contain request bodies, codes (outside dev mode) or tokens. |

## Traffic and capacity

Every request passes three checks before any handler runs
(`src/traffic.rs`):

| Check | Default | Answer when exceeded |
| --- | --- | --- |
| Requests per client address (IPv6: per /64) | 1,200 per minute | `429 rate_limited` |
| Requests per session token (one device) | 600 per minute | `429 rate_limited` |
| Requests in progress at once | 256 | `503 busy`, `Retry-After: 2` |
| Time per request, body upload included | 120 s | `503 timeout`, `Retry-After: 2` |

On top of those: upload volume per account (512 MiB of commits and
rotations per hour), and the per-purpose limits on login, email and
invitations listed above.

How the server stays fast under load:

* **Parallel reads.** SQLite runs in WAL mode with one writer connection
  and `AMANFOLD_DB_READERS` read-only connections. Session checks (every
  authenticated request), sync, vault lists, members and invitations all
  run on readers, so they never wait for a write.
* **Short writes.** A commit or rotation is checked (manifest signature,
  CBOR, record digests) before the write lock is taken; the write itself
  only re-checks that the vault has not moved on (compare-and-swap) and
  stores the rows. A 15 MB import no longer stalls everyone else.
* **Cheap polling.** `sync?since=N` with `N` equal to the current sequence
  number skips the records query.
* **Clean shutdown.** `SIGTERM` (what `docker stop` sends) lets requests in
  progress finish (Compose allows 30 s).

Load test (`tests/load.rs`, in process, 4 CPU cores, 16 accounts with 200
items each, 64 clients at once: 70% vault lists, 25% syncs, 5% saves):

| | Before | After |
| --- | --- | --- |
| Requests per second | about 3,150 | about 6,750 |
| p95 latency | 41 ms | 23–29 ms |
| p95 latency of reads during 15 MB imports | 148 ms | 21–24 ms |

Run it with
`cargo test -p amanfold-server --release --test load -- --ignored --nocapture`.

## Limits of this version

* **One process.** Rate limits, pending logins and challenges live in memory,
  and SQLite allows one writer at a time. Fine for the beta; scaling out
  needs a shared store (Redis) and Postgres.
* **No billing yet.** Plans (Free, Premium $2.99, Family $4.99) are not
  enforced; every account can share.
* **No ownership transfer.** Deleting an account deletes the vaults it owns,
  including shared family vaults.
* **Every sync returns the full signed manifest**, even when nothing
  changed. Records come in pages of 500 or about 2 MiB; apps older than
  paging still get them in one answer.
* **No push notifications**; devices poll `GET /v1/vaults`.
