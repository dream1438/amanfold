# Amanfold security core: design and internal review

Status: **pre-release, not independently audited.** This document describes
what `crates/amanfold-core` and the sync server (`crates/amanfold-server`, see
[SERVER.md](SERVER.md)) do today, what they protect against, what they do
not yet protect against, and the findings of the internal review. An
independent audit is planned before the beta label is removed.

## Goals

1. The server, and anyone who breaches it, learns nothing about vault contents:
   not passwords, not card numbers, not titles, URLs or field names.
2. A stolen server database cannot be brute-forced offline, even for users
   with weak master passwords.
3. A malicious server cannot trick a client into accepting its keys, weaker
   KDF settings, or data moved between items and vaults.
4. Edits made on several devices offline are never silently lost.
5. The design is public. Its strength comes from user secrets, not from
   hiding the code (Kerckhoffs's principle).

## Primitives

| Purpose | Algorithm | Crate |
| --- | --- | --- |
| Server login | OPAQUE (RFC 9807): Ristretto255 OPRF, 3DH with SHA-512, identity KSF (input pre-stretched) | `opaque-ke` |
| Password stretching | Argon2id v1.3, 64 MiB, 3 passes, 4 lanes (floor 64 MiB / 3 passes) | `argon2` (RustCrypto) |
| Key derivation | HKDF-SHA256 | `hkdf`, `sha2` |
| Symmetric encryption | XChaCha20-Poly1305, random 192-bit nonce | `chacha20poly1305` |
| Key agreement | X25519 (low-order points rejected) | `x25519-dalek` |
| Signatures | Ed25519, strict verification | `ed25519-dalek` |
| Recovery code | 256-bit random, BIP-39 English words | `bip39` |
| One-time codes | HOTP/TOTP, RFC 4226 / 6238 | `hmac`, `sha1`, `sha2` |

No custom primitives. `#![forbid(unsafe_code)]` in the crate.

## Key hierarchy

```
master password (NFKC) ── Argon2id(salt) ──┐
                                           ├── HKDF(salt = Secret Key) ─┬─► OPAQUE login key (server login)
128-bit Secret Key ────────────────────────┘                            └─► Account Unlock Key
                                                                                 │ wraps
                                                                                 ▼
recovery code (256-bit) ── HKDF ──► Recovery Key ── wraps ──►  Account keys (X25519 + Ed25519)
                                                                                 │ seal + sign (VaultGrant)
                                                                                 ▼
                                                                         Vault Key (per vault, per epoch)
                                                                                 │ wraps
                                                                                 ▼
                                                                         Item Key (per item)
                                                                                 │ encrypts
                                                                                 ▼
                                                                         padded CBOR item
```

### Associated-data contexts

Every ciphertext is bound to a length-prefixed context string so it cannot be
moved or reinterpreted:

| Ciphertext | Context |
| --- | --- |
| Account keys (password copy) | `account-keys/password` ‖ account id |
| Account keys (recovery copy) | `account-keys/recovery` ‖ account id |
| Vault grant | `sealed` ‖ (`vault-grant` ‖ vault id ‖ epoch) ‖ ephemeral pk ‖ recipient pk |
| Item key | `item-key` ‖ vault id ‖ epoch ‖ item id |
| Item payload | `item-payload` ‖ vault id ‖ item id |

## Login (OPAQUE)

1. Client asks for the account's `PreLogin` (account id, salt, KDF params).
   For unknown usernames the server answers with `auth::fake_prelogin`
   (HMAC of the username under a server secret), so the endpoint does not
   reveal which emails have accounts.
2. Client runs Argon2id once and derives two keys under different HKDF
   labels: the unlock key (stays on device) and the OPAQUE login key.
3. OPAQUE login. The server holds an OPAQUE record from which the login key
   cannot be recovered without an online guess for each try; with the Secret
   Key mixed in, guessing is hopeless even with the record. Unknown accounts
   get an indistinguishable fake response.
4. Both sides get a 64-byte session key. The client checks the server's
   OPAQUE public key against the key pinned in the app.
5. Only then does the server hand out the `AccountBundle`; the client unlocks
   it with the unlock key from step 2 (no second Argon2id run).

A password change or KDF upgrade changes the salt, so the client
re-registers with OPAQUE in the same request that uploads the new bundle.

## Signed vault manifests

After each write, the writing device signs a manifest: vault id, key epoch,
sequence number, and every item id with the SHA-256 digest of its current
record. On sync, a device:

* accepts only manifests signed by members it trusts: for a shared vault
  with a signed member list, its owner, managers and writers (see *Signed
  member lists*); otherwise keys from verified grants;
* refuses a sequence number lower than the last it accepted (rollback);
* refuses any downloaded record that is not the exact version listed;
* refuses if an item listed now, or listed in any manifest it accepted
  before, is missing (withheld or dropped data);
* learns the current key epoch from the signed manifest, so an old grant or
  old epoch is detected;
* checks the manifest's key proof, an HMAC of its body under a key derived
  from the vault key of its epoch, so its signer must hold that key (R14).
  Manifests from app versions before the proof are accepted only until this
  device has seen one with a proof;
* moves to a newer vault key from a grant only together with the current
  manifest: signed by a trusted writer, for exactly that epoch, and proving
  that key. Only grants from an owner or manager of the vault's signed
  member list (for a vault without one, the owner or a verified manager)
  are taken (R11).

* refuses a manifest that lists a version of an item it already has but
  does not come with that record (the server hiding someone else's newer
  edit, which this device would otherwise overwrite).

The server accepts a new manifest only if its sequence number is exactly one
more than the stored one, which serialises concurrent writers. A device
records its own manifest as confirmed only after the server accepted it
(`commit_accepted`), so a refused commit leaves its rollback state untouched.

## Signed member lists

A shared vault's members and roles are a hash chain of signed lists
(`crates/amanfold-core/src/members.rs`), so devices no longer take the
server's word for who belongs to a vault (R11, O11, O17). Each list names
every member with access (public keys and role), the vault's key epoch and
a version, links to the previous list by digest, carries a key proof (HMAC
under the vault key of its epoch) and is signed. A device accepts a list
only if:

* it is the first (version 1) and signed by its one owner, or it follows the
  list before it: next version, matching digest, same vault and owner, key
  epoch the same or one newer;
* its signer is an owner or manager *of the previous list*, and a manager
  only removes members (never the owner) or adds, removes or changes writers
  and readers. Managers cannot add or promote managers;
* when the device has no list yet: the whole chain checks out from the
  first list, one of the lists is signed by someone it already trusts (its
  own account, the member who shared the vault with it, or a contact whose
  safety number it compared), and the lists made under its own vault key
  prove that key. The server, which has no vault key and no member's
  signing key, cannot make up a history.

Once a device has a list it refuses a lower version, a missing list or a
claimed newer one that is not sent. From then on manifests are accepted only
from the list's owner, managers and writers (readers and removed members are
refused whatever the server says), a new vault key only from a grant by an
owner or manager of the list, and only together with a list for that new
epoch that proves the key. The server checks the same rules, and that each
list names exactly the members with access with the roles it holds, so an
honest server's lists match its member table.

Vaults made before lists get their first one from the owner's app on its
next sync, naming everyone who has access at that moment. That one step
trusts the server's member table as before (trust on first use); from then
on changes are signed. Personal vaults have one member and no list.

Left open: a device that has never seen a vault's lists, and whose only
trusted signer in the chain signed before a manager was removed, could be
shown a fork made by that manager together with the server (the "fork"
variant of the freeze in O1). Devices that already saw the removal refuse it.

## App bindings (milestone 3)

Apps never call the core's internals. They use one app-facing API
(`crates/amanfold-ffi`), generated for Swift and Kotlin with UniFFI and
wrapped for JavaScript in `crates/amanfold-wasm`. See [BINDINGS.md](BINDINGS.md).

* **Keys stay in Rust.** Account private keys, vault keys, item keys, the
  unlock key, the OPAQUE login key and protocol state live inside opaque
  objects (`Account`, `LocalVault`, `LoginSession`, `Registration`). No call
  returns them.
* **What crosses the boundary** is server-bound bytes (bundle, grants,
  records, manifests, OPAQUE messages), values for the person (Secret Key and
  recovery words once at sign-up, field values when shown, generated
  passwords), the OPAQUE session key, and the quick-unlock device key.
* **Server data is verified in Rust.** Apps hand over raw bytes; parsing,
  signature checks, rollback checks and merging all happen in the core.
* **Quick unlock** (Face ID, fingerprint) wraps the account keys under a
  random 32-byte device key. The app keeps the device key in the iOS Keychain
  (biometry access control) or Android Keystore (user authentication), and
  the wrapped keys in ordinary storage. The master password is never stored.
  Bound to the account id; a key from another account or device fails.
* **Local cache.** `LocalVault::export_cache` seals the replica (items, item
  keys, record digests, confirmed items, last manifest sequence number) under
  the vault key with its own context. Restoring it keeps rollback protection
  across app restarts, which an unencrypted record cache would not.
* **Key rotation by another member** (`Account::accept_rotation`) keeps the
  local items and rollback state, and replaces every local item key, so an
  edit made before the new records arrive is not readable with keys a
  removed member kept.
* **Clock.** The wrapper reads the device clock and feeds every remote item's
  timestamp into the hybrid logical clock after each sync (closes O5).
* **One-shot protocol objects** report `WrongStep` when used out of order and
  stay usable for the correct next step.
* **Test server** halves of the protocols are behind the `test-server`
  feature, off by default; CI checks the shipping web build does not contain
  them.
* **Browser.** Randomness comes from `crypto.getRandomValues`, time from
  `Date.now`. The extension must run the core in its service worker, never in
  a content script.

## Browser extension and autofill (milestone 5)

The extension is described in [extension/README.md](../extension/README.md).
Security-relevant design:

* **Where keys live.** The core runs in the extension's background service
  worker only. Content scripts (which share a process with web pages) never
  hold vault data; they receive values for one fill the person started, in
  one frame, and nothing else. Messages are accepted from extension pages
  (checked by the sender URL the browser sets) and, from content scripts,
  only "a login form was submitted". No `externally_connectable`.
* **Site matching is in the core** (`amanfold_core::site`), so every app uses
  the same rules: registrable domain from the Public Suffix List (ICANN and
  private sections), ASCII/punycode comparison, no match from an HTTPS login
  to an HTTP page, same host and port only for IP addresses, `localhost` and
  unknown suffixes, and only `http`/`https` pages. `LocalVault::logins_for_url`
  is the only list autofill may offer.
* **Look-alike warning.** `LocalVault::lookalike_sites` flags pages whose
  name folds to a saved site's name under common homoglyphs (Cyrillic, Greek,
  digits, `rn`→`m`), is one edit away, uses another suffix, or adds words
  with hyphens. Such pages never match anyway; the warning also blocks
  filling a login there by hand.
* **Frames.** A login fills a frame only if the frame and every ancestor up
  to the top page match the login. Cards fill frames on the top page's site;
  a frame from another site needs a confirmation naming its host, and must
  itself be a child of same-site frames.
* **No automatic fill.** Values are sent only after the popup button or the
  keyboard shortcut. Fields must be rendered, opaque enough (product of
  ancestor opacities ≥ 0.2), at least 4×4 px, on screen and hit-testable at
  three points (not covered). Inside frames, Chrome's IntersectionObserver v2
  `isVisible` must also be true.
* **Navigation races.** Values go to the exact frame document (`documentId`
  in Chrome; `frameId` in Firefox) and the content script re-checks its
  origin before filling.
* **Service worker lifetime.** Browsers stop idle service workers. The
  extension enables quick unlock at unlock time and keeps the device key in
  `chrome.storage.session` (memory only, trusted contexts only), so the vault
  can reopen without the password; locking, auto-lock and quitting the
  browser delete it. This is the same trust as keeping the vault open. It is
  done only where the browser confirms content scripts can't read session
  storage: Chrome-based browsers once `setAccessLevel(TRUSTED_CONTEXTS)`
  succeeds, and Firefox, which never exposes it. Safari can't confirm it, so
  there the keys stay in the background page's memory and the master password
  is asked again whenever Safari unloads it.
* **Server key pinning** is trust-on-first-use from `GET /v1/server` at
  sign-up or first sign-in, then enforced on every login. Production builds
  must ship the production key pinned (`PINNED` in `session.ts`); see E6.

* **Shared vaults.** A vault key from someone else is opened only if the
  grant was signed by public keys whose safety number the person compared
  (on accepting an invitation, or with "Numbers match" on the member list);
  the extension never takes the server's word for who a member is. Sync
  accepts a shared vault's manifest only when it is signed by this account
  or one of those people. Before accepting, the extension re-reads the keys
  from the server and checks they still give the safety number the person
  saw. Removing a member rotates the vault key at once; every remaining
  member must have been verified on this device to receive the new key.

### Internal review findings (milestone 5, browser extension, 2026-11-28)

Fixed while building:

* Edits, sync and locking could interleave; every request now runs through
  one queue, so a lock can never free the vault in the middle of a sync and a
  sync can never drop an edit made during it.
* Guessed card fields ("security code") on two-step verification pages were
  taken for card CVV fields; guessed card roles now count only in a form
  that has a card number.

Open (extension):

| # | Issue | Severity | Plan |
| --- | --- | --- | --- |
| E1 | **Firefox and Safari have no IntersectionObserver v2**, so a frame made transparent or covered by the page around it is not detected there (the in-frame checks still run). Firefox is tested in CI; Safari is built in CI but not yet driven by a test. | Medium | Try Safari by hand; watch for IntersectionObserver v2 in Firefox and Safari. |
| ~~E2~~ | **Fixed 2026-11-30 (R18).** Clipboard was cleared after 30 s only while the popup stayed open. The background now empties it 30 s after a copy (Chrome: offscreen document; before Chrome 120 alarms round up to a minute), whatever it holds by then, since comparing would need the permission to read everything copied. | Low | |
| E3 | **Secret Key and session token on disk** in the extension's IndexedDB (was `storage.local` until R2), like other managers keep their device secrets. Malware with access to the browser profile can copy them, but still needs the master password. | Low | OS keychain via native messaging (desktop app). |
| E4 | **Shared vaults trust whoever's safety number was compared on this device.** Contacts are kept per browser (in the extension's IndexedDB); a person who signs in on a new browser compares numbers again before shared vaults open there. Any verified contact may sign changes to any shared vault they are a member of; the server enforces roles (readers can't commit), the app does not yet check a signer's role. | Low | Sync verified contacts inside the personal vault; check signer roles from a signed member list. |
| E5 | **Field detection is heuristic** beyond `autocomplete` attributes; a miss means no fill, never a fill elsewhere. | Low | Grow the detection test page from real sites. |
| E6 | **Server key pinned on first use** until a production server exists. | Medium | Pin the production key in release builds. |

## Mobile apps (milestone 6)

The apps are described in [android/README.md](../android/README.md) and
[ios/README.md](../ios/README.md). Both keep every key inside the Rust core
and follow the browser extension's rules; what differs:

* **Account file at rest.** What the phone remembers (encrypted bundle,
  Secret Key, session token, encrypted cache, pending records) is one file,
  sealed with AES-256-GCM under a key that never leaves the phone: an
  Android Keystore key (hardware-backed where available), or a Keychain item
  `AfterFirstUnlockThisDeviceOnly` on iOS. Both are excluded from backups
  (`allowBackup=false` plus data-extraction rules on Android; this-device-only
  Keychain classes and `kSecAttrSynchronizable = false` on iOS).
* **Biometric unlock** wraps the account keys under a random device key
  (`enable_quick_unlock`). On Android that key is encrypted by a Keystore key
  that needs a strong biometric for every use (`BiometricPrompt` with a
  `CryptoObject`) and is invalidated when a fingerprint or face is added. On
  iOS it is a Keychain item with `.biometryCurrentSet`, gone when biometrics
  change or the passcode is removed. A changed or failed key turns biometric
  unlock off and asks for the master password.
* **Screens.** Android sets `FLAG_SECURE` (no screenshots or app-switcher
  preview); iOS covers the window whenever the app is not active. Copied
  values are marked sensitive and cleared after 60 seconds; on iOS they stay
  on this device (no Universal Clipboard).
* **Android autofill.** The service never puts a value in a fill response
  before the person unlocks and picks a login in Amanfold's own screen
  (dataset authentication). Web pages are matched with
  `logins_for_url` only when the requesting app is a browser on a fixed list
  and the field is in the focused document of the top page; a login frame
  from another site gets nothing, and a card frame from another site needs a
  confirmation naming its host. For apps, the identity is the package name
  **plus the SHA-256 of its signing certificate**
  (`androidapp://pkg?cert=…`, `android_app_url`), so a look-alike app with
  the same package name but another signer never matches. Apps never get web
  logins automatically, whatever domain they claim. Filling another login
  needs a search and a confirmation, and can be remembered for that app.
* **iOS AutoFill.** iOS gives the extension the page's domain (from Safari,
  or an app's verified associated domains), and the extension offers only
  `logins_for_url` for it, with the look-alike, punycode and http warnings.
  The QuickType bar's credential identity store is left empty, so site names
  and usernames never sit outside the encrypted vault.

### Internal review findings (milestone 6, mobile apps, 2026-11-28)

Checked while building:

* Logins not matched to the app or page are never in the first list; filling
  one needs a search and a confirmation naming the target.
* A password captured by Android's "save" prompt is not put in the pending
  intent; it stays in the service's memory under a random token, is taken
  once, and is dropped after ten minutes.

Open (mobile):

| # | Issue | Severity | Plan |
| --- | --- | --- | --- |
| A1 | **Not yet run on real phones.** Both apps compile and their logic is tested against a real server in CI, but autofill, biometrics and the Keystore/Keychain need devices. | High | Device testing before the beta goes out (TestFlight, Play internal testing). |
| A2 | **Trusted browser list on Android is by package name.** A sideloaded app reusing a browser's package name would be trusted to report page addresses. | Medium | Pin the signing certificates of the listed browsers. |
| A3 | **Browsers that report no scheme** are assumed to show `https` pages. | Low | Use the scheme where the browser reports it (already done); review per browser. |
| A4 | **Cards on iOS** cannot be offered through AutoFill (the platform supports passwords and passkeys only); people copy them in the app. | — | Revisit with new iOS APIs. |
| A5 | **Argon2id on phones.** Unlocking with the master password runs Argon2id with the account's settings (64 MiB by default). The iOS AutoFill extension has a tight memory limit. A hostile server could send heavy settings from pre-login to make unlock fail or run for minutes on a phone (R15). The core now accepts at most 256 MiB, 12 passes and 8 lanes (PR #12); 256 MiB is still more than the AutoFill extension can safely use. Face ID / fingerprint unlock avoids Argon2id. | Medium | Measure on older phones and consider a lower ceiling for the extension. |
| A6 | **Release builds are not minified** (R8 off) so the JNA/UniFFI classes stay intact. | Low | Add keep rules and turn R8 on. |
| A7 | **Server key pinned on first use**, as in E6. | Medium | Ship the production key pinned. |
| A8 | **Sharing in the apps.** Both apps now open family and team vaults with the extension's rules: a vault key is accepted only from this account or someone whose safety number was compared on this device, changes only from verified writers, readers cannot edit, and removing a member rotates the key for the verified rest. As in the extension, a removed member keeps whatever they could already read, and anything synced before rotation finishes. | Medium | Re-keying redesign (owed, see sharing decision). Tell people to change important passwords after removing someone; the apps say so. |

## Import and export

Code: `crates/amanfold-core/src/transfer`, the same for every app. Files are
read on the device and never uploaded.

**Import.** An import file is untrusted input, often made by someone else's
software.

* At most 40 MB per file and 20,000 items. Archives (`.1pux`, Dashlane and
  Proton zips) have their own limits on unpacked size, and an entry that lies
  about its size is refused, so a small file cannot fill the memory.
* Nothing is run, fetched or followed. Names of fields come from a fixed
  list; anything else becomes a labelled custom field, so a file cannot plant
  the hidden item that names a shared vault.
* Fields the other app marked as hidden stay hidden.
* Importing stops before the vault reaches the server's 40 MiB limit, past
  which no later edit could be synced. What did not fit is counted and shown.
* The same file twice adds nothing. An item with the same site and username
  but a different password is added beside the old one, never over it.
* Items go to the personal vault unless the person picks a shared one.
* What does not come across (passkeys, attachments, trashed items, password
  history) is listed by name before anything is added, except history.

**Export.** The master password is asked again, so an unlocked device left
alone cannot be emptied. Shared vaults are included only when asked for.

* *Encrypted backup:* XChaCha20-Poly1305 under a key from Argon2id (64 MiB, 3
  passes) over a password of at least 10 characters. The header is
  authenticated. It does not involve the Secret Key, so that it opens even
  after losing the account; its strength is that of the backup password.
  The limits on Argon2id settings apply when reading one, so a crafted file
  cannot ask for unbounded memory.
* *JSON and CSV* are readable by anyone, as the importing app needs. The apps
  say so before and after. CSV is written exactly: cells starting with
  `=`, `+`, `-` or `@` are not prefixed as in S18, because that would change
  passwords. Opening an export in a spreadsheet is the person's own data, but
  a login saved from a hostile site could hold a formula.

| # | Issue | Severity | Plan |
| --- | --- | --- | --- |
| I1 | **Formats were written from documentation and knowledge of each app**, with made-up sample files, not from real exports of every app. An unknown column becomes a custom field rather than being lost. | Medium | Try real exports of each app before announcing support; add each as a fixture. |
| I2 | **The exported file of the old app stays on the disk** until the person deletes it. The apps say so after an import but cannot delete it. | Medium | |
| I3 | **Copies in memory.** File contents and passwords pass through JavaScript, Kotlin or Swift, which cannot wipe them (O4). | Low | |
| I4 | **Android stays unlocked up to two minutes while the system's file picker is open**, even with "lock immediately", or importing would be impossible. Only for a picker the app opened. | Low | |

## What the server stores

* `AccountBundle`: account id, KDF parameters, salt, public keys, two wrapped
  copies of the account private keys.
* `VaultGrant` per member per vault epoch: sealed vault key and signature.
* OPAQUE record per account, and its own OPAQUE server keys (in an HSM or secret manager).
* `SignedManifest` per vault (latest only).
* `EncryptedRecord` per item: vault id, item id, key epoch, wrapped item key,
  payload padded to a size bucket (512 B, 1 KiB, ... 64 KiB, then 64 KiB steps).
* Email address, hashes of session tokens and of emailed codes, vault
  memberships and roles, open invitations. Full table list in [SERVER.md](SERVER.md).

What the server can still learn (metadata): which emails have accounts, how
many items each vault has and their padded sizes, when devices sync, and who
shares vaults with whom.

## Sync server (milestone 4)

`crates/amanfold-server` (Rust, axum, SQLite) is built on this core. Its
checks are a second line of defence; clients never rely on them.

* **Login.** OPAQUE server half with fake answers for unknown emails; rate
  limits per email and client address (10 unfinished attempts per 15
  minutes), per email from everywhere (50), and per address. A successful
  login gives its attempts back, so guessing from one place cannot lock the
  owner out (R17). The API token is
  derived from the OPAQUE session key on both sides (`auth::api_token`) and
  only its hash is stored.
* **Proof of key possession.** Changing the password, replacing the recovery
  code, deleting the account and forgotten-password recovery need a fresh
  server challenge signed with the account's Ed25519 key
  (`auth::sign_challenge`, bound to account id and purpose). A stolen session
  token, or access to the email inbox, is not enough.
* **Email codes** for sign-up and recovery: 8 digits, 15 minutes, 5 tries,
  stored hashed. Sign-up and recovery give the same answer whether or not the
  address has an account.
* **Writes** are compare-and-swap on the manifest sequence number; manifests
  must be signed by the uploader; uploads must match the manifest; nothing
  may be dropped. Readers cannot write. Rotation must re-grant exactly the
  remaining members.

## Threats and how they are handled

| Threat | Handling | Test |
| --- | --- | --- |
| Server breach, offline guessing | Secret Key adds 128 bits the server never sees | `kdf::derivation_depends_on_every_input` |
| Server sends weak KDF params (downgrade) | Floor enforced client-side before derivation | `account::server_downgrade_of_kdf_params_is_refused` |
| Server sends huge KDF params (DoS on phones) | Ceiling: 256 MiB, 12 passes, 8 lanes (was 1 GiB, see R15) | `kdf::param_floor_and_ceiling` |
| Server swaps a user's public key | Unlock checks keys match the bundle; sharing needs a verified fingerprint and a signed grant | `account::swapped_public_key_detected`, `vault::forged_grant_rejected` |
| Server injects its own vault key | Grants are signed by a granter key the client already trusts | `vault::forged_grant_rejected` |
| Server moves ciphertext between items, vaults, slots | Context binding (above) | `sync::server_cannot_move_or_swap_records`, `account::bundles_cannot_be_mixed` |
| Bit flips or truncation | AEAD; every single-bit flip tested | `aead::every_bit_flip_is_detected`, `mutated_records_never_decrypt` |
| Malformed or hostile bytes | Errors, never panics (property test over random input) | `hostile_server_bytes_never_panic` |
| Size leaks item type | Payload padding to buckets | `sync::padding_hides_size` |
| Plaintext on the wire | Checked for titles, usernames, field names | `sync::no_plaintext_on_the_wire` |
| Removed family member keeps reading | Rotation gives every item a fresh item key under a new vault key epoch | `vault::rotation_re_keys_everything` |
| Concurrent offline edits lost | Per-field HLC merge; losers kept in history; merge is commutative, associative, idempotent | `item::merge_is_commutative_associative_idempotent` |
| Same password typed on another keyboard fails | NFKC normalisation (Arabic presentation forms, full-width Latin, combining marks) | `kdf::nfkc_makes_equivalent_passwords_equal` |
| Secrets in logs or crash reports | `Debug` redacted on every secret type; zeroized on drop | `secret::debug_is_redacted` |
| Typos in Secret Key or recovery code | Checksums on both | `kdf::secret_key_round_trip_and_typos`, `account::recovery_code_typo_rejected` |
| Stolen server database used to guess passwords | OPAQUE record needs an online guess per try; input includes the Secret Key | `auth::wrong_key_fails`, `opaque_signup_login_unlock_and_password_change` |
| Impostor server or stolen record replayed elsewhere | Record bound to account id and server identity; server key pinned in apps | `auth::record_is_bound_to_account_and_server`, `auth::pinning_detects_key_change` |
| Login endpoint reveals which emails are registered | Fake OPAQUE response and fake pre-login parameters for unknown accounts | `auth::unknown_account_gets_a_response_but_cannot_log_in`, `auth::fake_prelogin_is_stable_and_distinct` |
| Server serves an old item version | Manifest digest check | `manifest::old_record_version_is_rejected` |
| Server withholds or drops items | Manifest lists all items; previously confirmed items must stay | `manifest::withheld_item_is_detected`, `manifest::server_cannot_drop_a_confirmed_item` |
| Server replays an old manifest | Sequence number never goes back | `manifest::old_manifest_is_rejected_after_newer_one` |
| Server forges or edits a manifest | Ed25519 signature from a trusted member | `manifest::untrusted_or_tampered_manifest_rejected` |
| Device stolen, quick-unlock data copied | Device key in hardware-backed keychain; wrapped keys useless without it; bound to account | `account::device_quick_unlock` |
| Local cache edited or rolled back on disk | Sealed under the vault key with a vault/epoch context | `vault::cache_round_trip_keeps_rollback_state` |
| App restart forgets the last manifest seen | Sequence number and confirmed items kept in the sealed cache | `vault::cache_round_trip_keeps_rollback_state`, binding tests |
| Hostile member reuses an item id with another kind | Merge refused; local item and digests untouched | `vault::failed_merge_keeps_the_local_item` |
| Old item keys reused after someone else rotates | `rekey` replaces every local item key | `vault::rekey_after_someone_else_rotates` |
| App uses a protocol object out of order | `WrongStep` error, state kept | `amanfold-ffi` `tests/api.rs` |
| Same checks on every platform | End-to-end tests through the generated Python, Kotlin and Swift bindings and the wasm build | `crates/amanfold-ffi/tests/bindings/*`, `crates/amanfold-wasm/tests/flow.cjs` |
| Server hides a newer version of an item the device already has | Listed digest must match the last confirmed version or come with the record | `manifest::hidden_newer_version_of_a_known_item_is_detected` |
| Device stuck after another device wrote first | Own manifest confirmed only after the server accepts it | `manifest::refused_commit_leaves_rollback_state_alone`, server `concurrent_writers_conflict_then_both_edits_survive` |
| Stolen session token used to change the password or delete the account | Signed challenge with the account key required | server `password_change_needs_the_account_key_and_signs_out_other_devices` |
| Email inbox taken over, password reset attempted | Recovery needs the emailed code and a signature from the key unlocked with the 24 words | server `forgotten_password_recovery_with_email_code_and_recovery_words` |
| Online password guessing | 10 failed login attempts per email per address and 50 per email overall per 15 minutes, plus per-address limits | server `login_attempts_are_rate_limited_per_email` |
| Locking the owner out by guessing their password | Successful logins are refunded; the tight limit is per email and address | server `guessing_from_one_place_does_not_lock_the_owner_out` |
| Removed member plants a far-future vault key | New key taken only with a trusted, key-proving manifest for that epoch, from an owner or manager's grant | core `vault::a_planted_future_key_is_not_taken_without_a_trusted_manifest` |
| Signer without the vault key (removed member) writes a manifest | Key proof (HMAC under the epoch's vault key) | core `vault::manifests_must_prove_the_vault_key_once_proofs_are_seen` |
| Guessing an emailed code | 5 tries, then the code is void | server `signup_needs_the_emailed_code_and_hides_existing_accounts` |
| Member drops items, uploads records that do not match, or writes as a reader | Server checks against the signed manifest and roles; clients check again | server `server_rejects_inconsistent_or_unauthorised_uploads`, `family_sharing_roles_removal_and_rotation` |
| Removed member keeps access | Access ends at the server at once; rotation must re-grant only remaining members | server `family_sharing_roles_removal_and_rotation` |
| Import file made to crash, fill the memory or plant control items | Size, count and unpacking limits; fixed field names; random damage in property tests | `transfer` tests `damaged_or_lying_archives_are_refused`, `files_cannot_carry_control_items` |
| Backup file edited or its password guessed | Authenticated encryption; Argon2id; password asked twice | `transfer::encrypted_backup_round_trip` |
| Accidental change to derivation | Known-answer test, cross-checked against an independent Python implementation (argon2-cffi + cryptography) | `kdf::derivation_known_answer` |

## Whole-codebase security review (2026-11-28)

An internal review of the whole codebase (core, bindings, server, extension,
and the open deployment and website pull requests), done independently of the
milestone reviews below, with a threat model of a malicious server, a
malicious or removed vault member, a hostile web page or compromised page
renderer, and a stolen database. Tools: `cargo audit`, `cargo deny`,
`npm audit`, semgrep, clippy, property-based fuzzing of decoders, and a
proof-of-concept test for every confirmed issue.

Fixed in this change:

| # | Issue | Severity | Fix |
| --- | --- | --- | --- |
| R1 | **Extension auto-lock never fired** for 5 minutes or more: the 5-minute sync alarm, toolbar badge refreshes, tab events and page submit events all counted as activity. | High | Only requests the person makes (popup, shortcut) count. Regression test `test/unit/autolock.test.ts`. |
| R2 | **Extension secrets in `storage.local`**, which content scripts (so a compromised page renderer) can read and write: Secret Key, bundle, API token, cache, server URL, auto-lock setting. | Medium | Moved to the extension origin's IndexedDB; existing data migrates once. |
| R3 | **Forged save and update prompts**: page scripts could fire synthetic submits, swap the capture while the popup was open, and a same-site subdomain could offer to overwrite the parent site's password. | Low-Medium | Only trusted (person-made) events are captured; the popup's save names the capture it showed; updates only for an exact host match. |
| R4 | **Recovery kit shown after lock.** | Low | Cleared on lock; returned only while unlocked. |
| R5 | **Sign-up code guesses were never counted** on `/v1/signup/finish` (the counter ran inside a transaction that rolled back). | Medium | Checked and counted before the transaction. |
| R6 | **Rate-limiter lock-out**: 200k distinct addresses (one IPv6 /64) filled the map and every new client got 429 for up to a day. | Medium | IPv6 counted per /64; windows expire by their own rule; a full map forgets unblocked keys instead of refusing everyone. |
| R7 | **Challenge map exhaustion**: one account could fill the shared challenge map and block password change, recovery and deletion for everyone. | Medium-Low | At most 5 outstanding challenges per account. |
| R8 | **A manager could overwrite the owner's grant** for the current epoch. | Low | Existing grants are never replaced (an identical resend is accepted). |
| R9 | **Email display-name smuggling**: `"victim@corp.com"<me@evil.com>` was stored as one address and delivered to another. | Low-Medium | Plain addr-spec only. |
| R15 | **KDF ceiling (1 GiB, 32 passes, 16 lanes) too high for phones and the browser**; an unauthenticated pre-login answer could force it and abort the app on allocation. | Low | Ceiling lowered to 256 MiB, 12 passes, 8 lanes. |
| R10 | **Manifest sequence and epoch overflow** from a hostile server plus member: panic in debug, permanently stuck in release. | Low | Last values refused. |

Fixed 2026-11-30 (second pass, approved by eslam):

| # | Issue | Severity | Plan |
| --- | --- | --- | --- |
| R11 | **Rotation trust.** `rekey`/`accept_rotation` accepted any higher epoch from any member's signature, so a member, with a misbehaving server, could pre-plant a far-future key and keep reading after removal. | Medium (shared vaults) | Fixed: a new key is taken only with the vault's current manifest, signed by a trusted writer, for exactly that epoch and with a key proof made with that key; apps try only grants from themselves or an owner or verified manager. ~~Still open: trusted writers and their roles came from the server's member list.~~ **Closed** by signed member lists (see *Signed member lists*): writers and managers come from a signed chain the server cannot change, so a removed member is refused on every device that has seen the removal, even with a colluding server and while still a verified contact. |
| ~~R12~~ | **Fixed 2026-11-29 (S1).** Future timestamps pin fields: merge trusts remote HLC timestamps, so a member (or a badly wrong clock) can make a field or the trash flag win forever, even after removal. | Medium (shared vaults) | Reject or clamp remote timestamps beyond the drift limit when merging; local edits always order after the stored version. |
| ~~R13~~ | **Fixed 2026-11-29 (S2).** One bad record blocks sync for every member (for example an item id reused with another kind). | Medium (availability) | Validate all records before applying; quarantine unmergeable records instead of failing the sync. |
| R14 | **Manifests did not prove the signer holds the current vault key.** | Low | Fixed: each manifest carries an HMAC-SHA256 of its body under a key derived (HKDF) from the vault key, vault id and epoch; devices check it and, once they have seen one, refuse manifests without it. |
| R16 | **Phishing check missed brand-in-subdomain** (`paypal.com.evil.io`). | Low | Fixed: the look-alike check (all apps share it from the core) also flags the whole saved site anywhere in another site's subdomains (`paypal.com.evil.io`, `www-paypal-com.evil.io`, with homoglyphs folded) and a brand of five or more letters as a subdomain label or hyphenated word in one (`paypal.evil.io`, `paypal-login.evil.io`). A look-alike page already refuses "fill anyway" outright. |
| R17 | **Server load and targeted lock-out.** One database lock held while parsing large commits; `sync` from zero builds the whole vault in memory; no per-account storage quota. Anyone could lock an account out by failing logins for its email. | Low | Fixed: parsing before the lock and storage quotas (PR #18); login limits are now per email and client address (10 per 15 minutes), with a looser per-email cap from everywhere (50), and a successful login refunds its attempts. ~~Still open: paging `sync`.~~ **Fixed:** `sync` comes in pages of 500 records or about 2 MiB (`paged=true`, with a cursor and the first page's `seq`, `409` if the vault changes in between); every app pages. Unpaged answers remain for apps from before paging, bounded by the 40 MiB vault limit. |
| R18 | **Copied secrets were rarely cleared** (only if the popup stayed open 30 s). Card frame confirmation was bound only to the frame id. | Low | Fixed: the background empties the clipboard 30 s after a copy (Chrome: offscreen document); a yes for a card frame is bound to that frame's document id (or, without one, the frame id and exact address), so it does not carry over when the frame navigates. |

## Security and data-leak review (2026-11-29)

A second internal review, by three independent reviewers (sync server API;
extension and website; Android and iOS apps), looking for new problems
beyond R1-R18, with extra attention to data leaks, scraping and data
copying, SQL injection, and risks from AI agents that drive a browser or
computer. Nothing Critical or High was found.

Checked and clean: every SQL query uses bound parameters (no SQL is built
from strings); vault isolation and role checks on every handler; session
tokens (hashed, expiring); email-code brute force limits; logs and error
bodies carry no secrets; extension message passing, frame checks and CSP;
website XSS (DOM built with `textContent` only), CSP and headers; mobile
backups, `FLAG_SECURE`, Keystore/Keychain biometric binding, exported
components, TLS-only transport. Amanfold has no AI features of its own, so
there is no prompt or model to inject into; the AI risks are agents acting
for the person (S3) and crawlers copying the website (S16).

Fixed in this change:

| # | Issue | Severity | Fix |
| --- | --- | --- | --- |
| S1 | R12: a member could pin a field or the trash flag with a far-future timestamp. | Medium | Remote items are clamped to now + 24 h before merging (`Item::clamp_future`), and the clamped copy is re-uploaded. |
| S2 | R13: one unreadable or unmergeable record failed sync for every member. | Medium | Such records are quarantined (`Vault::quarantined`, `quarantinedCount()` in the bindings); the rest syncs, the local copy stays, and rotation drops them. |
| S3 | **The extension's keyboard shortcut filled with no on-screen step**, so an AI agent told by a page to "press Ctrl+Shift+L" could fill a site-level match, including the one-time code. | Medium | Shortcut only for exact-host logins and never fills the one-time code. |
| S4 | **A pending (not yet verified) manager could remove members.** | Medium | Removing others needs an active owner or manager; leaving is always allowed. |
| S5 | **Invitations outlived the manager who sent them**, letting a removed manager's second account join. | Medium | Their invitations are deleted on removal or demotion, and accepting re-checks the inviter. |
| S6 | **Pending members could read the whole roster** (every email and key). | Medium | Before verification a member sees only the owner, managers and themselves. |
| S7 | **Rate-limiter flood could reset per-email login limits** (the full map was cleared). | Low-Medium | Blocked per-email and per-account counters are kept; address keys are dropped first. |
| S8 | **Pending-login table could be filled** so every login got 429. | Low-Medium | When full, the oldest pending login is dropped instead. |
| S9 | **Extension re-imported `storage.local` on every start**, so a compromised renderer could plant another server or account (for example after sign-out). | Low-Medium | Migration runs once ever (flag in IndexedDB); a stored server URL must pass `checkServerUrl`. |
| S10 | **Android save prompt could overwrite the parent site's password** from any subdomain (R3 was fixed only in the extension). Card saves were silently dropped. | Medium | Updates only exact-host logins in writable vaults; card save fixed. |
| S11 | **Android keyboard could learn recovery words, Secret Key, TOTP seeds and notes.** | Medium | Password keyboard for every secret, autocorrect off on notes (iOS too). |
| S12 | **Android kept the master password, recovery data and the item being edited in saved-instance state** (outside the vault, past auto-lock). | Medium | Plain `remember` for secrets; password cleared on failure. |
| S13 | **Android clipboard kept secrets after lock or process death**; one-time codes were not marked sensitive; the timer wiped later copies. | Low-Medium | Cleared on lock too, only if still ours; every copy sensitive. |
| S14 | **Server text shown verbatim in the Android app** (a hostile server could display instructions). Recovery-kit WebView kept in memory. | Low | Only status and a short code are shown; WebView destroyed after printing. |
| S15 | **iOS**: "fill anyway" offered on look-alike pages; TOTP seed in a plain field; secrets visible in screen recordings and mirroring. | Low | Search hidden on look-alikes or unknown sites; seed hidden; app covered while the screen is captured. |
| S16 | **Website**: error pages served without the site CSP (Caddy); no rules against AI training crawlers. | Low | CSP on error pages; `robots.txt` disallows training-only crawlers (search and answer engines still allowed). |
| S17 | **Waitlist and mail abuse**: the global waitlist budget was spent by requests that sent nothing; invitations had no per-recipient limit; the waitlist shared the sign-up per-address budget. | Low | Budget counted only for mail sent; per-recipient invite limit; separate `waitlist-ip` key. |
| S18 | **CSV formula injection** in the waitlist export (`=cmd|...@x.com`). | Low | Cells starting with `= + - @` and similar are prefixed with `'`. |
| S19 | **Log mailer chosen automatically** when email verification was off, writing codes and links to the log. Expired codes, invitations and sessions (with emails) were kept forever. | Low | Log mailer only with `AMANFOLD_DEV=1`; hourly purge of expired rows (the purge itself landed in PR #16). |
| S20 | RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend). | Low (not reachable) | Only compiled in with nightly; builds refuse nightly (PR #17). |

Fixed later (2026-11-30):

| # | Issue | Severity | Fix |
| --- | --- | --- | --- |
| S21 | **Email enumeration by timing**: sign-up, recovery and waitlist wrote to the database (fsync) on one branch only. | Medium | They answer `202` first and do the database work and mailing afterwards (`AppState::after_response`), so the response time no longer depends on whether the address is known. |
| S22 | **Visibility checks could be bypassed** (`filter`/`clip-path`/mask, labels laid over a field), and every target frame got all login or card values. | Low | `filter: opacity()`, strong blur, `clip-path` and masks count as hidden; a field's own label may cover at most half of it; each frame gets only the values for the fields it reported (a number-only payment frame never sees the security code). `pointer-events: none` overlays are caught by the browser's paint-based check in frames (Chrome); the top page is the login's own site, where a script could read a filled field anyway. |
| S23 | **Passwords captured on any trusted button click and kept 5 minutes even while locked**; popup tab mode shipped in release builds. | Low | Clicks capture only on a form's submit button, or a form-less button that says it signs in; nothing is captured while locked and locking drops pending prompts; `?tab=`/`?tabUrl=` only in `--test` builds, which cannot be zipped. |
| S24 | **No proof of key ownership at sign-up; public keys not unique**, so an account could copy another's keys and show the same safety number. Vault ids answer 409 on create. | Low | Public keys are unique across accounts (schema v3 index), so a copy is refused. Not changed: vault ids are random 122-bit UUIDs, so the 409 only tells someone who already knows an id that it exists; a signed sign-up needs every client to change and is left for the next protocol version. |
| S25 | **Self-hosted mode without email verification** reveals whether an email has an account. | Low | By design (no code means the server must say when an address is taken). The server now logs a warning at start, and SERVER.md says to keep such a server private. |

## Internal review findings (milestone 4, sync server, 2026-11-27)

Found by running the real apps' API against the real server:

1. **Server could hide a newer edit (fixed in the core).** `sync_verified`
   only checked that every listed item existed locally. A server could list
   another device's newer version but not send it; the device kept its old
   copy and its next upload silently replaced the other device's edit. Now
   a listed digest must match the last confirmed version, the device's own
   version, or a record sent with it. Regression test added.
2. **Device stuck after a save conflict (fixed in the core).**
   `sign_manifest` marked the device's own items as confirmed and advanced
   the sequence number before the server accepted them. After a `409` (two
   devices saving at once, which is normal), the honest server's manifest
   looked like dropped data and the device refused every later sync. Signing
   no longer changes rollback state; apps call `commit_accepted` after a
   successful upload. New API: `LocalVault.commitAccepted()`.
3. **Account takeover with a session token.** A password change through the
   server needed only a session; it now also needs a signed challenge.
4. **Recovery needed a way to prove the recovery kit** without the old
   password: added `auth::sign_challenge` / `Account.signChallenge`.

## Internal review findings (milestone 3, 2026-11-27)

1. **Data loss on a failed merge (fixed).** `Vault::save` and
   `Vault::apply_remote` removed the local item from the map before merging.
   A record that reused an item id with a different kind (only a vault member
   can produce one) made the merge fail and dropped the local item from
   memory and from the next cache export. Both now merge first and change
   nothing on failure. Regression test added.
2. **Login session bricked by an early `finish` (fixed during development).**
   Calling `finish` before `start` consumed the session's state. It now
   reports `WrongStep` and the session stays usable.
3. **Rollback state was memory-only.** Without the sealed cache, every app
   restart reset the "highest manifest seen" check, which would have let a
   server replay old data after a restart. Added `export_cache`/`from_cache`.
4. **Rotation by another member** previously had no client path that kept
   rollback state; added `rekey` with fresh item keys.
5. **Secrets as platform strings** (Swift `String`, Kotlin `String`, JS
   strings) cannot be wiped. Kept to what the person must see (O4 updated).

## Internal review findings (milestone 2, 2026-11-24)

1. **Login key separated from unlock key** by HKDF label, so the OPAQUE
   exchange gives the server nothing that helps decrypt the vault.
2. **Account enumeration** through pre-login closed with deterministic fake
   parameters, and through OPAQUE with its built-in fake responses.
3. **Dependency advisory** found by `cargo audit` and traced as unreachable (O10).

## Internal review findings (milestone 1, 2026-11-24)

Reviewed by Claude, who also wrote the code. This is **not** an independent
review; treat it as a checklist for the auditor, not a clean bill of health.

Fixed during the review:

1. **Merge order dependence.** History recorded a losing value only when its
   text differed from the winner, so three devices could converge to
   different histories. Now compares value and timestamp. Caught by the
   associativity property test.
2. **Weak revocation in the plan.** The plan re-wrapped existing item keys on
   rotation. A removed member who kept old item keys could then read future
   edits if they ever got the ciphertext. Rotation now re-keys every item.
3. **WebAssembly randomness.** `uuid` and `getrandom` had no randomness source
   in the browser build. UUIDs now come from the same OS/`crypto.getRandomValues`
   CSPRNG as keys; the wasm32 build is checked in CI.

Open, to be addressed in later milestones:

| # | Issue | Severity | Plan |
| --- | --- | --- | --- |
| O1 | ~~Rollback and omission.~~ **Mostly fixed (milestone 2)** by signed manifests. Remaining: a "freeze" (server shows a device an old but consistent state and hides all newer manifests) and a brand-new device's first sync, which has no earlier sequence number to compare. | Low | Signed timestamps in manifests with a staleness warning; device-to-device checks. |
| O2 | **Any vault member can write any item.** Fine for personal and family vaults; Teams read-only roles need record signatures. | Medium (Teams) | Sign each record with the author's Ed25519 key; server and clients enforce roles. |
| O3 | ~~Server login not implemented.~~ **Fixed (milestone 2)**: OPAQUE with a login key separate from the unlock key. ~~Server must still rate-limit login attempts.~~ **Done (milestone 4).** | | |
| O4 | **Memory hygiene is best effort.** Secrets are zeroized on drop inside Rust, but `String` reallocation, CBOR buffers inside `ciborium`, and anything handed to Swift, Kotlin or JavaScript (field values, generated passwords, the Secret Key and recovery words at sign-up, the session and device keys) can leave copies the core cannot wipe. | Low | Pre-size buffers; reveal fields one at a time in the UI; mlock where available. |
| O5 | ~~Clock skew.~~ **Fixed (milestone 3)**: the app-facing `LocalVault` observes every remote timestamp after sync and on open. A device clock that is far behind can still order its own edits before older remote ones until it syncs. | Low | |
| O6 | ~~Grant replay.~~ **Fixed (milestone 2)**: the signed manifest carries the current epoch; a device on an older epoch is told to fetch the new grant. | | |
| O7 | **Fingerprint UX.** Protection against key substitution in sharing depends on people comparing fingerprints. | Medium | QR-code verification in the apps; trust-on-first-use with change warnings. |
| O8 | **Passkey private keys** are stored as an ordinary concealed field. | Low | Dedicated passkey type with CXF (FIDO Credential Exchange) import/export. |
| O9 | **No fuzzing harness yet**, only property tests. | Low | `cargo-fuzz` targets for CBOR decode, TOTP URI parse, Secret Key parse, OPAQUE messages. |
| O10 | **Dependency advisory RUSTSEC-2026-0387** (crypto-bigint 0.5 timing). Pulled in only as a trait dependency of `elliptic-curve` 0.13 via `opaque-ke`. Our Ristretto255 suite uses curve25519-dalek arithmetic; the only `elliptic-curve` code on that path is SHA-512 message expansion. Not reachable; ignored in `.cargo/audit.toml` with this reason. Also flagged (warning only): RUSTSEC-2026-0374, `basic-toml` unmaintained, used by UniFFI's template engine at build time to read `uniffi.toml`; not in the code apps run. | Low | Upgrade when `opaque-ke` moves to `elliptic-curve` 0.14, and UniFFI off `basic-toml`. |
| O11 | ~~Manifest writers.~~ **Fixed** by signed member lists: only the list's owner, managers and writers sign manifests, and removing a member removes them from every device's list. | | Record signatures for read-only roles stay with O2. |
| O12 | **Release builds abort on panic** (`panic = "abort"`), so a bug that panics inside the core closes the app instead of returning an error. Chosen so a panic can never leave half-updated secret state behind; property tests cover hostile input. | Low | Fuzzing (O9). |
| O13 | **Cache across a rotation** opens only with the old grant; apps must open with the old grant and then call `accept_rotation`, or the rollback state for that vault restarts. The server keeps every epoch's grant for current members, so the old one stays available. | Low | Document in app integration guide; keep last grant locally. |
| O14 | **Server state in one process.** Rate limits, pending logins and challenges are in memory; a restart clears them, and several server instances would each count separately. | Low (beta) | Shared store (Redis) and Postgres before scaling out. |
| O15 | **Metadata.** The server sees emails, item counts and padded sizes, sync times and the sharing graph. | Low | Document in the privacy policy; consider per-vault item-count padding. |
| O16 | **Deleting an owner's account deletes shared vaults** it owns, including family vaults, because there is no ownership transfer yet. | Medium (families) | Ownership transfer to a manager before deletion. |
| O17 | ~~Rotation by a manager.~~ **Fixed** by signed member lists: a grant for a new epoch is taken from any owner or manager in the vault's list, whether or not this person compared safety numbers with them. | | |
| O18 | **Dependency review for the server** (axum, rusqlite with bundled SQLite, lettre with rustls) runs in CI's `cargo audit`; not yet reviewed by hand. | Low | Review before launch. |

## Out of scope

Transport (TLS is terminated by a reverse proxy in front of the server),
device biometrics, autofill domain matching (lives in the extension and
mobile apps), billing, and breach monitoring.
