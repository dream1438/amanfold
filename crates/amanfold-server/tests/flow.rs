//! End to end: the app-facing API (`amanfold-ffi`, exactly what the iOS,
//! Android and browser apps call) against the real HTTP server.

use std::sync::Arc;

use amanfold_ffi::{
    Account, FieldInput, ItemKind, LocalVault, LoginSession, create_account, recover_account,
};
use amanfold_server::{
    AppState, Config, Secrets, app,
    mail::{Mail, MemoryMailer},
    store,
    wire::{b64, unb64},
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const PW: &str = "correct horse battery staple";

struct Srv {
    app: Router,
    state: Arc<AppState>,
    /// Client address sent as `X-Forwarded-For` (needs `trust_proxy`).
    client: std::sync::Mutex<Option<String>>,
    mail: Arc<MemoryMailer>,
    pin: Vec<u8>,
}

impl Srv {
    fn new() -> Self {
        Self::with(Config::default())
    }

    fn with(cfg: Config) -> Self {
        let mail = Arc::new(MemoryMailer::default());
        let secrets = Secrets::generate();
        let pin = secrets.opaque.public_key();
        let state = AppState::new(cfg, secrets, store::open(":memory:").unwrap(), mail.clone());
        Self {
            app: app(state.clone()),
            state,
            client: Default::default(),
            mail,
            pin,
        }
    }

    /// On a database file, so reads use the read-only connections.
    fn on_disk(path: &str) -> Self {
        let mail = Arc::new(MemoryMailer::default());
        let secrets = Secrets::generate();
        let pin = secrets.opaque.public_key();
        let state = AppState::open(Config::default(), secrets, path, mail.clone()).unwrap();
        Self {
            app: app(state.clone()),
            state,
            client: Default::default(),
            mail,
            pin,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&[u8]>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {}", b64(t)));
        }
        if let Some(ip) = self.client.lock().unwrap().clone() {
            req = req.header("x-forwarded-for", ip);
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        // Mail and codes are written after the response (S21).
        self.state.settle().await;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, v)
    }

    async fn post(&self, path: &str, token: Option<&[u8]>, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, token, Some(body)).await
    }

    async fn get(&self, path: &str, token: &[u8]) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(token), None).await
    }
}

fn bytes(v: &Value) -> Vec<u8> {
    unb64(v.as_str().expect("base64 string")).expect("valid base64")
}

fn f(name: &str, value: &str) -> FieldInput {
    FieldInput {
        name: name.into(),
        value: value.into(),
    }
}

/// One signed-in device.
struct Device {
    email: String,
    token: Vec<u8>,
    account: Arc<Account>,
}

struct SignedUp {
    device: Device,
    secret_key: String,
    recovery_words: String,
}

async fn signup(s: &Srv, email: &str) -> SignedUp {
    let (st, _) = s
        .post("/v1/signup/email", None, json!({ "email": email }))
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let code = s.mail.last_code(email).expect("code mailed");
    let na = create_account(PW.into()).unwrap();
    let id = na.account.account_id();
    let (st, r) = s
        .post(
            "/v1/signup/start",
            None,
            json!({ "email": email, "code": code, "account_id": id, "request": b64(&na.registration.request().unwrap()) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let upload = na.registration.finish(bytes(&r["response"])).unwrap();
    let (st, r) = s
        .post(
            "/v1/signup/finish",
            None,
            json!({ "email": email, "code": code, "upload": b64(&upload), "bundle": b64(&na.bundle), "device_name": "Phone" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["account_id"], json!(id));
    SignedUp {
        device: Device {
            email: email.into(),
            token: bytes(&r["api_token"]),
            account: na.account,
        },
        secret_key: na.secret_key,
        recovery_words: na.recovery_words,
    }
}

/// Full login on a new device; `Err(status)` if the server refused.
async fn try_login(
    s: &Srv,
    email: &str,
    password: &str,
    secret_key: &str,
) -> Result<Device, StatusCode> {
    let (st, r) = s
        .post("/v1/prelogin", None, json!({ "email": email }))
        .await;
    assert_eq!(st, StatusCode::OK);
    let session =
        LoginSession::new(bytes(&r["prelogin"]), password.into(), secret_key.into()).unwrap();
    let (st, r) = s
        .post(
            "/v1/login/start",
            None,
            json!({ "email": email, "request": b64(&session.start().unwrap()) }),
        )
        .await;
    if st != StatusCode::OK {
        return Err(st);
    }
    // The client checks the server's proof (and its pinned key) first.
    let out = session
        .finish(bytes(&r["response"]), Some(s.pin.clone()))
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let (st, r2) = s
        .post(
            "/v1/login/finish",
            None,
            json!({ "login_id": r["login_id"], "finalization": b64(&out.finalization), "device_name": "Laptop" }),
        )
        .await;
    if st != StatusCode::OK {
        return Err(st);
    }
    let account = session.unlock(bytes(&r2["bundle"])).unwrap();
    Ok(Device {
        email: email.into(),
        token: out.api_token,
        account,
    })
}

async fn login(s: &Srv, email: &str, secret_key: &str) -> Device {
    try_login(s, email, PW, secret_key).await.expect("login")
}

async fn create_vault(s: &Srv, d: &Device) -> (String, Arc<LocalVault>) {
    let nv = d.account.create_vault().unwrap();
    let (st, r) = s
        .post(
            "/v1/vaults",
            Some(&d.token),
            json!({ "grant": b64(&nv.grant) }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r}");
    assert_eq!(r["vault_id"], json!(nv.vault.id()));
    (nv.vault.id(), nv.vault)
}

async fn commit(s: &Srv, d: &Device, v: &LocalVault, records: Vec<Vec<u8>>) -> (StatusCode, Value) {
    let m = v.sign_manifest(d.account.clone());
    let recs: Vec<String> = records.iter().map(|r| b64(r)).collect();
    let (st, r) = s
        .post(
            &format!("/v1/vaults/{}/commit", v.id()),
            Some(&d.token),
            json!({ "manifest": b64(&m), "records": recs }),
        )
        .await;
    if st == StatusCode::OK {
        v.commit_accepted().unwrap();
    }
    (st, r)
}

/// Download, verify and merge; upload anything the server lacked.
async fn sync(s: &Srv, d: &Device, v: &LocalVault, writers: &[Vec<u8>]) -> Result<u64, String> {
    let (st, r) = s
        .get(&format!("/v1/vaults/{}/sync?since=0", v.id()), &d.token)
        .await;
    if st != StatusCode::OK {
        return Err(format!("sync {st}"));
    }
    if r["manifest"].is_null() {
        return Ok(0);
    }
    let recs: Vec<Vec<u8>> = r["records"].as_array().unwrap().iter().map(bytes).collect();
    let up = v
        .sync(bytes(&r["manifest"]), recs, writers.to_vec())
        .map_err(|e| format!("{e:?}"))?;
    if !up.is_empty() {
        let (st, r) = commit(s, d, v, up.into_iter().map(|u| u.record).collect()).await;
        if st != StatusCode::OK {
            return Err(format!("commit {st} {r}"));
        }
    }
    Ok(r["seq"].as_u64().unwrap())
}

/// Open a vault on a device from the grants the server holds for it.
async fn open_vault(s: &Srv, d: &Device, vault_id: &str, granter: &[u8]) -> Arc<LocalVault> {
    let (st, r) = s.get(&format!("/v1/vaults/{vault_id}"), &d.token).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let g = r["grants"].as_array().unwrap().last().unwrap();
    d.account
        .open_vault(bytes(&g["grant"]), granter.to_vec(), None)
        .unwrap()
}

fn titles(v: &LocalVault) -> Vec<String> {
    let mut t: Vec<String> = v
        .items(false)
        .iter()
        .flat_map(|i| {
            i.fields
                .iter()
                .filter(|f| f.name == "title")
                .map(|f| f.value.clone())
        })
        .collect();
    t.sort();
    t
}

async fn sign(s: &Srv, d: &Device, purpose: &str) -> (Vec<u8>, Vec<u8>) {
    let (st, r) = s
        .post(
            "/v1/account/challenge",
            Some(&d.token),
            json!({ "purpose": purpose }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let ch = bytes(&r["challenge"]);
    let sig = d
        .account
        .sign_challenge(purpose.into(), ch.clone())
        .unwrap();
    (ch, sig)
}

// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_devices_sign_up_log_in_and_sync() {
    let s = Srv::new();
    let su = signup(&s, "eslam@example.com").await;
    let phone = su.device;
    let (vid, pv) = create_vault(&s, &phone).await;
    let a = pv
        .create_item(
            ItemKind::Login,
            vec![f("title", "Bank"), f("password", "hunter2")],
        )
        .unwrap();
    let (st, r) = commit(&s, &phone, &pv, vec![a.record]).await;
    assert_eq!((st, r["seq"].as_u64()), (StatusCode::OK, Some(1)));

    // The server knows the vault, but holds only ciphertext.
    let laptop = login(&s, "Eslam@Example.com ", &su.secret_key).await;
    let me = phone.account.public_keys();
    let lv = open_vault(&s, &laptop, &vid, &me).await;
    sync(&s, &laptop, &lv, std::slice::from_ref(&me))
        .await
        .unwrap();
    assert_eq!(titles(&lv), ["Bank"]);

    // Laptop adds a card; phone gets it.
    let c = lv
        .create_item(
            ItemKind::Card,
            vec![f("title", "Visa"), f("card_number", "4111111111111111")],
        )
        .unwrap();
    let (st, _) = commit(&s, &laptop, &lv, vec![c.record]).await;
    assert_eq!(st, StatusCode::OK);
    sync(&s, &phone, &pv, std::slice::from_ref(&me))
        .await
        .unwrap();
    assert_eq!(titles(&pv), ["Bank", "Visa"]);

    // Incremental sync only sends what changed.
    let (_, r) = s
        .get(&format!("/v1/vaults/{vid}/sync?since=1"), &phone.token)
        .await;
    assert_eq!(r["records"].as_array().unwrap().len(), 1);
    assert_eq!(r["seq"], json!(2));

    // Devices and sign-out.
    let (_, r) = s.get("/v1/sessions", &phone.token).await;
    assert_eq!(r["sessions"].as_array().unwrap().len(), 2);
    let (st, _) = s
        .call(
            Method::DELETE,
            "/v1/sessions/current",
            Some(&laptop.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = s.get("/v1/vaults", &laptop.token).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, r) = s.get("/v1/vaults", &phone.token).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r["vaults"][0]["role"], json!("owner"));
}

#[tokio::test]
async fn concurrent_writers_conflict_then_both_edits_survive() {
    let s = Srv::new();
    let su = signup(&s, "a@example.com").await;
    let phone = su.device;
    let (vid, pv) = create_vault(&s, &phone).await;
    let me = phone.account.public_keys();
    let x = pv
        .create_item(ItemKind::SecureNote, vec![f("title", "Wifi")])
        .unwrap();
    assert_eq!(
        commit(&s, &phone, &pv, vec![x.record]).await.0,
        StatusCode::OK
    );
    let laptop = login(&s, "a@example.com", &su.secret_key).await;
    let lv = open_vault(&s, &laptop, &vid, &me).await;
    sync(&s, &laptop, &lv, std::slice::from_ref(&me))
        .await
        .unwrap();

    // Both edit offline; phone commits first.
    let p = pv
        .create_item(ItemKind::Login, vec![f("title", "From phone")])
        .unwrap();
    let l = lv
        .create_item(ItemKind::Login, vec![f("title", "From laptop")])
        .unwrap();
    assert_eq!(
        commit(&s, &phone, &pv, vec![p.record]).await.0,
        StatusCode::OK
    );
    let (st, r) = commit(&s, &laptop, &lv, vec![l.record.clone()]).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(r["seq"], json!(2));

    // Laptop syncs (which re-uploads its pending item) and wins next round.
    sync(&s, &laptop, &lv, std::slice::from_ref(&me))
        .await
        .unwrap();
    let (st, r) = commit(&s, &laptop, &lv, vec![l.record]).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    sync(&s, &phone, &pv, std::slice::from_ref(&me))
        .await
        .unwrap();
    assert_eq!(titles(&pv), ["From laptop", "From phone", "Wifi"]);
    assert_eq!(titles(&lv), titles(&pv));
}

#[tokio::test]
async fn wrong_password_unknown_email_and_forged_messages_fail_alike() {
    let s = Srv::new();
    let su = signup(&s, "b@example.com").await;
    assert_eq!(
        try_login(&s, "b@example.com", "wrong password here", &su.secret_key)
            .await
            .err(),
        Some(StatusCode::UNAUTHORIZED)
    );
    // Unknown address: pre-login answers with stable, plausible parameters.
    let (_, p1) = s
        .post(
            "/v1/prelogin",
            None,
            json!({ "email": "nobody@example.com" }),
        )
        .await;
    let (_, p2) = s
        .post(
            "/v1/prelogin",
            None,
            json!({ "email": "nobody@example.com" }),
        )
        .await;
    assert_eq!(p1, p2);
    let (_, real) = s
        .post("/v1/prelogin", None, json!({ "email": "b@example.com" }))
        .await;
    assert_eq!(bytes(&p1["prelogin"]).len(), bytes(&real["prelogin"]).len());
    assert_eq!(
        try_login(&s, "nobody@example.com", PW, &su.secret_key)
            .await
            .err(),
        Some(StatusCode::UNAUTHORIZED)
    );
    // Forged finalization, unknown login id, garbage token.
    let (_, r) = s.post("/v1/login/start", None, json!({ "email": "b@example.com", "request": b64(&LoginSession::new(bytes(&real["prelogin"]), PW.into(), su.secret_key.clone()).unwrap().start().unwrap()) })).await;
    let (st, _) = s
        .post(
            "/v1/login/finish",
            None,
            json!({ "login_id": r["login_id"], "finalization": b64(&[0u8; 64]) }),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = s
        .post(
            "/v1/login/finish",
            None,
            json!({ "login_id": r["login_id"], "finalization": b64(&[0u8; 64]) }),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "login state is single use");
    assert_eq!(
        s.get("/v1/account", &[7u8; 32]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.get("/v1/account", b"short").await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn signup_needs_the_emailed_code_and_hides_existing_accounts() {
    let s = Srv::new();
    signup(&s, "c@example.com").await;
    // Second sign-up for the same address: same answer, owner gets a notice.
    let (st, _) = s
        .post(
            "/v1/signup/email",
            None,
            json!({ "email": "c@example.com" }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(s.mail.sent().last().unwrap().1, Mail::AlreadyRegistered);

    let (st, _) = s
        .post(
            "/v1/signup/email",
            None,
            json!({ "email": "d@example.com" }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let na = create_account(PW.into()).unwrap();
    let start = |code: &str| json!({ "email": "d@example.com", "code": code, "account_id": na.account.account_id(), "request": b64(&[1u8; 32]) });
    // Five wrong guesses kill the code, so even the right one fails after.
    for _ in 0..5 {
        assert_eq!(
            s.post("/v1/signup/start", None, start("00000000")).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let real = s.mail.last_code("d@example.com").unwrap();
    assert_eq!(
        s.post("/v1/signup/start", None, start(&real)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.post("/v1/signup/start", None, json!({ "email": "d@example.com", "account_id": na.account.account_id(), "request": b64(&[1u8; 32]) })).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn login_attempts_are_rate_limited_per_email() {
    let s = Srv::new();
    let su = signup(&s, "e@example.com").await;
    for _ in 0..10 {
        let _ = try_login(&s, "e@example.com", "not the password!", &su.secret_key).await;
    }
    assert_eq!(
        try_login(&s, "e@example.com", PW, &su.secret_key)
            .await
            .err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
}

#[tokio::test]
async fn guessing_from_one_place_does_not_lock_the_owner_out() {
    let s = Srv::with(Config {
        trust_proxy: true,
        ..Config::default()
    });
    let su = signup(&s, "lock@example.com").await;
    // Successful logins give their attempt back: more than the budget is fine.
    for _ in 0..12 {
        login(&s, "lock@example.com", &su.secret_key).await;
    }
    // Someone guessing from one address uses up that address's budget...
    *s.client.lock().unwrap() = Some("198.51.100.7".into());
    for _ in 0..10 {
        let _ = try_login(&s, "lock@example.com", "not the password!", &su.secret_key).await;
    }
    assert_eq!(
        try_login(&s, "lock@example.com", PW, &su.secret_key)
            .await
            .err(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );
    // ...but the owner, elsewhere, still gets in.
    *s.client.lock().unwrap() = Some("203.0.113.9".into());
    login(&s, "lock@example.com", &su.secret_key).await;
}

#[tokio::test]
async fn server_rejects_inconsistent_or_unauthorised_uploads() {
    let s = Srv::new();
    let owner = signup(&s, "f@example.com").await.device;
    let other = signup(&s, "g@example.com").await.device;
    let (vid, v) = create_vault(&s, &owner).await;
    let a = v
        .create_item(ItemKind::Login, vec![f("title", "A")])
        .unwrap();
    assert_eq!(
        commit(&s, &owner, &v, vec![a.record.clone()]).await.0,
        StatusCode::OK
    );

    // A non-member cannot see or write the vault (and cannot tell it exists).
    assert_eq!(
        s.get(&format!("/v1/vaults/{vid}/sync"), &other.token)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        commit(&s, &other, &v, vec![]).await.0,
        StatusCode::NOT_FOUND
    );

    // Record not listed in the manifest (the manifest is signed before the
    // edit, so it lists the old digest).
    let m = v.sign_manifest(owner.account.clone());
    let b = v
        .create_item(ItemKind::Login, vec![f("title", "B")])
        .unwrap();
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/commit"),
            Some(&owner.token),
            json!({ "manifest": b64(&m), "records": [b64(&b.record)] }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // A manifest that omits a stored item (here: a fresh replica that only
    // knows item B) is refused.
    let fresh = owner
        .account
        .open_vault(
            bytes(&s.get(&format!("/v1/vaults/{vid}"), &owner.token).await.1["grants"][0]["grant"]),
            owner.account.public_keys(),
            None,
        )
        .unwrap();
    let only_b = fresh
        .create_item(ItemKind::Login, vec![f("title", "B")])
        .unwrap();
    // (Pretend an earlier commit of it went through, so the sequence number
    // is right and only the omission is wrong.)
    let _ = fresh.sign_manifest(owner.account.clone());
    fresh.commit_accepted().unwrap();
    let (st, r) = commit(&s, &owner, &fresh, vec![only_b.record]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{r}");

    // Garbage and wrong-vault uploads.
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/commit"),
            Some(&owner.token),
            json!({ "manifest": b64(b"junk"), "records": [] }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (_, other_vault) = create_vault(&s, &owner).await;
    let w = other_vault
        .create_item(ItemKind::Login, vec![f("title", "W")])
        .unwrap();
    let m = other_vault.sign_manifest(owner.account.clone());
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/commit"),
            Some(&owner.token),
            json!({ "manifest": b64(&m), "records": [b64(&w.record)] }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Nothing above changed the vault: an honest replica still syncs.
    let me = owner.account.public_keys();
    let check = open_vault(&s, &owner, &vid, &me).await;
    sync(&s, &owner, &check, &[me]).await.unwrap();
    assert_eq!(titles(&check), ["A"]);
}

#[tokio::test]
async fn family_sharing_roles_removal_and_rotation() {
    let s = Srv::new();
    let mum = signup(&s, "mum@example.com").await.device;
    let kid = signup(&s, "kid@example.com").await.device;
    let dad = signup(&s, "dad@example.com").await.device;
    let (vid, mv) = create_vault(&s, &mum).await;
    let n = mv
        .create_item(
            ItemKind::Login,
            vec![f("title", "Netflix"), f("password", "family pw")],
        )
        .unwrap();
    assert_eq!(
        commit(&s, &mum, &mv, vec![n.record]).await.0,
        StatusCode::OK
    );

    // Invite: kid as reader, dad as writer.
    for (who, role) in [(&kid, "reader"), (&dad, "writer")] {
        let (st, r) = s
            .post(
                &format!("/v1/vaults/{vid}/invites"),
                Some(&mum.token),
                json!({ "email": who.email, "role": role }),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
        let (_, inv) = s.get("/v1/invites", &who.token).await;
        let inv = &inv["invites"][0];
        // The invitee sees who invited them, with keys to verify.
        assert_eq!(
            bytes(&inv["from"]["public_keys"]),
            mum.account.public_keys()
        );
        let (st, _) = s
            .post(
                &format!("/v1/invites/{}/accept", inv["invite_id"].as_str().unwrap()),
                Some(&who.token),
                json!({}),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
        // Pending until mum shares the key.
        assert_eq!(
            s.get(&format!("/v1/vaults/{vid}/sync"), &who.token).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(matches!(
        s.mail
            .sent()
            .iter()
            .filter(|(_, m)| matches!(m, Mail::Invitation { .. }))
            .count(),
        2
    ));

    // Mum fetches members' keys (after comparing safety numbers) and grants.
    let (_, ms) = s
        .get(&format!("/v1/vaults/{vid}/members"), &mum.token)
        .await;
    let members = ms["members"].as_array().unwrap().clone();
    assert_eq!(members.len(), 3);
    for m in members.iter().filter(|m| m["role"] != "owner") {
        let keys = bytes(&m["public_keys"]);
        let g = mum.account.grant_vault(mv.clone(), keys).unwrap();
        // A grant for the wrong member is refused.
        let wrong = if m["account_id"] == json!(kid.account.account_id()) {
            &dad
        } else {
            &kid
        };
        let (st, _) = s
            .call(
                Method::PUT,
                &format!(
                    "/v1/vaults/{vid}/members/{}/grant",
                    wrong.account.account_id()
                ),
                Some(&mum.token),
                Some(json!({ "grant": b64(&g) })),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _) = s
            .call(
                Method::PUT,
                &format!(
                    "/v1/vaults/{vid}/members/{}/grant",
                    m["account_id"].as_str().unwrap()
                ),
                Some(&mum.token),
                Some(json!({ "grant": b64(&g) })),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let writers = vec![mum.account.public_keys(), dad.account.public_keys()];
    let mum_keys = mum.account.public_keys();
    let kv = open_vault(&s, &kid, &vid, &mum_keys).await;
    sync(&s, &kid, &kv, &writers).await.unwrap();
    assert_eq!(titles(&kv), ["Netflix"]);

    // Reader cannot write; writer can.
    let k = kv
        .create_item(ItemKind::Login, vec![f("title", "Kid game")])
        .unwrap();
    assert_eq!(
        commit(&s, &kid, &kv, vec![k.record]).await.0,
        StatusCode::FORBIDDEN
    );
    let dv = open_vault(&s, &dad, &vid, &mum_keys).await;
    sync(&s, &dad, &dv, &writers).await.unwrap();
    let d = dv
        .create_item(ItemKind::Login, vec![f("title", "Electricity")])
        .unwrap();
    assert_eq!(
        commit(&s, &dad, &dv, vec![d.record]).await.0,
        StatusCode::OK
    );
    sync(&s, &mum, &mv, &writers).await.unwrap();
    assert_eq!(titles(&mv), ["Electricity", "Netflix"]);

    // Remove dad: access ends at once, and the key must rotate.
    let (st, r) = s
        .call(
            Method::DELETE,
            &format!("/v1/vaults/{vid}/members/{}", dad.account.account_id()),
            Some(&mum.token),
            None,
        )
        .await;
    assert_eq!(
        (st, r["needs_rotation"].clone()),
        (StatusCode::OK, json!(true))
    );
    assert_eq!(
        s.get(&format!("/v1/vaults/{vid}/sync"), &dad.token).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, info) = s.get(&format!("/v1/vaults/{vid}"), &mum.token).await;
    assert_eq!(info["needs_rotation"], json!(true));

    // Rotation must re-grant exactly the remaining members.
    let recs: Vec<String> = mv
        .rotate_key()
        .unwrap()
        .iter()
        .map(|r| b64(&r.record))
        .collect();
    let m = mv.sign_manifest(mum.account.clone());
    let g_mum = mum
        .account
        .grant_vault(mv.clone(), mum.account.public_keys())
        .unwrap();
    let g_kid = mum
        .account
        .grant_vault(mv.clone(), kid.account.public_keys())
        .unwrap();
    let g_dad = mum
        .account
        .grant_vault(mv.clone(), dad.account.public_keys())
        .unwrap();
    let rotate = |grants: Vec<String>| json!({ "manifest": b64(&m), "records": recs.clone(), "grants": grants });
    let path = format!("/v1/vaults/{vid}/rotate");
    assert_eq!(
        s.post(&path, Some(&mum.token), rotate(vec![b64(&g_mum)]))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.post(
            &path,
            Some(&mum.token),
            rotate(vec![b64(&g_mum), b64(&g_kid), b64(&g_dad)])
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.post(
            &path,
            Some(&kid.token),
            rotate(vec![b64(&g_mum), b64(&g_kid)])
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (st, r) = s
        .post(
            &path,
            Some(&mum.token),
            rotate(vec![b64(&g_mum), b64(&g_kid)]),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    mv.commit_accepted().unwrap();
    assert_eq!(r["epoch"], json!(1));

    // Kid moves to the new key and keeps syncing; dad's old key is useless.
    let (_, info) = s.get(&format!("/v1/vaults/{vid}"), &kid.token).await;
    assert_eq!(info["epoch"], json!(1));
    assert_eq!(info["needs_rotation"], json!(false));
    let newest = info["grants"].as_array().unwrap().last().unwrap();
    assert_eq!(newest["epoch"], json!(1));
    let (_, now) = s
        .get(&format!("/v1/vaults/{vid}/sync?since=0"), &kid.token)
        .await;
    // The new key is taken only with the manifest that proves it, from a
    // trusted writer: not with an empty writer list.
    assert!(
        kid.account
            .accept_rotation(
                kv.clone(),
                bytes(&newest["grant"]),
                mum_keys.clone(),
                bytes(&now["manifest"]),
                vec![],
            )
            .is_err()
    );
    kid.account
        .accept_rotation(
            kv.clone(),
            bytes(&newest["grant"]),
            mum_keys.clone(),
            bytes(&now["manifest"]),
            vec![mum_keys.clone()],
        )
        .unwrap();
    sync(&s, &kid, &kv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    // The reader's refused edit never left the kid's device.
    assert_eq!(titles(&kv), ["Electricity", "Kid game", "Netflix"]);
    assert_eq!(titles(&mv), ["Electricity", "Netflix"]);
    assert_eq!(kv.epoch(), 1);
}

#[tokio::test]
async fn password_change_needs_the_account_key_and_signs_out_other_devices() {
    let s = Srv::new();
    let su = signup(&s, "h@example.com").await;
    let phone = su.device;
    let laptop = login(&s, "h@example.com", &su.secret_key).await;

    let change = phone
        .account
        .change_password("a brand new passphrase".into(), su.secret_key.clone())
        .unwrap();
    let (st, r) = s
        .post(
            "/v1/account/password/start",
            Some(&phone.token),
            json!({ "request": b64(&change.registration.request().unwrap()) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let upload = change.registration.finish(bytes(&r["response"])).unwrap();

    // A stolen session token without the account's private keys cannot do it.
    let (ch, _) = sign(&s, &phone, "change-password").await;
    let stranger = create_account(PW.into()).unwrap().account;
    let forged = stranger
        .sign_challenge("change-password".into(), ch.clone())
        .unwrap();
    let body = |ch: &[u8], sig: &[u8]| json!({ "upload": b64(&upload), "bundle": b64(&change.bundle), "challenge": b64(ch), "signature": b64(sig) });
    assert_eq!(
        s.post(
            "/v1/account/password/finish",
            Some(&phone.token),
            body(&ch, &forged)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    // A signature for another purpose does not count either.
    let (ch, sig) = sign(&s, &phone, "delete-account").await;
    assert_eq!(
        s.post(
            "/v1/account/password/finish",
            Some(&phone.token),
            body(&ch, &sig)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let (ch, sig) = sign(&s, &phone, "change-password").await;
    assert_eq!(
        s.post(
            "/v1/account/password/finish",
            Some(&phone.token),
            body(&ch, &sig)
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    phone.account.update_bundle(change.bundle.clone()).unwrap();
    // Replay of the same challenge fails.
    assert_eq!(
        s.post(
            "/v1/account/password/finish",
            Some(&phone.token),
            body(&ch, &sig)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        s.get("/v1/account", &laptop.token).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(s.get("/v1/account", &phone.token).await.0, StatusCode::OK);
    assert!(
        try_login(&s, "h@example.com", PW, &su.secret_key)
            .await
            .is_err()
    );
    try_login(
        &s,
        "h@example.com",
        "a brand new passphrase",
        &su.secret_key,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn forgotten_password_recovery_with_email_code_and_recovery_words() {
    let s = Srv::new();
    let su = signup(&s, "i@example.com").await;
    let (vid, v) = create_vault(&s, &su.device).await;
    let x = v
        .create_item(ItemKind::Login, vec![f("title", "Email")])
        .unwrap();
    assert_eq!(
        commit(&s, &su.device, &v, vec![x.record]).await.0,
        StatusCode::OK
    );

    let (st, _) = s
        .post(
            "/v1/recovery/email",
            None,
            json!({ "email": "i@example.com" }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let code = s.mail.last_code("i@example.com").unwrap();
    // Unknown address: same answer, no mail.
    let before = s.mail.sent().len();
    assert_eq!(
        s.post(
            "/v1/recovery/email",
            None,
            json!({ "email": "nope@example.com" })
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(s.mail.sent().len(), before);

    let (st, r) = s
        .post(
            "/v1/recovery/start",
            None,
            json!({ "email": "i@example.com", "code": code }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let bundle = bytes(&r["bundle"]);
    let challenge = bytes(&r["challenge"]);
    let acct = recover_account(bundle, su.recovery_words.clone()).unwrap();
    let change = acct
        .change_password("recovered passphrase!".into(), su.secret_key.clone())
        .unwrap();
    let (st, r) = s
        .post("/v1/recovery/register", None, json!({ "email": "i@example.com", "code": code, "request": b64(&change.registration.request().unwrap()) }))
        .await;
    assert_eq!(st, StatusCode::OK);
    let upload = change.registration.finish(bytes(&r["response"])).unwrap();
    let sig = acct
        .sign_challenge("recover".into(), challenge.clone())
        .unwrap();
    let finish = |code: &str| json!({ "email": "i@example.com", "code": code, "upload": b64(&upload), "bundle": b64(&change.bundle), "challenge": b64(&challenge), "signature": b64(&sig) });
    assert_eq!(
        s.post("/v1/recovery/finish", None, finish("12345678"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        s.post("/v1/recovery/finish", None, finish(&code)).await.0,
        StatusCode::NO_CONTENT
    );

    // Every old session is gone; the new password works and the vault opens.
    assert_eq!(
        s.get("/v1/account", &su.device.token).await.0,
        StatusCode::UNAUTHORIZED
    );
    let d = try_login(&s, "i@example.com", "recovered passphrase!", &su.secret_key)
        .await
        .unwrap();
    let me = d.account.public_keys();
    let v2 = open_vault(&s, &d, &vid, &me).await;
    sync(&s, &d, &v2, &[me]).await.unwrap();
    assert_eq!(titles(&v2), ["Email"]);
}

#[tokio::test]
async fn account_deletion_removes_everything() {
    let s = Srv::new();
    let owner = signup(&s, "j@example.com").await.device;
    let friend = signup(&s, "k@example.com").await.device;
    let (vid, v) = create_vault(&s, &owner).await;
    let x = v
        .create_item(ItemKind::Login, vec![f("title", "X")])
        .unwrap();
    assert_eq!(
        commit(&s, &owner, &v, vec![x.record]).await.0,
        StatusCode::OK
    );
    s.post(
        &format!("/v1/vaults/{vid}/invites"),
        Some(&owner.token),
        json!({ "email": "k@example.com", "role": "writer" }),
    )
    .await;

    let (ch, sig) = sign(&s, &owner, "delete-account").await;
    let (st, _) = s
        .post(
            "/v1/account/delete",
            Some(&owner.token),
            json!({ "challenge": b64(&ch), "signature": b64(&sig) }),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        s.get("/v1/account", &owner.token).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, inv) = s.get("/v1/invites", &friend.token).await;
    assert_eq!(inv["invites"].as_array().unwrap().len(), 0);
    // The address can sign up again.
    signup(&s, "j@example.com").await;
}

#[tokio::test]
async fn server_info_reports_the_last_backup() {
    let info = |path: Option<std::path::PathBuf>| async move {
        let s = Srv::with(Config {
            backup_status: path,
            ..Config::default()
        });
        s.call(Method::GET, "/v1/server", None, None).await.1
    };
    // Not set up: left out, so nothing looks broken.
    assert!(info(None).await.get("last_backup").is_none());

    let file = std::env::temp_dir().join(format!("amanfold-backup-ok-{}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let missing = info(Some(file.clone())).await;
    assert_eq!(missing.get("last_backup"), Some(&Value::Null));
    std::fs::write(&file, "1798866000\n").unwrap();
    assert_eq!(
        info(Some(file.clone())).await["last_backup"],
        json!(1798866000u64)
    );
    std::fs::write(&file, "garbage").unwrap();
    assert!(info(Some(file.clone())).await["last_backup"].is_null());
    std::fs::remove_file(&file).unwrap();
}

#[tokio::test]
async fn invite_only_signup() {
    let db = store::open(":memory:").unwrap();
    assert!(amanfold_server::invites::add(&db, "in@example.com", "en", "manual").unwrap());
    let mail = Arc::new(MemoryMailer::default());
    let secrets = Secrets::generate();
    let pin = secrets.opaque.public_key();
    let cfg = Config {
        signup: amanfold_server::invites::SignupMode::Invite,
        ..Config::default()
    };
    let state = AppState::new(cfg, secrets, db, mail.clone());
    let s = Srv {
        app: app(state.clone()),
        state,
        client: Default::default(),
        mail,
        pin,
    };
    let (st, info) = s.call(Method::GET, "/v1/server", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info["signup"], json!("invite"));

    // Not invited: told so, and no code is mailed.
    let (st, r) = s
        .post(
            "/v1/signup/email",
            None,
            json!({ "email": "out@example.com" }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(r["message"], json!("not_invited"));
    assert!(s.mail.sent().is_empty());

    // Invited: signs up as usual, and the invitation is used up.
    signup(&s, "in@example.com").await;
    // The address now has an account: the usual "already registered" notice,
    // not "not invited".
    let (st, _) = s
        .post(
            "/v1/signup/email",
            None,
            json!({ "email": "in@example.com" }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(s.mail.sent().last().unwrap().1, Mail::AlreadyRegistered);
}

#[tokio::test]
async fn self_hosted_mode_without_email_verification() {
    let s = Srv::with(Config {
        require_email_verification: false,
        ..Config::default()
    });
    let na = create_account(PW.into()).unwrap();
    let (st, r) = s
        .post("/v1/signup/start", None, json!({ "email": "l@example.com", "account_id": na.account.account_id(), "request": b64(&na.registration.request().unwrap()) }))
        .await;
    assert_eq!(st, StatusCode::OK);
    let upload = na.registration.finish(bytes(&r["response"])).unwrap();
    let (st, _) = s
        .post(
            "/v1/signup/finish",
            None,
            json!({ "email": "l@example.com", "upload": b64(&upload), "bundle": b64(&na.bundle) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    login(&s, "l@example.com", &na.secret_key).await;
    let (_, info) = s.call(Method::GET, "/v1/server", None, None).await;
    assert_eq!(bytes(&info["opaque_public_key"]), s.pin);
    assert_eq!(info["email_verification"], json!(false));
    assert!(s.mail.sent().is_empty());
}

#[tokio::test]
async fn body_limits_allow_big_vault_uploads_only_where_needed() {
    let s = Srv::new();
    let d = signup(&s, "m@example.com").await.device;
    let (_, v) = create_vault(&s, &d).await;
    // Three ~900 KB notes: a ~3.6 MB commit, over the 2 MiB default.
    let big = "x".repeat(900_000);
    let recs: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            v.create_item(
                ItemKind::SecureNote,
                vec![f("title", &format!("n{i}")), f("notes", &big)],
            )
            .unwrap()
            .record
        })
        .collect();
    let (st, r) = commit(&s, &d, &v, recs).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    // Elsewhere the default applies.
    let (st, _) = s
        .post(
            "/v1/prelogin",
            None,
            json!({ "email": "a@example.com", "pad": "y".repeat(3 << 20) }),
        )
        .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn every_client_has_a_request_budget() {
    let mut cfg = Config::default();
    cfg.limits.api_ip = amanfold_server::limits::Rule::new(5, 60);
    let s = Srv::with(cfg);
    for _ in 0..5 {
        let (st, _) = s.call(Method::GET, "/v1/server", None, None).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, r) = s.call(Method::GET, "/v1/server", None, None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r["error"], "rate_limited");
}

#[tokio::test]
async fn each_device_has_its_own_request_budget() {
    let mut cfg = Config::default();
    cfg.limits.api_token = amanfold_server::limits::Rule::new(3, 60);
    let s = Srv::with(cfg);
    let d = signup(&s, "budget@example.com").await.device;
    for _ in 0..3 {
        let (st, _) = s.get("/v1/vaults", &d.token).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, _) = s.get("/v1/vaults", &d.token).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    // Requests without that token are not affected.
    let (st, _) = s.call(Method::GET, "/v1/server", None, None).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn storage_quota_counts_every_vault_the_account_owns() {
    let cfg = Config {
        max_account_bytes: 1_500_000,
        ..Config::default()
    };
    let s = Srv::with(cfg);
    let d = signup(&s, "quota@example.com").await.device;
    let note = "x".repeat(600_000);
    let (_, v1) = create_vault(&s, &d).await;
    let r = v1
        .create_item(
            ItemKind::SecureNote,
            vec![f("title", "a"), f("notes", &note)],
        )
        .unwrap()
        .record;
    let (st, _) = commit(&s, &d, &v1, vec![r]).await;
    assert_eq!(st, StatusCode::OK);
    // A second vault cannot be used to get around the account's quota.
    let (_, v2) = create_vault(&s, &d).await;
    let recs: Vec<Vec<u8>> = (0..2)
        .map(|i| {
            v2.create_item(
                ItemKind::SecureNote,
                vec![f("title", &format!("b{i}")), f("notes", &note)],
            )
            .unwrap()
            .record
        })
        .collect();
    let (st, r) = commit(&s, &d, &v2, recs).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "{r}");
    assert_eq!(r["message"], "account storage limit reached");
    // Nothing was stored: the vault is still empty and usable.
    let (st, r) = s.get(&format!("/v1/vaults/{}", v2.id()), &d.token).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r["seq"], 0);
}

#[tokio::test]
async fn upload_volume_is_budgeted_per_account() {
    let mut cfg = Config::default();
    cfg.limits.upload_mib_account = amanfold_server::limits::Rule::new(3, 3600);
    let s = Srv::with(cfg);
    let d = signup(&s, "volume@example.com").await.device;
    let (_, v) = create_vault(&s, &d).await;
    let note = "x".repeat(900_000);
    let mut ok = 0;
    let mut limited = false;
    for i in 0..6 {
        let r = v
            .create_item(
                ItemKind::SecureNote,
                vec![f("title", &format!("n{i}")), f("notes", &note)],
            )
            .unwrap()
            .record;
        let (st, _) = commit(&s, &d, &v, vec![r]).await;
        match st {
            StatusCode::OK => ok += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                limited = true;
                break;
            }
            other => panic!("{other}"),
        }
    }
    assert!(limited && (1..=3).contains(&ok), "ok {ok}");
}

#[tokio::test]
async fn reads_see_every_committed_write_on_a_database_file() {
    let dir = std::env::temp_dir().join(format!("amanfold-flow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("readers.db");
    let s = Srv::on_disk(path.to_str().unwrap());
    let up = signup(&s, "disk@example.com").await;
    let d = up.device;
    let (id, v) = create_vault(&s, &d).await;
    // Each write is visible to the very next read, whichever connection serves it.
    for i in 0..10 {
        let r = v
            .create_item(ItemKind::Login, vec![f("title", &format!("t{i}"))])
            .unwrap()
            .record;
        let (st, r) = commit(&s, &d, &v, vec![r]).await;
        assert_eq!(st, StatusCode::OK, "{r}");
        let (st, r) = s
            .get(&format!("/v1/vaults/{id}/sync?since={i}"), &d.token)
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(r["seq"], i + 1);
        assert_eq!(r["records"].as_array().unwrap().len(), 1);
    }
    // Up to date: no records, the manifest still comes back.
    let (_, r) = s
        .get(&format!("/v1/vaults/{id}/sync?since=10"), &d.token)
        .await;
    assert!(r["records"].as_array().unwrap().is_empty());
    assert!(r["manifest"].is_string());
    // A second device logs in and sees everything.
    let d2 = login(&s, "disk@example.com", &up.secret_key).await;
    let me = d.account.public_keys();
    let v2 = open_vault(&s, &d2, &id, &me).await;
    sync(&s, &d2, &v2, std::slice::from_ref(&me)).await.unwrap();
    assert_eq!(titles(&v2).len(), 10);
    // Signing out works at once, even though sessions are read from a reader.
    let (st, _) = s
        .call(
            Method::DELETE,
            "/v1/sessions/current",
            Some(&d2.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = s.get("/v1/vaults", &d2.token).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Invite `who` to the owner's vault as a writer and accept; with `grant`,
/// also share the key so they become an active member.
async fn join_vault(s: &Srv, owner: &Device, v: &Arc<LocalVault>, who: &Device, grant: bool) {
    let vid = v.id();
    let (st, r) = s
        .post(
            &format!("/v1/vaults/{vid}/invites"),
            Some(&owner.token),
            json!({ "email": who.email, "role": "writer" }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r}");
    let (_, inv) = s.get("/v1/invites", &who.token).await;
    let id = inv["invites"][0]["invite_id"].as_str().unwrap().to_string();
    let (st, _) = s
        .post(
            &format!("/v1/invites/{id}/accept"),
            Some(&who.token),
            json!({}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    if grant {
        let g = owner
            .account
            .grant_vault(v.clone(), who.account.public_keys())
            .unwrap();
        let (st, _) = s
            .call(
                Method::PUT,
                &format!(
                    "/v1/vaults/{vid}/members/{}/grant",
                    who.account.account_id()
                ),
                Some(&owner.token),
                Some(json!({ "grant": b64(&g) })),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
}

async fn delete_account(s: &Srv, d: &Device) {
    let (ch, sig) = sign(s, d, "delete-account").await;
    let (st, _) = s
        .post(
            "/v1/account/delete",
            Some(&d.token),
            json!({ "challenge": b64(&ch), "signature": b64(&sig) }),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn deleting_a_member_account_asks_for_rotation_only_if_they_held_the_key() {
    let s = Srv::new();
    let owner = signup(&s, "o@example.com").await.device;
    let pending = signup(&s, "p@example.com").await.device;
    let active = signup(&s, "a@example.com").await.device;
    let (vid, v) = create_vault(&s, &owner).await;
    join_vault(&s, &owner, &v, &pending, false).await;
    join_vault(&s, &owner, &v, &active, true).await;
    // Never had the key: nothing to rotate.
    delete_account(&s, &pending).await;
    assert_eq!(
        s.get(&format!("/v1/vaults/{vid}"), &owner.token).await.1["needs_rotation"],
        json!(false)
    );
    // Had the key: rotate.
    delete_account(&s, &active).await;
    assert_eq!(
        s.get(&format!("/v1/vaults/{vid}"), &owner.token).await.1["needs_rotation"],
        json!(true)
    );
    let (_, ms) = s
        .get(&format!("/v1/vaults/{vid}/members"), &owner.token)
        .await;
    assert_eq!(ms["members"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn invitations_lapse_when_their_sender_leaves_the_vault() {
    let s = Srv::new();
    let owner = signup(&s, "o@example.com").await.device;
    let manager = signup(&s, "m@example.com").await.device;
    let guest = signup(&s, "g@example.com").await.device;
    let (vid, v) = create_vault(&s, &owner).await;
    join_vault(&s, &owner, &v, &manager, true).await;
    let (st, _) = s
        .call(
            Method::PUT,
            &format!(
                "/v1/vaults/{vid}/members/{}/role",
                manager.account.account_id()
            ),
            Some(&owner.token),
            Some(json!({ "role": "manager" })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/invites"),
            Some(&manager.token),
            json!({ "email": guest.email, "role": "reader" }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, inv) = s.get("/v1/invites", &guest.token).await;
    assert_eq!(inv["invites"].as_array().unwrap().len(), 1);

    // The manager is removed: their open invitation goes with them.
    let (st, _) = s
        .call(
            Method::DELETE,
            &format!("/v1/vaults/{vid}/members/{}", manager.account.account_id()),
            Some(&owner.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, inv) = s.get("/v1/invites", &guest.token).await;
    assert_eq!(inv["invites"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn unverified_members_cannot_remove_others_or_list_the_roster() {
    let s = Srv::new();
    let owner = signup(&s, "owner@example.com").await.device;
    let mgr = signup(&s, "mgr@example.com").await.device;
    let w = signup(&s, "w@example.com").await.device;
    let (vid, _mv) = create_vault(&s, &owner).await;
    // Both accept; neither has been verified and granted yet.
    for (who, role) in [(&w, "writer"), (&mgr, "manager")] {
        let (st, _) = s
            .post(
                &format!("/v1/vaults/{vid}/invites"),
                Some(&owner.token),
                json!({"email": who.email, "role": role}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
        let (_, inv) = s.get("/v1/invites", &who.token).await;
        let id = inv["invites"][0]["invite_id"].as_str().unwrap().to_string();
        let (st, _) = s
            .post(
                &format!("/v1/invites/{id}/accept"),
                Some(&who.token),
                json!({}),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    // A pending member sees only the owner (to check the safety number)
    // and themselves, not the other members' emails.
    let (st, ms) = s.get(&format!("/v1/vaults/{vid}/members"), &w.token).await;
    assert_eq!(st, StatusCode::OK);
    let emails: Vec<&str> = ms["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["email"].as_str().unwrap())
        .collect();
    assert!(emails.contains(&"owner@example.com"));
    assert!(emails.contains(&"w@example.com"));
    assert!(!emails.contains(&"mgr@example.com"));
    // A pending manager cannot remove anyone else...
    let (st, _) = s
        .call(
            Method::DELETE,
            &format!("/v1/vaults/{vid}/members/{}", w.account.account_id()),
            Some(&mgr.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // ...but may still leave.
    let (st, _) = s
        .call(
            Method::DELETE,
            &format!("/v1/vaults/{vid}/members/{}", mgr.account.account_id()),
            Some(&mgr.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn invitations_do_not_outlive_the_manager_who_sent_them() {
    let s = Srv::new();
    let owner = signup(&s, "owner@example.com").await.device;
    let mgr = signup(&s, "mgr@example.com").await.device;
    let alt = signup(&s, "alt@example.com").await.device;
    let alt2 = signup(&s, "alt2@example.com").await.device;
    let (vid, mv) = create_vault(&s, &owner).await;
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/invites"),
            Some(&owner.token),
            json!({"email": mgr.email, "role": "manager"}),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, inv) = s.get("/v1/invites", &mgr.token).await;
    let id = inv["invites"][0]["invite_id"].as_str().unwrap().to_string();
    s.post(
        &format!("/v1/invites/{id}/accept"),
        Some(&mgr.token),
        json!({}),
    )
    .await;
    let g = owner
        .account
        .grant_vault(mv.clone(), mgr.account.public_keys())
        .unwrap();
    let (st, _) = s
        .call(
            Method::PUT,
            &format!(
                "/v1/vaults/{vid}/members/{}/grant",
                mgr.account.account_id()
            ),
            Some(&owner.token),
            Some(json!({"grant": b64(&g)})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    for e in [&alt.email, &alt2.email] {
        let (st, _) = s
            .post(
                &format!("/v1/vaults/{vid}/invites"),
                Some(&mgr.token),
                json!({"email": e, "role": "writer"}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    // alt2 keeps the invite id, then the manager is demoted: invite gone.
    let (_, inv) = s.get("/v1/invites", &alt2.token).await;
    let alt2_invite = inv["invites"][0]["invite_id"].as_str().unwrap().to_string();
    let (st, _) = s
        .call(
            Method::PUT,
            &format!("/v1/vaults/{vid}/members/{}/role", mgr.account.account_id()),
            Some(&owner.token),
            Some(json!({"role": "reader"})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, inv) = s.get("/v1/invites", &alt.token).await;
    assert!(inv["invites"].as_array().unwrap().is_empty());
    let (st, _) = s
        .post(
            &format!("/v1/invites/{alt2_invite}/accept"),
            Some(&alt2.token),
            json!({}),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = s
        .get(&format!("/v1/vaults/{vid}/members"), &alt2.token)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Signed member lists and paged sync
// ---------------------------------------------------------------------------

use amanfold_ffi::MemberEntry;

fn entry(keys: Vec<u8>, role: &str) -> MemberEntry {
    MemberEntry {
        public_keys: keys,
        role: role.into(),
    }
}

/// Create a vault together with its first member list.
async fn create_listed_vault(s: &Srv, d: &Device) -> (String, Arc<LocalVault>) {
    let nv = d.account.create_vault().unwrap();
    let l = d
        .account
        .sign_member_list(
            nv.vault.clone(),
            vec![entry(d.account.public_keys(), "owner")],
        )
        .unwrap();
    let (st, r) = s
        .post(
            "/v1/vaults",
            Some(&d.token),
            json!({ "grant": b64(&nv.grant), "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r}");
    nv.vault
        .update_members(vec![l], 1, vec![d.account.public_keys()])
        .unwrap();
    (nv.vault.id(), nv.vault)
}

/// Members with access, as the server lists them, with one change.
async fn members_with(
    s: &Srv,
    d: &Device,
    vid: &str,
    change: Option<(&Device, &str)>,
    drop: Option<&Device>,
) -> Vec<MemberEntry> {
    let (_, ms) = s.get(&format!("/v1/vaults/{vid}/members"), &d.token).await;
    let mut out: Vec<MemberEntry> = ms["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["active"] == json!(true))
        .filter(|m| drop.is_none_or(|x| m["account_id"] != json!(x.account.account_id())))
        .filter(|m| change.is_none_or(|(x, _)| m["account_id"] != json!(x.account.account_id())))
        .map(|m| entry(bytes(&m["public_keys"]), m["role"].as_str().unwrap()))
        .collect();
    if let Some((x, role)) = change {
        out.push(entry(x.account.public_keys(), role));
    }
    out
}

/// Invite, accept, then grant the key with the next member list.
async fn add_listed(s: &Srv, by: &Device, v: &Arc<LocalVault>, who: &Device, role: &str) {
    let vid = v.id();
    let (st, r) = s
        .post(
            &format!("/v1/vaults/{vid}/invites"),
            Some(&by.token),
            json!({ "email": who.email, "role": role }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r}");
    let (_, inv) = s.get("/v1/invites", &who.token).await;
    let id = inv["invites"][0]["invite_id"].as_str().unwrap().to_string();
    let (st, _) = s
        .post(
            &format!("/v1/invites/{id}/accept"),
            Some(&who.token),
            json!({}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let g = by
        .account
        .grant_vault(v.clone(), who.account.public_keys())
        .unwrap();
    let path = format!(
        "/v1/vaults/{vid}/members/{}/grant",
        who.account.account_id()
    );
    // Without the list: refused, once the vault has lists.
    let (st, _) = s
        .call(
            Method::PUT,
            &path,
            Some(&by.token),
            Some(json!({ "grant": b64(&g) })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let members = members_with(s, by, &vid, Some((who, role)), None).await;
    let l = by.account.sign_member_list(v.clone(), members).unwrap();
    let (st, r) = s
        .call(
            Method::PUT,
            &path,
            Some(&by.token),
            Some(json!({ "grant": b64(&g), "member_list": b64(&l) })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{r}");
}

/// Paged download of everything newer than `since`, then member lists,
/// verify and merge, upload anything the server lacked.
async fn paged_sync(
    s: &Srv,
    d: &Device,
    v: &LocalVault,
    anchors: &[Vec<u8>],
) -> Result<(u64, usize), String> {
    let base = format!(
        "/v1/vaults/{}/sync?since=0&members_since={}&paged=true",
        v.id(),
        v.member_list_version()
    );
    let (st, first) = s.get(&base, &d.token).await;
    if st != StatusCode::OK {
        return Err(format!("sync {st}"));
    }
    let seq = first["seq"].as_u64().unwrap();
    let mut recs: Vec<Vec<u8>> = first["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    let mut pages = 1;
    let mut page = first.clone();
    while page["more"] == json!(true) {
        let (st, p) = s
            .get(
                &format!("{base}&after={}&at={seq}", page["next"].as_str().unwrap()),
                &d.token,
            )
            .await;
        if st != StatusCode::OK {
            return Err(format!("page {st}"));
        }
        assert!(p.get("member_lists").is_none());
        recs.extend(p["records"].as_array().unwrap().iter().map(bytes));
        pages += 1;
        page = p;
    }
    let lists: Vec<Vec<u8>> = first["member_lists"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    v.update_members(
        lists,
        first["member_list_version"].as_u64().unwrap(),
        anchors.to_vec(),
    )
    .map_err(|e| format!("{e:?}"))?;
    if first["manifest"].is_null() {
        return Ok((0, pages));
    }
    let up = v
        .sync(bytes(&first["manifest"]), recs, vec![])
        .map_err(|e| format!("{e:?}"))?;
    if !up.is_empty() {
        let (st, r) = commit(s, d, v, up.into_iter().map(|u| u.record).collect()).await;
        if st != StatusCode::OK {
            return Err(format!("commit {st} {r}"));
        }
    }
    Ok((seq, pages))
}

#[tokio::test]
async fn signed_member_lists_keep_removed_members_out() {
    let s = Srv::new();
    let mum = signup(&s, "mum@example.com").await.device;
    let dad = signup(&s, "dad@example.com").await.device;
    let kid = signup(&s, "kid@example.com").await.device;
    let aunt = signup(&s, "aunt@example.com").await.device;
    let (vid, mv) = create_listed_vault(&s, &mum).await;
    let n = mv
        .create_item(ItemKind::Login, vec![f("title", "Netflix")])
        .unwrap();
    assert_eq!(
        commit(&s, &mum, &mv, vec![n.record]).await.0,
        StatusCode::OK
    );
    add_listed(&s, &mum, &mv, &dad, "manager").await;
    // Dad, a manager, adds kid as a reader: no safety-number check between
    // kid and mum needed for kid to trust mum, since dad's list vouches.
    let mum_keys = mum.account.public_keys();
    let dad_keys = dad.account.public_keys();
    let dv = open_vault(&s, &dad, &vid, &mum_keys).await;
    paged_sync(&s, &dad, &dv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    assert_eq!(dv.member_list_version(), 2);
    assert_eq!(
        dv.member_role(dad_keys.clone()).unwrap().as_deref(),
        Some("manager")
    );
    add_listed(&s, &dad, &dv, &kid, "reader").await;
    let kv = open_vault(&s, &kid, &vid, &dad_keys).await;
    paged_sync(&s, &kid, &kv, std::slice::from_ref(&dad_keys))
        .await
        .unwrap();
    assert_eq!(titles(&kv), ["Netflix"]);
    assert_eq!(kv.member_list_version(), 3);

    // Dad cannot make aunt a manager: the server refuses, and so would
    // every device.
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/invites"),
            Some(&dad.token),
            json!({ "email": aunt.email, "role": "manager" }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    paged_sync(&s, &dad, &dv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    let bad = members_with(&s, &dad, &vid, Some((&aunt, "manager")), None).await;
    assert!(dad.account.sign_member_list(dv.clone(), bad).is_err());

    // A list that does not match who has access is refused.
    paged_sync(&s, &mum, &mv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    let wrong = members_with(&s, &mum, &vid, None, Some(&kid)).await;
    let l = mum.account.sign_member_list(mv.clone(), wrong).unwrap();
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/member-lists"),
            Some(&mum.token),
            json!({ "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Readers cannot publish lists.
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/member-lists"),
            Some(&kid.token),
            json!({ "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Mum removes dad and publishes the list without him at once.
    let (st, _) = s
        .call(
            Method::DELETE,
            &format!("/v1/vaults/{vid}/members/{}", dad.account.account_id()),
            Some(&mum.token),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let now = members_with(&s, &mum, &vid, None, None).await;
    assert_eq!(now.len(), 2);
    let l = mum
        .account
        .sign_member_list(mv.clone(), now.clone())
        .unwrap();
    let (st, r) = s
        .post(
            &format!("/v1/vaults/{vid}/member-lists"),
            Some(&mum.token),
            json!({ "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(r["member_list_version"], json!(4));
    mv.update_members(vec![l], 4, vec![]).unwrap();
    paged_sync(&s, &kid, &kv, &[]).await.unwrap();
    assert_eq!(kv.member_role(dad_keys.clone()).unwrap(), None);

    // Dad kept the old key. With a server on his side, he signs a manifest
    // adding an item: kid refuses it although dad's keys are "trusted".
    let evil = dv
        .create_item(ItemKind::Login, vec![f("title", "Phish")])
        .unwrap();
    let m = dv.sign_manifest(dad.account.clone());
    let (_, cur) = s
        .get(&format!("/v1/vaults/{vid}/sync?since=0"), &kid.token)
        .await;
    let mut recs: Vec<Vec<u8>> = cur["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    recs.push(evil.record);
    assert!(matches!(
        kv.sync(m, recs, vec![dad_keys.clone(), mum_keys.clone()]),
        Err(amanfold_ffi::AmanfoldError::BadSignature)
    ));

    // Rotation needs a list for the new key, naming the remaining members.
    let recs: Vec<String> = mv
        .rotate_key()
        .unwrap()
        .iter()
        .map(|r| b64(&r.record))
        .collect();
    let m = mv.sign_manifest(mum.account.clone());
    let grants: Vec<String> = [mum_keys.clone(), kid.account.public_keys()]
        .into_iter()
        .map(|k| b64(&mum.account.grant_vault(mv.clone(), k).unwrap()))
        .collect();
    let path = format!("/v1/vaults/{vid}/rotate");
    let (st, _) = s
        .post(
            &path,
            Some(&mum.token),
            json!({ "manifest": b64(&m), "records": recs, "grants": grants }),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let l = mum.account.sign_member_list(mv.clone(), now).unwrap();
    let (st, r) = s
        .post(
            &path,
            Some(&mum.token),
            json!({ "manifest": b64(&m), "records": recs, "grants": grants, "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    mv.commit_accepted().unwrap();
    mv.update_members(vec![l], 5, vec![]).unwrap();

    // Kid takes the new list, then the new key (granter mum, the owner).
    let (_, first) = s
        .get(
            &format!(
                "/v1/vaults/{vid}/sync?since=0&members_since={}&paged=true",
                kv.member_list_version()
            ),
            &kid.token,
        )
        .await;
    kv.update_members(
        first["member_lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect(),
        5,
        vec![],
    )
    .unwrap();
    let (_, info) = s.get(&format!("/v1/vaults/{vid}"), &kid.token).await;
    assert_eq!(info["member_list_version"], json!(5));
    let g = bytes(&info["grants"].as_array().unwrap().last().unwrap()["grant"]);
    // A grant "from dad" would be refused: not a manager in kid's list.
    assert!(
        kid.account
            .accept_rotation(
                kv.clone(),
                g.clone(),
                dad_keys.clone(),
                bytes(&first["manifest"]),
                vec![]
            )
            .is_err()
    );
    kid.account
        .accept_rotation(
            kv.clone(),
            g,
            mum_keys.clone(),
            bytes(&first["manifest"]),
            vec![],
        )
        .unwrap();
    paged_sync(&s, &kid, &kv, &[]).await.unwrap();
    assert_eq!(kv.epoch(), 1);
    assert_eq!(titles(&kv), ["Netflix"]);
}

#[tokio::test]
async fn an_older_vault_gets_its_first_member_list_from_the_owner() {
    let s = Srv::new();
    let mum = signup(&s, "mum@example.com").await.device;
    let dad = signup(&s, "dad@example.com").await.device;
    // Made by an app from before member lists, shared the old way.
    let (vid, mv) = create_vault(&s, &mum).await;
    join_vault(&s, &mum, &mv, &dad, true).await;
    let mum_keys = mum.account.public_keys();
    let dv = open_vault(&s, &dad, &vid, &mum_keys).await;
    // No lists yet: devices keep the old rules.
    paged_sync(&s, &dad, &dv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    assert_eq!(dv.member_list_version(), 0);
    // Dad (not the owner) cannot start the history.
    let all = members_with(&s, &mum, &vid, None, None).await;
    assert!(
        dad.account
            .sign_member_list(dv.clone(), all.clone())
            .is_err()
    );
    // Mum's app does, naming everyone with access.
    let l = mum.account.sign_member_list(mv.clone(), all).unwrap();
    let (st, r) = s
        .post(
            &format!("/v1/vaults/{vid}/member-lists"),
            Some(&mum.token),
            json!({ "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    // A second "first" list is a conflict.
    let (st, _) = s
        .post(
            &format!("/v1/vaults/{vid}/member-lists"),
            Some(&mum.token),
            json!({ "member_list": b64(&l) }),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    mv.update_members(vec![l], 1, vec![mum_keys.clone()])
        .unwrap();
    // Dad's device takes it: signed by mum, who shared the vault with him.
    paged_sync(&s, &dad, &dv, std::slice::from_ref(&mum_keys))
        .await
        .unwrap();
    assert_eq!(dv.member_list_version(), 1);
    // A device that trusts nobody in the history refuses it.
    let dv2 = open_vault(&s, &dad, &vid, &mum_keys).await;
    assert!(paged_sync(&s, &dad, &dv2, &[]).await.is_err());
    // From now on the server cannot drop the list: a device that has one
    // refuses an answer without it.
    assert!(matches!(
        dv.update_members(vec![], 0, vec![]),
        Err(amanfold_ffi::AmanfoldError::Rollback { .. })
    ));
}

#[tokio::test]
async fn sync_comes_in_pages() {
    let s = Srv::new();
    let me = signup(&s, "me@example.com").await.device;
    let (vid, v) = create_listed_vault(&s, &me).await;
    let n = amanfold_server::vaults::PAGE_RECORDS * 2 + 7;
    let recs: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            v.create_item(ItemKind::SecureNote, vec![f("title", &format!("note {i}"))])
                .unwrap()
                .record
        })
        .collect();
    let (st, r) = commit(&s, &me, &v, recs).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let keys = me.account.public_keys();
    // A second device pages through everything.
    let other = me
        .account
        .open_vault(
            {
                let (_, r) = s.get(&format!("/v1/vaults/{vid}"), &me.token).await;
                bytes(&r["grants"][0]["grant"])
            },
            keys.clone(),
            None,
        )
        .unwrap();
    let (_, pages) = paged_sync(&s, &me, &other, std::slice::from_ref(&keys))
        .await
        .unwrap();
    assert_eq!(pages, 3);
    assert_eq!(other.items(false).len(), n);
    // Older apps still get it all at once.
    let (_, all) = s
        .get(&format!("/v1/vaults/{vid}/sync?since=0"), &me.token)
        .await;
    assert_eq!(all["records"].as_array().unwrap().len(), n);
    assert_eq!(all["more"], json!(false));
    // A write between pages: the next page is a conflict, start over.
    let (_, first) = s
        .get(
            &format!("/v1/vaults/{vid}/sync?since=0&paged=true"),
            &me.token,
        )
        .await;
    assert_eq!(first["more"], json!(true));
    let e = v
        .create_item(ItemKind::SecureNote, vec![f("title", "late")])
        .unwrap();
    assert_eq!(commit(&s, &me, &v, vec![e.record]).await.0, StatusCode::OK);
    let (st, _) = s
        .get(
            &format!(
                "/v1/vaults/{vid}/sync?since=0&paged=true&after={}&at={}",
                first["next"].as_str().unwrap(),
                first["seq"]
            ),
            &me.token,
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    // Starting over picks the late item up.
    let (_, pages) = paged_sync(&s, &me, &other, &[]).await.unwrap();
    assert_eq!((pages, other.items(false).len()), (3, n + 1));
}
