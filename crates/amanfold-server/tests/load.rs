//! Load test: many signed-in devices syncing and saving at once against a
//! real on-disk database, with and without a large import running beside
//! them. Ignored by default (it takes about a minute); run it with
//!
//! ```text
//! cargo test -p amanfold-server --release --test load -- --ignored --nocapture
//! ```
//!
//! Knobs (environment): `LOAD_USERS` (16), `LOAD_ITEMS` (200 per vault),
//! `LOAD_WORKERS` (64 concurrent clients), `LOAD_SECS` (8 per phase).
//!
//! It drives the router in process, so it measures the server (handlers,
//! locking, SQLite) and not the network or the reverse proxy.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use amanfold_ffi::{Account, FieldInput, ItemKind, LocalVault, create_account};
use amanfold_server::{
    AppState, Config, Secrets, app,
    limits::{Limits, Rule},
    mail::MemoryMailer,
    wire::{b64, unb64},
};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tower::ServiceExt;

fn knob(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn f(name: &str, value: &str) -> FieldInput {
    FieldInput {
        name: name.into(),
        value: value.into(),
    }
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&[u8]>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {}", b64(t)));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn bytes(v: &Value) -> Vec<u8> {
    unb64(v.as_str().expect("base64")).expect("valid base64")
}

struct User {
    token: Vec<u8>,
    account: Arc<Account>,
    vault: Arc<LocalVault>,
    /// One writer per vault at a time, like one device.
    write: Mutex<Vec<String>>,
}

async fn commit(app: &Router, u: &User, records: Vec<Vec<u8>>) -> StatusCode {
    let m = u.vault.sign_manifest(u.account.clone());
    let recs: Vec<String> = records.iter().map(|r| b64(r)).collect();
    let (st, r) = call(
        app,
        Method::POST,
        &format!("/v1/vaults/{}/commit", u.vault.id()),
        Some(&u.token),
        Some(json!({ "manifest": b64(&m), "records": recs })),
    )
    .await;
    if st == StatusCode::OK {
        u.vault.commit_accepted().unwrap();
    } else if st != StatusCode::SERVICE_UNAVAILABLE && st != StatusCode::TOO_MANY_REQUESTS {
        panic!("commit {st} {r}");
    }
    st
}

async fn new_user(app: &Router, mail: &MemoryMailer, i: usize, items: usize) -> User {
    let email = format!("load{i}@example.com");
    let (st, _) = call(
        app,
        Method::POST,
        "/v1/signup/email",
        None,
        Some(json!({ "email": email })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    // The code is mailed after the response (S21).
    let code = loop {
        if let Some(c) = mail.last_code(&email) {
            break c;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    };
    let na = tokio::task::spawn_blocking(|| create_account("load test password 1".into()))
        .await
        .unwrap()
        .unwrap();
    let id = na.account.account_id();
    let (st, r) = call(
        app,
        Method::POST,
        "/v1/signup/start",
        None,
        Some(json!({
            "email": email, "code": code, "account_id": id,
            "request": b64(&na.registration.request().unwrap()),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let upload = na.registration.finish(bytes(&r["response"])).unwrap();
    let (st, r) = call(
        app,
        Method::POST,
        "/v1/signup/finish",
        None,
        Some(json!({
            "email": email, "code": code, "upload": b64(&upload),
            "bundle": b64(&na.bundle), "device_name": "Load",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{r}");
    let token = bytes(&r["api_token"]);
    let nv = na.account.create_vault().unwrap();
    let (st, _) = call(
        app,
        Method::POST,
        "/v1/vaults",
        Some(&token),
        Some(json!({ "grant": b64(&nv.grant) })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let mut ids = Vec::new();
    let recs: Vec<Vec<u8>> = (0..items)
        .map(|n| {
            let s = nv
                .vault
                .create_item(
                    ItemKind::Login,
                    vec![
                        f("title", &format!("Site {n}")),
                        f("username", "someone@example.com"),
                        f("password", "correct-horse-battery-staple"),
                        f("url", &format!("https://site{n}.example.com/login")),
                    ],
                )
                .unwrap();
            ids.push(s.id.clone());
            s.record
        })
        .collect();
    let u = User {
        token,
        account: na.account,
        vault: nv.vault,
        write: Mutex::new(ids),
    };
    assert_eq!(commit(app, &u, recs).await, StatusCode::OK);
    u
}

#[derive(Default)]
struct Lat {
    samples: std::sync::Mutex<Vec<u32>>,
    shed: AtomicU64,
}

impl Lat {
    fn add(&self, d: Duration) {
        self.samples.lock().unwrap().push(d.as_micros() as u32);
    }
    fn report(&self, name: &str, secs: f64) {
        let mut v = std::mem::take(&mut *self.samples.lock().unwrap());
        v.sort_unstable();
        let shed = self.shed.swap(0, Ordering::Relaxed);
        if v.is_empty() {
            println!("  {name:<8} no successful requests, {shed} refused");
            return;
        }
        let p = |q: f64| v[((v.len() as f64 * q) as usize).min(v.len() - 1)] as f64 / 1000.0;
        println!(
            "  {name:<8} {:>7.0} req/s   p50 {:>7.1} ms   p95 {:>7.1} ms   p99 {:>7.1} ms   max {:>7.1} ms   refused {shed}",
            v.len() as f64 / secs,
            p(0.50),
            p(0.95),
            p(0.99),
            p(1.0),
        );
    }
}

struct Stats {
    list: Lat,
    sync: Lat,
    commit: Lat,
    bulk: Lat,
}

async fn worker(
    app: Router,
    users: Arc<Vec<User>>,
    stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
    seed: u64,
) {
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    while !stop.load(Ordering::Relaxed) {
        let u = &users[(rnd() as usize) % users.len()];
        let roll = rnd() % 100;
        let t = Instant::now();
        if roll < 70 {
            let (st, _) = call(&app, Method::GET, "/v1/vaults", Some(&u.token), None).await;
            if st == StatusCode::OK {
                stats.list.add(t.elapsed());
            } else {
                stats.list.shed.fetch_add(1, Ordering::Relaxed);
            }
        } else if roll < 95 {
            let (st, _) = call(
                &app,
                Method::GET,
                &format!("/v1/vaults/{}/sync?since=0", u.vault.id()),
                Some(&u.token),
                None,
            )
            .await;
            if st == StatusCode::OK {
                stats.sync.add(t.elapsed());
            } else {
                stats.sync.shed.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            let ids = u.write.lock().await;
            let t = Instant::now();
            let id = ids[(rnd() as usize) % ids.len()].clone();
            let s = u
                .vault
                .update_item(id, vec![f("password", &format!("pw-{}", rnd()))], vec![])
                .unwrap();
            if commit(&app, u, vec![s.record]).await == StatusCode::OK {
                stats.commit.add(t.elapsed());
            } else {
                stats.commit.shed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Users importing big notes (about 15 MB per request), one after another.
/// Each import goes to the next of `us`, so no vault reaches its quota.
async fn bulk(app: Router, us: Arc<Vec<User>>, stats: Arc<Stats>, stop: Arc<AtomicBool>) {
    let big = "x".repeat(900_000);
    let mut n = 0usize;
    while !stop.load(Ordering::Relaxed) {
        let u = &us[n % us.len()];
        n += 1;
        let recs: Vec<Vec<u8>> = (0..16)
            .map(|i| {
                u.vault
                    .create_item(
                        ItemKind::SecureNote,
                        vec![f("title", &format!("import {n} {i}")), f("notes", &big)],
                    )
                    .unwrap()
                    .record
            })
            .collect();
        let t = Instant::now();
        if commit(&app, u, recs).await == StatusCode::OK {
            stats.bulk.add(t.elapsed());
        } else {
            stats.bulk.shed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load test: run with --release -- --ignored --nocapture"]
async fn sync_server_under_load() {
    let users_n = knob("LOAD_USERS", 16);
    let items = knob("LOAD_ITEMS", 200);
    let workers = knob("LOAD_WORKERS", 64);
    let secs = knob("LOAD_SECS", 8) as u64;

    let dir = std::env::temp_dir().join(format!("amanfold-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("load.db");

    let open = Rule::new(1_000_000, 60);
    let cfg = Config {
        limits: Limits {
            prelogin_ip: open,
            login_ip: open,
            login_email: open,
            login_email_any: open,
            mail_email: open,
            mail_ip: open,
            verify_ip: open,
            invites_account: open,
            waitlist_global: open,
            mail_global: open,
            api_ip: open,
            api_token: open,
            upload_mib_account: open,
        },
        ..Config::default()
    };
    let mail = Arc::new(MemoryMailer::default());
    let state = AppState::open(cfg, Secrets::generate(), db.to_str().unwrap(), mail.clone())
        .expect("open database");
    let app = app(state);

    let t = Instant::now();
    let mut users = Vec::new();
    for i in 0..users_n {
        users.push(new_user(&app, &mail, i, items).await);
    }
    let mut importers = Vec::new();
    for i in 0..32 {
        importers.push(new_user(&app, &mail, users_n + 1 + i, 1).await);
    }
    let importers = Arc::new(importers);
    let users = Arc::new(users);
    println!(
        "\nset up {users_n} accounts with {items} items each in {:.1} s; {workers} concurrent clients, {secs} s per phase",
        t.elapsed().as_secs_f64()
    );

    for phase in ["steady traffic", "steady traffic + 15 MB imports"] {
        let stats = Arc::new(Stats {
            list: Lat::default(),
            sync: Lat::default(),
            commit: Lat::default(),
            bulk: Lat::default(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let mut tasks = Vec::new();
        for w in 0..workers {
            tasks.push(tokio::spawn(worker(
                app.clone(),
                users.clone(),
                stats.clone(),
                stop.clone(),
                w as u64 + 1,
            )));
        }
        if phase.contains("imports") {
            tasks.push(tokio::spawn(bulk(
                app.clone(),
                importers.clone(),
                stats.clone(),
                stop.clone(),
            )));
        }
        tokio::time::sleep(Duration::from_secs(secs)).await;
        stop.store(true, Ordering::Relaxed);
        for t in tasks {
            t.await.unwrap();
        }
        println!("{phase}:");
        let s = secs as f64;
        stats.list.report("list", s);
        stats.sync.report("sync", s);
        stats.commit.report("commit", s);
        if phase.contains("imports") {
            stats.bulk.report("import", s);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
