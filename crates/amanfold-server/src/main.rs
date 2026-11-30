//! `amanfold-server` command line.
//!
//! ```text
//! amanfold-server keygen > secrets.json      # once per deployment
//! amanfold-server serve                       # reads settings from the environment
//! amanfold-server waitlist > waitlist.csv     # confirmed beta sign-ups (reads AMANFOLD_DB)
//! ```
//!
//! Environment for `serve` (see docs/SERVER.md):
//!
//! | Variable | Default | |
//! | --- | --- | --- |
//! | `AMANFOLD_LISTEN` | `127.0.0.1:8080` | Address to listen on (put TLS in front). |
//! | `AMANFOLD_DB` | `amanfold.db` | SQLite database file. |
//! | `AMANFOLD_SECRETS_FILE` | (required) | Output of `keygen`. |
//! | `AMANFOLD_SMTP_URL` | | `smtps://user:pass@host` for real email. |
//! | `AMANFOLD_MAIL_FROM` | | Sender, e.g. `Amanfold <no-reply@amanfold.com>`. |
//! | `AMANFOLD_TRUST_PROXY` | `0` | `1` behind a reverse proxy that sets `X-Forwarded-For`. |
//! | `AMANFOLD_DEV` | `0` | `1` prints email codes to the log instead of sending. |
//! | `AMANFOLD_NO_EMAIL_VERIFICATION` | `0` | `1` for a private self-hosted server. |
//! | `AMANFOLD_SITE_URL` | `https://amanfold.com` | Website, for links in waitlist emails. |
//! | `AMANFOLD_ALLOWED_ORIGINS` | | Comma-separated origins allowed to call the waitlist from a browser. |
//! | `AMANFOLD_MAX_IN_FLIGHT` | `256` | Requests handled at once; more get `503 busy` straight away. |
//! | `AMANFOLD_DB_READERS` | `4` | Read-only database connections beside the writer. |
//! | `AMANFOLD_THREADS` | CPUs allowed | Worker threads for requests. |
//! | `AMANFOLD_BLOCKING_THREADS` | `32` | Threads for database work and upload checks. |

use std::{net::SocketAddr, sync::Arc};

use amanfold_server::{
    AppState, Config, Secrets, app,
    mail::{LogMailer, Mailer, SmtpMailer},
    store, wire,
};

fn number(k: &str, default: usize) -> usize {
    match env(k) {
        None => default,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .unwrap_or_else(|| fail(format!("{k}: expected a positive number"))),
    }
}

/// Resolves on Ctrl-C or SIGTERM (what `docker stop` sends), so requests
/// in progress finish before the process exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutting down: finishing requests in progress");
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn flag(k: &str) -> bool {
    env(k).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("amanfold-server: {msg}");
    std::process::exit(1)
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => {
            let s = Secrets::generate();
            println!("{}", s.to_json().as_str());
            eprintln!(
                "OPAQUE public key (pin this in the apps): {}",
                wire::b64(&s.opaque.public_key())
            );
        }
        Some("serve") => serve(),
        Some("waitlist") => export_waitlist(),
        _ => {
            eprintln!("usage: amanfold-server keygen | serve | waitlist");
            std::process::exit(2);
        }
    }
}

/// A CSV cell that spreadsheets will not run as a formula. Email local
/// parts may start with `=`, `+`, `-` or `@` (`=cmd|'/C calc'!A0@x.com`),
/// and quoting alone does not stop Excel or Sheets from evaluating them.
fn csv_cell(v: &str) -> String {
    let v = v.replace('"', "\"\"");
    if v.starts_with(['=', '+', '-', '@', '\t', '\r', '|', '%']) {
        format!("'{v}")
    } else {
        v
    }
}

/// Print confirmed waitlist sign-ups as CSV.
fn export_waitlist() {
    let db_path = env("AMANFOLD_DB").unwrap_or_else(|| "amanfold.db".into());
    let db = store::open(&db_path).unwrap_or_else(|e| fail(format!("database {db_path}: {e}")));
    let rows = amanfold_server::waitlist::export(&db).unwrap_or_else(|e| fail(e));
    println!("email,lang,plan,joined_unix");
    for (email, lang, plan, at) in rows {
        // Emails are normalised and cannot contain commas or quotes that
        // matter here, but quote anyway.
        println!("\"{}\",{lang},{plan},{at}", csv_cell(&email));
    }
}

fn serve() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .init();

    let path =
        env("AMANFOLD_SECRETS_FILE").unwrap_or_else(|| fail("AMANFOLD_SECRETS_FILE is not set"));
    let raw = zeroize::Zeroizing::new(
        std::fs::read_to_string(&path).unwrap_or_else(|e| fail(format!("{path}: {e}"))),
    );
    let secrets = Secrets::from_json(&raw).unwrap_or_else(|e| fail(e));

    let cfg = Config {
        require_email_verification: !flag("AMANFOLD_NO_EMAIL_VERIFICATION"),
        trust_proxy: flag("AMANFOLD_TRUST_PROXY"),
        site_url: env("AMANFOLD_SITE_URL").unwrap_or_else(|| Config::default().site_url),
        allowed_origins: env("AMANFOLD_ALLOWED_ORIGINS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        max_in_flight: number("AMANFOLD_MAX_IN_FLIGHT", Config::default().max_in_flight),
        db_readers: number("AMANFOLD_DB_READERS", Config::default().db_readers),
        ..Config::default()
    };

    let mailer: Arc<dyn Mailer> = match (env("AMANFOLD_SMTP_URL"), env("AMANFOLD_MAIL_FROM")) {
        (Some(url), Some(from)) => {
            Arc::new(SmtpMailer::new(&url, &from).unwrap_or_else(|e| fail(e)))
        }
        // Only on explicit request: the log mailer writes codes, invitation
        // and waitlist links to the log.
        _ if flag("AMANFOLD_DEV") => Arc::new(LogMailer),
        _ => fail(
            "set AMANFOLD_SMTP_URL and AMANFOLD_MAIL_FROM, or AMANFOLD_DEV=1 for local development",
        ),
    };

    let db_path = env("AMANFOLD_DB").unwrap_or_else(|| "amanfold.db".into());
    let addr: SocketAddr = env("AMANFOLD_LISTEN")
        .unwrap_or_else(|| "127.0.0.1:8080".into())
        .parse()
        .unwrap_or_else(|e| fail(format!("AMANFOLD_LISTEN: {e}")));

    let state = AppState::open(cfg, secrets, &db_path, mailer)
        .unwrap_or_else(|e| fail(format!("database {db_path}: {e}")));
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all()
        .max_blocking_threads(number("AMANFOLD_BLOCKING_THREADS", 32));
    if env("AMANFOLD_THREADS").is_some() {
        rt.worker_threads(number("AMANFOLD_THREADS", 1));
    }
    let rt = rt.build().unwrap_or_else(|e| fail(e));
    rt.block_on(async move {
        amanfold_server::spawn_purge(state.clone());
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .unwrap_or_else(|e| fail(format!("listen {addr}: {e}")));
        tracing::info!(%addr, "amanfold-server listening");
        if !state.requires_email_verification() {
            // S25: without email codes, sign-up and recovery answer
            // differently for known addresses. Fine for a private server
            // whose users all know each other; never for a public one.
            tracing::warn!(
                "AMANFOLD_NO_EMAIL_VERIFICATION is on: anyone who can reach this server can \
                 find out whether an email address has an account. Keep it private \
                 (VPN or firewall)."
            );
        }
        axum::serve(
            listener,
            app(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap_or_else(|e| fail(e));
    });
}
