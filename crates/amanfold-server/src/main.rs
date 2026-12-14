//! `amanfold-server` command line.
//!
//! ```text
//! amanfold-server keygen > secrets.json      # once per deployment
//! amanfold-server serve                       # reads settings from the environment
//! amanfold-server waitlist > waitlist.csv     # confirmed beta sign-ups (reads AMANFOLD_DB)
//! amanfold-server invite status               # invited, waiting and account counts
//! amanfold-server invite waitlist 50          # invite the next 50 waitlist sign-ups by email
//! amanfold-server invite add someone@example.com [en|ar]   # invite one address
//! amanfold-server account delete someone@example.com --yes # for someone who cannot sign in
//! ```
//!
//! `invite` sends email with `AMANFOLD_SMTP_URL` and `AMANFOLD_MAIL_FROM`
//! (or prints it with `AMANFOLD_DEV=1`), linking to `AMANFOLD_INVITE_URL`
//! (default: the website).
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
//! | `AMANFOLD_SIGNUP` | `open` | `invite`: only addresses invited with `amanfold-server invite` can sign up. |
//! | `AMANFOLD_MAIL_PER_DAY` | `5000` | Emails the server may send per day, all kinds together. Set just under the mail provider's daily limit. |
//! | `AMANFOLD_WAITLIST_MAIL_PER_DAY` | a third of the above, at most 1000 | Waitlist confirmation emails per day (part of the above). |
//! | `AMANFOLD_MAX_IN_FLIGHT` | `256` | Requests handled at once; more get `503 busy` straight away. |
//! | `AMANFOLD_DB_READERS` | `4` | Read-only database connections beside the writer. |
//! | `AMANFOLD_THREADS` | CPUs allowed | Worker threads for requests. |
//! | `AMANFOLD_BLOCKING_THREADS` | `32` | Threads for database work and upload checks. |

use std::{net::SocketAddr, sync::Arc};

use amanfold_server::{
    AppState, Config, Secrets,
    accounts::remove_account,
    app,
    invites::{self, SignupMode},
    limits::{Limits, Rule},
    mail::{LogMailer, Mail, Mailer, SmtpMailer},
    normalize_email, store, wire,
};
use rusqlite::OptionalExtension;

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

/// Daily email budget: everything together, and the waitlist's share.
fn mail_per_day() -> u32 {
    let d = Limits::default().mail_global.max as usize;
    number("AMANFOLD_MAIL_PER_DAY", d).min(u32::MAX as usize) as u32
}

fn mail_limits() -> Limits {
    let mut l = Limits::default();
    let all = mail_per_day();
    l.mail_global = Rule::new(all, 86_400);
    let share = (all / 3).clamp(1, l.waitlist_global.max) as usize;
    let waitlist = number("AMANFOLD_WAITLIST_MAIL_PER_DAY", share).min(all as usize) as u32;
    l.waitlist_global = Rule::new(waitlist, 86_400);
    l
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
        Some("invite") => invite(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("account") => account(&std::env::args().skip(2).collect::<Vec<_>>()),
        _ => usage(),
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: amanfold-server keygen | serve | waitlist\n\
         \x20      amanfold-server invite status | waitlist <count> [--dry-run] [--force] | add <email> [en|ar]\n\
         \x20      amanfold-server account delete <email> --yes"
    );
    std::process::exit(2)
}

fn open_db() -> rusqlite::Connection {
    let db_path = env("AMANFOLD_DB").unwrap_or_else(|| "amanfold.db".into());
    store::open(&db_path).unwrap_or_else(|e| fail(format!("database {db_path}: {e}")))
}

/// Mail for the operator's commands: real SMTP, or printed with AMANFOLD_DEV.
enum CliMail {
    Smtp(Box<SmtpMailer>),
    Print,
}

impl CliMail {
    fn from_env() -> Self {
        match (env("AMANFOLD_SMTP_URL"), env("AMANFOLD_MAIL_FROM")) {
            (Some(url), Some(from)) => Self::Smtp(Box::new(
                SmtpMailer::new(&url, &from).unwrap_or_else(|e| fail(e)),
            )),
            _ if flag("AMANFOLD_DEV") => Self::Print,
            _ => fail(
                "set AMANFOLD_SMTP_URL and AMANFOLD_MAIL_FROM, or AMANFOLD_DEV=1 to print instead",
            ),
        }
    }

    async fn send(&self, to: &str, mail: Mail) -> Result<(), String> {
        match self {
            Self::Smtp(m) => m.deliver(to, mail).await,
            Self::Print => {
                eprintln!("(not sent, AMANFOLD_DEV) to {to}: {mail:?}");
                Ok(())
            }
        }
    }
}

fn invite_link(arabic: bool) -> String {
    // AMANFOLD_INVITE_URL replaces the link for both languages. Otherwise it
    // is the website's "Get Amanfold" page (store links), which keeps its
    // Arabic twin under /ar/.
    if let Some(url) = env("AMANFOLD_INVITE_URL") {
        return url;
    }
    let base = env("AMANFOLD_SITE_URL").unwrap_or_else(|| Config::default().site_url);
    get_page(&base, arabic)
}

fn get_page(site: &str, arabic: bool) -> String {
    let site = site.trim_end_matches('/');
    if arabic {
        format!("{site}/ar/get/")
    } else {
        format!("{site}/get/")
    }
}

/// Record and email invitations one at a time, so a failed delivery leaves
/// that address uninvited (it is picked again next time).
fn send_invites(db: &rusqlite::Connection, list: Vec<(String, String)>, source: &str) {
    let mailer = CliMail::from_env();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(e));
    let (mut sent, mut failed) = (0, 0);
    for (email, lang) in list {
        match invites::add(db, &email, &lang, source) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("skip {email}: already invited or has an account");
                continue;
            }
            Err(e) => fail(e),
        }
        let arabic = lang == "ar";
        let mail = Mail::BetaInvite {
            link: invite_link(arabic),
            arabic,
        };
        match rt.block_on(mailer.send(&email, mail)) {
            Ok(()) => {
                sent += 1;
                println!("invited {email} ({lang})");
            }
            Err(e) => {
                failed += 1;
                eprintln!("FAILED {email}: {e}");
                invites::remove(db, &email).unwrap_or_else(|e| fail(e));
            }
        }
        // Stay well under the mail provider's sending rate.
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    println!("{sent} invited, {failed} failed");
    if failed > 0 {
        std::process::exit(1);
    }
}

fn invite(args: &[String]) {
    let db = open_db();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["status"] => {
            let (invited, waiting, accounts) = invites::stats(&db).unwrap_or_else(|e| fail(e));
            println!("invited, not signed up yet: {invited}");
            println!("confirmed waitlist, not invited: {waiting}");
            println!("accounts: {accounts}");
        }
        ["waitlist", n, rest @ ..] => {
            let n: u32 = n
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .unwrap_or_else(|| fail("count must be a positive number"));
            let dry = rest.contains(&"--dry-run");
            let force = rest.contains(&"--force");
            if rest.iter().any(|a| *a != "--dry-run" && *a != "--force") {
                usage();
            }
            // Each invitation is one email now and one sign-up code later,
            // from the same mailbox as everyone's codes.
            let wave = (mail_per_day() / 2).max(1);
            if n > wave && !force {
                fail(format!(
                    "{n} invitations would use up to {} emails (each invitee also gets a sign-up code), \
                     more than half of AMANFOLD_MAIL_PER_DAY ({}). Invite at most {wave} a day, \
                     or add --force",
                    n * 2,
                    mail_per_day()
                ));
            }
            let list = invites::next_from_waitlist(&db, n).unwrap_or_else(|e| fail(e));
            if dry {
                for (email, lang) in &list {
                    println!("would invite {email} ({lang})");
                }
                println!("{} would be invited", list.len());
            } else {
                send_invites(&db, list, "waitlist");
            }
        }
        ["add", email, rest @ ..] => {
            let email =
                normalize_email(email).unwrap_or_else(|_| fail("not a valid email address"));
            let lang = match rest {
                [] => invites::waitlist_lang(&db, &email)
                    .unwrap_or_else(|e| fail(e))
                    .unwrap_or_else(|| "en".into()),
                [l] if *l == "en" || *l == "ar" => l.to_string(),
                _ => usage(),
            };
            send_invites(&db, vec![(email, lang)], "manual");
        }
        _ => usage(),
    }
}

fn account(args: &[String]) {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["delete", email, "--yes"] => {
            let email =
                normalize_email(email).unwrap_or_else(|_| fail("not a valid email address"));
            let mut db = open_db();
            let id: Option<Vec<u8>> = db
                .query_row("SELECT id FROM accounts WHERE email = ?1", [&email], |r| {
                    r.get(0)
                })
                .optional()
                .unwrap_or_else(|e| fail(e));
            let Some(id) = id else {
                fail(format!("no account for {email}"))
            };
            let id = uuid::Uuid::from_slice(&id).unwrap_or_else(|e| fail(e));
            remove_account(&mut db, &id).unwrap_or_else(|e| fail(e));
            println!("deleted the account for {email}");
        }
        ["delete", _] => {
            fail("this deletes the account and every vault it owns: add --yes to confirm")
        }
        _ => usage(),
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
    let db = open_db();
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
        signup: env("AMANFOLD_SIGNUP")
            .map(|v| {
                SignupMode::parse(&v)
                    .unwrap_or_else(|| fail("AMANFOLD_SIGNUP: expected open or invite"))
            })
            .unwrap_or_default(),
        limits: mail_limits(),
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

#[cfg(test)]
mod tests {
    use super::get_page;

    #[test]
    fn invitation_links_go_to_the_get_page() {
        assert_eq!(
            get_page("https://amanfold.com", false),
            "https://amanfold.com/get/"
        );
        assert_eq!(
            get_page("https://amanfold.com/", true),
            "https://amanfold.com/ar/get/"
        );
    }
}
