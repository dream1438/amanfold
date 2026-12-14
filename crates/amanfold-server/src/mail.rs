//! Outgoing email: verification codes, recovery codes and invitations.
//!
//! Mail never contains vault data. Sending happens in the background so the
//! response time does not reveal whether an address has an account.

use std::{sync::Mutex, time::Duration};

use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{Attachment, Mailbox, MultiPart, SinglePart},
};

/// One email to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mail {
    /// Code to finish signing up.
    SignupCode {
        /// The code.
        code: String,
    },
    /// Someone tried to sign up with an address that already has an account.
    AlreadyRegistered,
    /// Code to start account recovery.
    RecoveryCode {
        /// The code.
        code: String,
    },
    /// An invitation to a shared vault.
    Invitation {
        /// Who invited (their account email).
        from: String,
    },
    /// Confirm a beta waitlist sign-up from the website.
    WaitlistConfirm {
        /// Link that confirms the sign-up.
        confirm: String,
        /// Link that removes the address from the list.
        leave: String,
        /// Write the email in Arabic.
        arabic: bool,
    },
    /// The beta is open for this address (sent by `amanfold-server invite`).
    BetaInvite {
        /// Where to get the apps.
        link: String,
        /// Write the email in Arabic.
        arabic: bool,
    },
}

/// What one email says, before it is laid out as text and HTML.
struct Content {
    subject: String,
    /// Right-to-left (Arabic).
    rtl: bool,
    heading: String,
    /// Paragraphs before the code or button.
    intro: Vec<String>,
    /// A one-time code, shown large.
    code: Option<String>,
    /// Main action: label and link.
    button: Option<(String, String)>,
    /// Paragraphs after the code or button.
    outro: Vec<String>,
    /// Small print at the bottom, with an optional link.
    footer: Option<(String, Option<String>)>,
}

/// A finished email.
pub(crate) struct Rendered {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// Content-ID of the logo image embedded in every HTML email.
const LOGO_CID: &str = "logo@amanfold.com";
/// White Amanfold logo, 352x48 (shown at 176x24). Embedded, never fetched
/// from the web, so opening an email tells nobody anything.
const LOGO_PNG: &[u8] = include_bytes!("../assets/email-logo.png");

impl Mail {
    fn content(&self) -> Content {
        let en = |subject: &str, heading: &str| Content {
            subject: subject.into(),
            rtl: false,
            heading: heading.into(),
            intro: vec![],
            code: None,
            button: None,
            outro: vec![],
            footer: None,
        };
        match self {
            Mail::SignupCode { code } => Content {
                intro: vec!["Enter this code in Amanfold to finish creating your account:".into()],
                code: Some(code.clone()),
                outro: vec!["It expires in 15 minutes.".into()],
                footer: Some(("If you did not ask for this code, ignore this email. No account is created without it.".into(), None)),
                ..en("Your Amanfold sign-up code", "Your sign-up code")
            },
            Mail::AlreadyRegistered => Content {
                intro: vec![
                    "Someone tried to create an Amanfold account with this email address, but it already has one.".into(),
                    "If it was you, sign in instead. If you have forgotten your master password, use your recovery kit.".into(),
                ],
                footer: Some(("If it was not you, nothing has changed and you do not need to do anything.".into(), None)),
                ..en("Amanfold sign-up attempt", "You already have an account")
            },
            Mail::RecoveryCode { code } => Content {
                intro: vec!["Enter this code in Amanfold to start recovering your account:".into()],
                code: Some(code.clone()),
                outro: vec![
                    "It expires in 15 minutes. You will also need the 24 recovery words and the Secret Key from your recovery kit.".into(),
                ],
                footer: Some(("If you did not ask for this, ignore this email: nobody can recover your account without your recovery kit.".into(), None)),
                ..en("Your Amanfold recovery code", "Your recovery code")
            },
            Mail::Invitation { from } => Content {
                intro: vec![
                    format!("{from} invited you to a shared vault on Amanfold."),
                    "Open the Amanfold app to accept.".into(),
                ],
                outro: vec![format!(
                    "Before the vault opens, compare safety numbers with {from} in person or on a call. That proves nobody is in the middle."
                )],
                footer: Some(("If you do not know this person, ignore this email.".into(), None)),
                ..en("You were invited to a shared Amanfold vault", "You're invited to a shared vault")
            },
            Mail::WaitlistConfirm { confirm, leave, arabic: false } => Content {
                intro: vec!["Thanks for your interest in Amanfold. Confirm your email to join the beta waitlist.".into()],
                button: Some(("Confirm my place".into(), confirm.clone())),
                outro: vec!["If you did not ask for this, ignore this email and we will forget your address within 7 days.".into()],
                footer: Some((
                    "We will only email you about the beta. Leave the list at any time:".into(),
                    Some(leave.clone()),
                )),
                ..en("Confirm your place in the Amanfold beta", "Confirm your place in the beta")
            },
            Mail::BetaInvite { link, arabic: false } => Content {
                intro: vec![
                    "Your place in the Amanfold beta is ready. You can now create your account with this email address.".into(),
                    "Install Amanfold on your phone or in your browser, choose Create account and use this address.".into(),
                ],
                button: Some(("Get Amanfold".into(), link.clone())),
                outro: vec![
                    "When you sign up, save your recovery kit somewhere safe. Nobody, not even Amanfold, can reset your master password.".into(),
                    "Amanfold is a public beta: it has been reviewed internally but not yet independently audited. Tell us what works and what doesn't by replying to support@amanfold.com.".into(),
                ],
                footer: Some((
                    "You got this email because you joined the Amanfold beta waitlist. To be removed, write to privacy@amanfold.com.".into(),
                    None,
                )),
                ..en("You're in: the Amanfold beta is ready for you", "Your beta invitation")
            },
            Mail::BetaInvite { link, arabic: true } => Content {
                subject: "انضممت: النسخة التجريبية من أمان فولد جاهزة لك".into(),
                rtl: true,
                heading: "دعوتك إلى النسخة التجريبية".into(),
                intro: vec![
                    "مكانك في النسخة التجريبية من أمان فولد جاهز. يمكنك الآن إنشاء حسابك بعنوان البريد هذا.".into(),
                    "ثبّت أمان فولد على هاتفك أو في متصفحك، واختر إنشاء حساب واستخدم هذا العنوان.".into(),
                ],
                code: None,
                button: Some(("احصل على أمان فولد".into(), link.clone())),
                outro: vec![
                    "عند التسجيل، احفظ مجموعة الاسترداد في مكان آمن. لا يستطيع أحد إعادة تعيين كلمة مرورك الرئيسية، ولا أمان فولد نفسه.".into(),
                    "أمان فولد نسخة تجريبية عامة: راجعناه داخليًا لكنه لم يخضع بعد لتدقيق أمني مستقل. أخبرنا بما يعمل وما لا يعمل على support@amanfold.com.".into(),
                ],
                footer: Some((
                    "وصلتك هذه الرسالة لأنك انضممت إلى قائمة انتظار النسخة التجريبية من أمان فولد. لإزالتك منها، راسلنا على privacy@amanfold.com.".into(),
                    None,
                )),
            },
            Mail::WaitlistConfirm { confirm, leave, arabic: true } => Content {
                subject: "أكّد انضمامك إلى النسخة التجريبية من أمان فولد".into(),
                rtl: true,
                heading: "أكّد مكانك في النسخة التجريبية".into(),
                intro: vec!["شكرًا لاهتمامك بأمان فولد. أكّد بريدك للانضمام إلى قائمة انتظار النسخة التجريبية.".into()],
                code: None,
                button: Some(("تأكيد مكاني".into(), confirm.clone())),
                outro: vec!["إن لم تطلب ذلك، تجاهل هذه الرسالة وسنحذف عنوانك خلال 7 أيام.".into()],
                footer: Some((
                    "لن نراسلك إلا بشأن النسخة التجريبية. لمغادرة القائمة في أي وقت:".into(),
                    Some(leave.clone()),
                )),
            },
        }
    }

    pub(crate) fn render(&self) -> Rendered {
        let c = self.content();
        Rendered {
            text: text(&c),
            html: html(&c),
            subject: c.subject,
        }
    }
}

fn text(c: &Content) -> String {
    let mut parts: Vec<String> = c.intro.clone();
    if let Some(code) = &c.code {
        parts.push(code.clone());
    }
    if let Some((label, url)) = &c.button {
        parts.push(format!("{label}:\n{url}"));
    }
    parts.extend(c.outro.iter().cloned());
    if let Some((note, link)) = &c.footer {
        parts.push(match link {
            Some(l) => format!("{note}\n{l}"),
            None => note.clone(),
        });
    }
    parts.push("Amanfold, amanfold.com".into());
    parts.join("\n\n")
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(ch),
        }
    }
    o
}

/// Table layout with inline styles: the only HTML every mail client renders
/// the same way. Brand colours from brand/tokens.
fn html(c: &Content) -> String {
    const GREEN: &str = "#0B6E4F";
    const MINT: &str = "#9BE4C4";
    const INK: &str = "#0C1F1A";
    const PAPER: &str = "#F4F6F3";
    const MUTED: &str = "#55655F";
    const LINE: &str = "#DDE3DE";
    const FONT: &str =
        "'IBM Plex Sans','IBM Plex Sans Arabic',-apple-system,'Segoe UI',Roboto,Arial,sans-serif";
    const MONO: &str = "'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace";
    let (dir, align) = if c.rtl {
        ("rtl", "right")
    } else {
        ("ltr", "left")
    };
    let lang = if c.rtl { "ar" } else { "en" };
    let p = |t: &str| {
        format!(
            r#"<p style="margin:0 0 16px;font:16px/1.6 {FONT};color:{INK};">{}</p>"#,
            esc(t)
        )
    };
    let mut body = String::new();
    body.push_str(&format!(
        r#"<h1 style="margin:0 0 16px;font:600 24px/1.3 {FONT};color:{INK};">{}</h1>"#,
        esc(&c.heading)
    ));
    for t in &c.intro {
        body.push_str(&p(t));
    }
    if let Some(code) = &c.code {
        body.push_str(&format!(
            r#"<div dir="ltr" style="margin:8px 0 24px;padding:16px 20px;background:{PAPER};border:1px solid {LINE};border-radius:12px;text-align:center;font:600 32px/1.2 {MONO};letter-spacing:6px;color:{GREEN};">{}</div>"#,
            esc(code)
        ));
    }
    if let Some((label, url)) = &c.button {
        body.push_str(&format!(
            r#"<table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 24px;"><tr><td style="border-radius:10px;background:{GREEN};"><a href="{u}" style="display:inline-block;padding:14px 28px;font:600 16px/1 {FONT};color:#FFFFFF;text-decoration:none;border-radius:10px;">{l}</a></td></tr></table><p style="margin:0 0 16px;font:13px/1.5 {FONT};color:{MUTED};word-break:break-all;" dir="ltr">{u}</p>"#,
            u = esc(url),
            l = esc(label)
        ));
    }
    for t in &c.outro {
        body.push_str(&p(t));
    }
    let footer = match &c.footer {
        Some((note, link)) => {
            let l = link
                .as_ref()
                .map(|l| {
                    format!(
                        r#"<br><a href="{u}" style="color:{MUTED};" dir="ltr">{u}</a>"#,
                        u = esc(l)
                    )
                })
                .unwrap_or_default();
            format!(
                r#"<p style="margin:0 0 12px;font:13px/1.5 {FONT};color:{MUTED};">{}{l}</p>"#,
                esc(note)
            )
        }
        None => String::new(),
    };
    format!(
        r#"<!doctype html>
<html lang="{lang}" dir="{dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>{title}</title></head>
<body style="margin:0;padding:0;background:{PAPER};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:{PAPER};"><tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#FFFFFF;border:1px solid {LINE};border-radius:16px;overflow:hidden;">
<tr><td style="background:{GREEN};padding:20px 32px;border-bottom:4px solid {MINT};" align="{align}"><img src="cid:{LOGO_CID}" width="176" height="24" alt="Amanfold" style="display:block;border:0;"></td></tr>
<tr><td dir="{dir}" align="{align}" style="padding:32px;text-align:{align};">{body}</td></tr>
<tr><td dir="{dir}" align="{align}" style="padding:20px 32px;border-top:1px solid {LINE};text-align:{align};">{footer}<p style="margin:0;font:12px/1.5 {FONT};color:{MUTED};">Amanfold &middot; <a href="https://amanfold.com" style="color:{GREEN};">amanfold.com</a></p></td></tr>
</table></td></tr></table></body></html>"#,
        title = esc(&c.subject),
    )
}

/// Where mail goes.
pub trait Mailer: Send + Sync {
    /// Queue `mail` for `to`. Must not block.
    fn send(&self, to: &str, mail: Mail);
}

/// Development only: writes mail (including codes) to the log.
pub struct LogMailer;

impl Mailer for LogMailer {
    fn send(&self, to: &str, mail: Mail) {
        let Rendered { subject, text, .. } = mail.render();
        tracing::warn!(%to, %subject, body = %text, "DEV MAILER: not sent");
    }
}

/// Keeps mail in memory (tests).
#[derive(Default)]
pub struct MemoryMailer {
    sent: Mutex<Vec<(String, Mail)>>,
}

impl MemoryMailer {
    /// Everything sent so far.
    pub fn sent(&self) -> Vec<(String, Mail)> {
        self.sent.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    /// The last code mailed to `to`, if any.
    pub fn last_code(&self, to: &str) -> Option<String> {
        self.sent().into_iter().rev().find_map(|(t, m)| match m {
            Mail::SignupCode { code } | Mail::RecoveryCode { code } if t == to => Some(code),
            _ => None,
        })
    }
}

impl Mailer for MemoryMailer {
    fn send(&self, to: &str, mail: Mail) {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((to.to_string(), mail));
    }
}

/// SMTP delivery (any provider), TLS required.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpMailer {
    /// `url` like `smtps://user:password@smtp.example.com` (implicit TLS) or
    /// `smtp://user:password@smtp.example.com?tls=required` (STARTTLS).
    pub fn new(url: &str, from: &str) -> Result<Self, String> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
            .map_err(|e| format!("smtp url: {e}"))?
            .build();
        let from = from.parse().map_err(|e| format!("mail from: {e}"))?;
        Ok(Self { transport, from })
    }
}

impl SmtpMailer {
    fn message(&self, to: &str, mail: Mail) -> Result<Message, String> {
        let Rendered {
            subject,
            text,
            html,
        } = mail.render();
        let to_box: Mailbox = to.parse().map_err(|e| format!("address: {e}"))?;
        Message::builder()
            .from(self.from.clone())
            .to(to_box)
            .subject(subject)
            .multipart(
                MultiPart::alternative()
                    .singlepart(SinglePart::plain(text))
                    .multipart(
                        MultiPart::related()
                            .singlepart(SinglePart::html(html))
                            .singlepart(Attachment::new_inline(LOGO_CID.into()).body(
                                LOGO_PNG.to_vec(),
                                "image/png".parse().expect("static content type"),
                            )),
                    ),
            )
            .map_err(|e| format!("could not build email: {e}"))
    }

    /// Send now and wait for the SMTP server's answer (for the operator's
    /// commands, which report each delivery).
    pub async fn deliver(&self, to: &str, mail: Mail) -> Result<(), String> {
        let msg = self.message(to, mail)?;
        send_with_retry(&self.transport, msg)
            .await
            .map_err(|e| format!("delivery failed: {e}"))
    }
}

/// Waits before each retry of a failed delivery.
const RETRY_WAITS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(120),
];

/// Send, trying again with growing waits when the failure may pass (the
/// provider is busy, rate-limits us, or the connection dropped). A permanent
/// refusal (bad address, rejected message) is not retried.
async fn send_with_retry(
    t: &AsyncSmtpTransport<Tokio1Executor>,
    msg: Message,
) -> Result<(), lettre::transport::smtp::Error> {
    let mut waits = RETRY_WAITS.iter();
    loop {
        match t.send(msg.clone()).await {
            Ok(_) => return Ok(()),
            Err(e) if e.is_permanent() || e.is_client() => return Err(e),
            Err(e) => match waits.next() {
                Some(w) => {
                    tracing::warn!(error = %e, wait_secs = w.as_secs(), "email delivery failed, retrying");
                    tokio::time::sleep(*w).await;
                }
                None => return Err(e),
            },
        }
    }
}

impl Mailer for SmtpMailer {
    fn send(&self, to: &str, mail: Mail) {
        let msg = match self.message(to, mail) {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(error = %e, "could not build email");
                return;
            }
        };
        let t = self.transport.clone();
        tokio::spawn(async move {
            if let Err(e) = send_with_retry(&t, msg).await {
                tracing::error!(error = %e, "email delivery failed");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_and_keeps_text_copy() {
        let r = Mail::Invitation {
            from: "<b>eve</b>@x.com".into(),
        }
        .render();
        assert!(r.html.contains("&lt;b&gt;eve&lt;/b&gt;@x.com"));
        assert!(!r.html.contains("<b>eve"));
        assert!(r.text.contains("<b>eve</b>@x.com invited you"));
        assert!(r.html.contains(&format!("cid:{LOGO_CID}")));
        // Nothing is ever loaded from the web when the email is opened.
        assert!(!r.html.contains("src=\"http"));
    }

    #[test]
    fn codes_and_links_survive_in_both_parts() {
        let r = Mail::SignupCode {
            code: "123456".into(),
        }
        .render();
        assert!(r.text.contains("123456") && r.html.contains("123456"));
        let w = Mail::WaitlistConfirm {
            confirm: "https://amanfold.com/beta/confirm/#t=a&b".into(),
            leave: "https://amanfold.com/beta/leave/#t=a".into(),
            arabic: true,
        }
        .render();
        assert!(w.html.contains("dir=\"rtl\""));
        assert!(
            w.html
                .contains("href=\"https://amanfold.com/beta/confirm/#t=a&amp;b\"")
        );
        assert!(w.text.contains("https://amanfold.com/beta/confirm/#t=a&b"));
        assert!(w.text.contains("https://amanfold.com/beta/leave/#t=a"));
    }
}
