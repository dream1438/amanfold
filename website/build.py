#!/usr/bin/env python3
"""Build amanfold.com into ../site/ (plain static files, no runtime build).

    python3 website/build.py            # production: clean URLs (/security/)
    python3 website/build.py --preview  # links point at .../index.html, for
                                        # hosts that do not map folders to
                                        # index.html (the review preview)

Words live in i18n.py, styles in assets/site.css, behaviour in
assets/site.js. The output has no inline scripts or styles, no third-party
requests and no cookies, so it runs under a strict CSP:
    default-src 'self'; connect-src 'self' https://api.amanfold.com
"""

import hashlib
import html
import json
import re
import shutil
import sys
from pathlib import Path

from i18n import AR, EN

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT = REPO / "site"
BRAND = REPO / "brand"
SITE = "https://amanfold.com"
API = "https://api.amanfold.com"
GITHUB = "https://github.com/dream1438/amanfold"
REVIEW = GITHUB + "/blob/main/docs/SECURITY.md"
REPORT = GITHUB + "/security/advisories/new"
ISSUES = GITHUB + "/issues"
SUPPORT = "support@amanfold.com"
# Who runs the service and whose law governs the terms, as on the Dubai
# trade licence (name, emirate and licence number only). Raw HTML, so
# escape "&". CI fails if either ever says TO FILL.
LEGAL = {
    "en": {
        "operator": "ICONA SMART MACHINES &amp; SPARE PARTS TRADING CO. L.L.C, a limited liability "
        "company registered in Dubai, United Arab Emirates (Dubai licence no. 1102770)",
        "law": "the Emirate of Dubai and the applicable federal laws of the United Arab Emirates",
    },
    "ar": {
        "operator": "أيقونة تجارة الأجهزة الذكية وقطع غيارها ذ.م.م، وهي شركة ذات مسؤولية محدودة "
        "مسجّلة في دبي، الإمارات العربية المتحدة (رخصة دبي رقم 1102770)",
        "law": "إمارة دبي والقوانين الاتحادية المعمول بها في دولة الإمارات العربية المتحدة",
    },
}
PREVIEW = "--preview" in sys.argv

# Store pages for the "Get Amanfold" page (/get/), linked from the beta
# invitation email. Fill in each address once that store has approved the
# listing; until then the page shows "Coming soon" for it.
STORES = {
    "phone": [
        ("App Store (iPhone, iPad)", None),
        ("Google Play (Android)", None),
    ],
    "browser": [
        ("Chrome Web Store (Chrome, Brave, Opera, Vivaldi)", None),
        ("Microsoft Edge Add-ons", None),
        ("Firefox Add-ons", None),
    ],
}

# page id -> path inside a language root ("" = home)
PAGES = {
    "home": "",
    "security": "security/",
    "privacy": "privacy/",
    "terms": "terms/",
    "support": "support/",
    "get": "get/",
    "confirm": "beta/confirm/",
    "leave": "beta/leave/",
}


def lang_root(t):
    return "" if t["lang"] == "en" else t["lang"] + "/"


def href(t, page, frm, anchor=""):
    """Relative link from output file `frm` (path under site/) to `page`."""
    target = lang_root(t) + PAGES[page]
    if PREVIEW:
        target += "index.html"
    return ("../" * frm.count("/") + target or "./") + anchor


def asset(frm, name):
    return "../" * frm.count("/") + "assets/" + name


def icon(frm, name, cls="i"):
    return (
        f'<svg class="{cls}" aria-hidden="true" focusable="false">'
        f'<use href="{asset(frm, "icons.svg")}#af-{name}"></use></svg>'
    )


def items(s):
    return s.split("|")


def fake_cipher(seed, n):
    """Deterministic base64url noise that looks like an encrypted record."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    import base64

    return base64.urlsafe_b64encode(out[:n]).decode().rstrip("=")


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------


ROBOTS = """# Search engines and AI search/answer tools may read the public pages.
# Crawlers that only collect text to train AI models may not: our pages
# should not be copied into training sets (robots.txt is a request, which
# the large crawlers honour).
User-agent: GPTBot
User-agent: CCBot
User-agent: Google-Extended
User-agent: Applebot-Extended
User-agent: ClaudeBot
User-agent: anthropic-ai
User-agent: Bytespider
User-agent: meta-externalagent
User-agent: cohere-training-data-crawler
User-agent: Diffbot
User-agent: omgili
Disallow: /

# The waitlist pages carry noindex; crawlers must be allowed to fetch them
# to see it, so nothing else is disallowed.
User-agent: *
Allow: /

Sitemap: {SITE}/sitemap.xml
"""


def jsonld(data):
    """A JSON-LD data block. Browsers never execute it, so the site's CSP
    (script-src 'self') does not apply; "</" is escaped so text cannot end it."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return f'<script type="application/ld+json">{text}</script>\n'


def page_url(t, page):
    return SITE + "/" + lang_root(t) + PAGES[page]


def org_ld():
    return {
        "@type": "Organization",
        "@id": SITE + "/#org",
        "name": "Amanfold",
        "alternateName": "أمان فولد",
        "url": SITE + "/",
        "logo": {"@type": "ImageObject", "url": SITE + "/assets/app-icon-512.png", "width": 512, "height": 512},
        "email": "privacy@amanfold.com",
        "sameAs": [GITHUB],
    }


def crumbs_ld(t, page, name):
    return {
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": 1, "name": "Amanfold" if t is EN else "أمان فولد", "item": page_url(t, "home")},
            {"@type": "ListItem", "position": 2, "name": name, "item": page_url(t, page)},
        ],
    }


def layout(t, page, frm, title, desc, body, *, robots="index,follow", body_class="", ld=None):
    other = AR if t is EN else EN
    canonical = page_url(t, page)
    alt_en = SITE + "/" + PAGES[page]
    alt_ar = SITE + "/ar/" + PAGES[page]
    indexable = robots.startswith("index")
    # Only pages search engines may index get a canonical URL and language
    # alternates; pointing a noindex page (404, waitlist links) at an indexed
    # one sends search engines mixed signals.
    seo = f"""<link rel="canonical" href="{canonical}">
<link rel="alternate" hreflang="en" href="{alt_en}">
<link rel="alternate" hreflang="ar" href="{alt_ar}">
<link rel="alternate" hreflang="x-default" href="{alt_en}">
""" if indexable else ""
    graph = jsonld({"@context": "https://schema.org", "@graph": ld}) if ld else ""
    nav = [
        ("problems", t["nav_problems"], href(t, "home", frm, "#why")),
        ("security", t["nav_security"], href(t, "security", frm)),
        ("pricing", t["nav_pricing"], href(t, "home", frm, "#pricing")),
        ("faq", t["nav_faq"], href(t, "home", frm, "#faq")),
    ]
    nav_html = "".join(
        f'<li><a href="{u}"{" aria-current=\"page\"" if k == page else ""}>{label}</a></li>'
        for k, label, u in nav
    )
    switch = href(other, page, frm)
    return f"""<!doctype html>
<html lang="{t["lang"]}" dir="{t["dir"]}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
<meta name="robots" content="{robots}">
<meta name="af-api" content="{API}">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#F4F6F3" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#081410" media="(prefers-color-scheme: dark)">
<meta name="referrer" content="no-referrer">
{seo}<meta property="og:type" content="website">
<meta property="og:site_name" content="Amanfold">
<meta property="og:title" content="{html.escape(title)}">
<meta property="og:description" content="{html.escape(desc)}">
<meta property="og:url" content="{canonical}">
<meta property="og:image" content="{SITE}/assets/og.png">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{html.escape(t["og_image_alt"])}">
<meta property="og:locale" content="{"ar_AR" if t["lang"] == "ar" else "en_US"}">
<meta property="og:locale:alternate" content="{"en_US" if t["lang"] == "ar" else "ar_AR"}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{html.escape(title)}">
<meta name="twitter:description" content="{html.escape(desc)}">
<meta name="twitter:image" content="{SITE}/assets/og.png">
<meta name="twitter:image:alt" content="{html.escape(t["og_image_alt"])}">
<meta name="application-name" content="Amanfold">
<meta name="apple-mobile-web-app-title" content="Amanfold">
<meta name="format-detection" content="telephone=no">
<link rel="icon" href="{asset(frm, "favicon.ico")}" sizes="48x48">
<link rel="icon" href="{asset(frm, "favicon.svg")}" type="image/svg+xml">
<link rel="apple-touch-icon" href="{asset(frm, "apple-touch-icon.png")}">
<link rel="mask-icon" href="{asset(frm, "safari-pinned-tab.svg")}" color="#0B6E4F">
<link rel="manifest" href="{"../" * frm.count("/")}site.webmanifest">
<link rel="preload" href="{asset(frm, "fonts/readex-pro-" + ("arabic" if t["lang"] == "ar" else "latin") + "-wght-normal.woff2")}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="{asset(frm, "site.css")}">
<script src="{asset(frm, "site.js")}" defer></script>
{graph}</head>
<body class="{body_class}">
<a class="skip" href="#main">{t["skip"]}</a>
<header class="top">
  <div class="wrap top-in">
    <a class="brand" href="{href(t, "home", frm)}" aria-label="Amanfold">
      <img class="logo logo-light" src="{asset(frm, "logo.svg")}" alt="Amanfold" width="146" height="20">
      <img class="logo logo-dark" src="{asset(frm, "logo-white.svg")}" alt="" width="146" height="20">
    </a>
    <button class="menu-btn" type="button" aria-expanded="false" aria-controls="site-nav"><svg class="i" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg><span>{t["nav_menu"]}</span></button>
    <nav id="site-nav" class="nav" aria-label="{t["nav_menu"]}">
      <ul>{nav_html}</ul>
      <a class="lang" href="{switch}" hreflang="{other["lang"]}" lang="{other["lang"]}">{t["other_lang_label"]}</a>
      <a class="btn btn-sm" href="{href(t, "home", frm, "#join")}">{t["nav_join"]}</a>
    </nav>
  </div>
</header>
<main id="main">
{body}
</main>
<footer class="foot">
  <div class="wrap foot-in">
    <div class="foot-brand">
      <img class="logo logo-light" src="{asset(frm, "logo.svg")}" alt="Amanfold" width="146" height="20">
      <img class="logo logo-dark" src="{asset(frm, "logo-white.svg")}" alt="" width="146" height="20">
      <p>{t["footer_tagline"]}</p>
      <p class="muted small">{t["footer_status"]}</p>
    </div>
    <div>
      <h2 class="foot-h">{t["footer_product"]}</h2>
      <ul>
        <li><a href="{href(t, "home", frm)}">{t["footer_home"]}</a></li>
        <li><a href="{href(t, "home", frm, "#pricing")}">{t["nav_pricing"]}</a></li>
        <li><a href="{href(t, "home", frm, "#join")}">{t["nav_join"]}</a></li>
        <li><a href="{switch}" hreflang="{other["lang"]}" lang="{other["lang"]}">{t["other_lang_label"]}</a></li>
      </ul>
    </div>
    <div>
      <h2 class="foot-h">{t["footer_trust"]}</h2>
      <ul>
        <li><a href="{href(t, "security", frm)}">{t["footer_security"]}</a></li>
        <li><a href="{href(t, "privacy", frm)}">{t["footer_privacy"]}</a></li>
        <li><a href="{href(t, "terms", frm)}">{t["footer_terms"]}</a></li>
        <li><a href="{href(t, "support", frm)}">{t["footer_support"]}</a></li>
        <li><a href="{GITHUB}" rel="noopener">{t["footer_source"]}</a></li>
        <li><a href="{REPORT}" rel="noopener">{t["footer_report"]}</a></li>
      </ul>
    </div>
  </div>
  <div class="wrap"><p class="muted small copy">{t["footer_copy"]}</p></div>
</footer>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Home
# ---------------------------------------------------------------------------


def home(t, frm):
    priv = href(t, "privacy", frm)
    problems = "".join(
        f"""<li class="prob">
  <p class="prob-q"><span class="tag tag-muted">{t["label_problem"]}</span>{t[f"p{i}_problem"]}</p>
  <p class="prob-a"><span class="tag">{icon(frm, "done", "i i-sm")}{t["label_fix"]}</span>{t[f"p{i}_fix"]}</p>
</li>"""
        for i in range(1, 9)
    )
    feats = [
        ("login", "passwords"),
        ("card", "cards"),
        ("one-time-code", "codes"),
        ("family", "sharing"),
        ("recovery-kit", "recovery"),
        ("sync", "devices"),
    ]
    features = "".join(
        f"""<li class="feat">{icon(frm, ic, "i i-lg")}<h3>{t[f"f_{k}_h"]}</h3><p>{t[f"f_{k}_p"]}</p></li>"""
        for ic, k in feats
    )
    pillars = "".join(
        f"""<li><h3>{t[f"s{i}_h"]}</h3><p>{t[f"s{i}_p"]}</p></li>""" for i in range(1, 5)
    )
    sees = "".join(f"<li>{x}</li>" for x in items(t["stores_sees_list"]))
    cannot = "".join(f"<li>{x}</li>" for x in items(t["stores_cannot_list"]))

    def plan(key, popular=False):
        pts = "".join(f"<li>{icon(frm, 'done', 'i i-sm')}<span>{p}</span></li>" for p in items(t[f"plan_{key}_points"]))
        badge = f'<span class="plan-badge">{t["plan_popular"]}</span>' if popular else ""
        return f"""<li class="plan{" plan-pop" if popular else ""}">
  <div class="plan-head"><h3>{t[f"plan_{key}"]}</h3>{badge}</div>
  <p class="price"><span class="amount">{t[f"plan_{key}_price"]}</span> <span class="per">{t[f"plan_{key}_per"]}</span></p>
  <ul class="ticks">{pts}</ul>
  <a class="btn btn-ghost" href="#join" data-plan="{key}">{t["plan_cta"]}</a>
</li>"""

    plans = plan("free") + plan("premium") + plan("family", popular=True) + plan("teams")
    faq = "".join(
        f"""<details class="qa"><summary>{t[f"q{i}"]}</summary><p>{t[f"a{i}"]}</p></details>"""
        for i in range(1, 7)
    )
    plan_opts = "".join(
        f"""<label class="chip"><input type="radio" name="plan" value="{k}"{" checked" if k == "free" else ""}><span>{t[f"plan_{k}"]}</span></label>"""
        for k in ["free", "premium", "family", "teams"]
    )
    c1 = fake_cipher("bank", 66)
    c2 = fake_cipher("card", 66)
    msgs = " ".join(
        f'data-msg-{k}="{html.escape(t["join_" + k.replace("-", "_")])}"'
        for k in ["err-email", "err-rate", "err-net", "err-other", "sending", "submit"]
    )
    body = f"""
<section class="hero">
  <div class="wrap hero-in">
    <div class="hero-copy">
      <p class="badge"><span class="dot" aria-hidden="true"></span>{t["beta_badge"]}</p>
      <h1>{t["hero_h1"]}</h1>
      <p class="lead">{t["hero_lead"]}</p>
      <div class="cta-row">
        <a class="btn" href="#join">{t["hero_cta"]}</a>
        <a class="btn btn-ghost" href="{href(t, "security", frm)}">{t["hero_cta2"]}</a>
      </div>
      <p class="muted small">{t["hero_note"]}</p>
    </div>
    <figure class="demo" aria-label="{t["demo_label"]}">
      <div class="vault folded">
        <p class="vault-h">{icon(frm, "locked", "i i-sm")}<span>{t["demo_vault"]}</span><span class="muted small">{t["demo_label"]}</span></p>
        <ul class="vault-list">
          <li class="row">
            <span class="row-ic">{icon(frm, "login")}</span>
            <span class="row-t"><strong>{t["demo_bank"]}</strong><span class="muted small" dir="ltr">{t["demo_bank_user"]}</span></span>
            <span class="mono dots" aria-hidden="true">••••••••••••</span>
          </li>
          <li class="row">
            <span class="row-ic">{icon(frm, "card")}</span>
            <span class="row-t"><strong>{t["demo_card"]}</strong><span class="muted small">{t["demo_card_meta"]}</span></span>
            <span class="mono" dir="ltr">•••• 4821</span>
          </li>
          <li class="row">
            <span class="row-ic">{icon(frm, "one-time-code")}</span>
            <span class="row-t"><strong>{t["demo_code"]}</strong><span class="muted small">{t["demo_code_meta"]}</span></span>
            <span class="mono code" dir="ltr">482 913</span>
          </li>
        </ul>
        <p class="warn">{icon(frm, "lookalike", "i i-sm")}<span>{t["demo_lookalike"]}</span></p>
      </div>
      <figcaption class="wire">
        <p class="wire-h">{icon(frm, "sync", "i i-sm")}<span>{t["demo_server"]}</span></p>
        <p class="mono cipher" dir="ltr">{c1}<br>{c2}</p>
        <p class="muted small">{t["demo_server_note"]}</p>
      </figcaption>
    </figure>
  </div>
</section>

<section class="beta-note" aria-labelledby="beta-h">
  <div class="wrap beta-in">
    {icon(frm, "warning", "i i-lg")}
    <div>
      <h2 id="beta-h">{t["beta_h"]}</h2>
      <p>{t["beta_p1"]}</p>
      <p>{t["beta_p2"]} <a href="{REVIEW}" rel="noopener">{t["beta_link"]}</a></p>
    </div>
  </div>
</section>

<section id="why" class="sec">
  <div class="wrap">
    <p class="eyebrow">{t["problems_eyebrow"]}</p>
    <h2 class="h2">{t["problems_h"]}</h2>
    <p class="sec-lead">{t["problems_lead"]}</p>
    <ul class="probs">{problems}</ul>
  </div>
</section>

<section class="sec sec-alt">
  <div class="wrap">
    <p class="eyebrow">{t["features_eyebrow"]}</p>
    <h2 class="h2">{t["features_h"]}</h2>
    <ul class="feats">{features}</ul>
  </div>
</section>

<section id="security" class="sec">
  <div class="wrap sec-grid">
    <div>
      <p class="eyebrow">{t["security_eyebrow"]}</p>
      <h2 class="h2">{t["security_h"]}</h2>
      <p class="sec-lead">{t["security_lead"]}</p>
      <ul class="pillars">{pillars}</ul>
      <p><a class="btn btn-ghost" href="{href(t, "security", frm)}">{t["security_more"]}</a></p>
    </div>
    <aside class="stores folded" aria-labelledby="stores-h">
      <h3 id="stores-h">{t["stores_h"]}</h3>
      <p class="stores-k">{icon(frm, "show", "i i-sm")}<span>{t["stores_sees"]}</span></p>
      <ul>{sees}</ul>
      <p class="stores-k stores-no">{icon(frm, "hide", "i i-sm")}<span>{t["stores_cannot"]}</span></p>
      <ul class="no">{cannot}</ul>
    </aside>
  </div>
</section>

<section id="pricing" class="sec sec-alt">
  <div class="wrap">
    <p class="eyebrow">{t["pricing_eyebrow"]}</p>
    <h2 class="h2">{t["pricing_h"]}</h2>
    <p class="sec-lead">{t["pricing_lead"]}</p>
    <ul class="plans">{plans}</ul>
    <p class="muted small">{t["pricing_note"]}</p>
  </div>
</section>

<section id="faq" class="sec">
  <div class="wrap narrow">
    <p class="eyebrow">{t["faq_eyebrow"]}</p>
    <h2 class="h2">{t["faq_h"]}</h2>
    <div class="faq">{faq}</div>
  </div>
</section>

<section id="join" class="sec join">
  <div class="wrap join-in">
    <div>
      <p class="eyebrow">{t["join_eyebrow"]}</p>
      <h2 class="h2">{t["join_h"]}</h2>
      <p class="sec-lead">{t["join_lead"]}</p>
    </div>
    <div class="join-card folded">
      <form id="join-form" class="join-form" novalidate data-lang="{t["lang"]}" {msgs}>
        <label for="join-email" class="lbl">{t["join_email"]}</label>
        <input id="join-email" name="email" type="email" inputmode="email" autocomplete="email" dir="ltr" required maxlength="254" placeholder="{t["join_email_ph"]}" aria-describedby="join-error">
        <fieldset class="plans-pick">
          <legend class="lbl">{t["join_plan"]}</legend>
          <p class="muted small">{t["join_plan_hint"]}</p>
          <div class="chips">{plan_opts}</div>
        </fieldset>
        <p id="join-error" class="err" role="alert" hidden></p>
        <button class="btn btn-wide" type="submit">{t["join_submit"]}</button>
        <p class="muted small">{t["join_privacy"].format(privacy=priv)}</p>
      </form>
      <div id="join-done" class="join-done" hidden tabindex="-1">
        {icon(frm, "done", "i i-lg")}
        <h3>{t["join_ok_h"]}</h3>
        <p>{t["join_ok_p"]}</p>
      </div>
    </div>
  </div>
</section>
"""
    plain = lambda x: html.unescape(re.sub(r"<[^>]+>", "", x))
    offers = [
        {"@type": "Offer", "name": t[f"plan_{k}"], "price": price, "priceCurrency": "USD"}
        for k, price in (("free", "0"), ("premium", "2.99"), ("family", "4.99"))
    ]
    ld = [
        org_ld(),
        {
            "@type": "WebSite",
            "@id": SITE + "/#site",
            "url": SITE + "/",
            "name": "Amanfold",
            "alternateName": "أمان فولد",
            "inLanguage": ["en", "ar"],
            "publisher": {"@id": SITE + "/#org"},
        },
        {
            "@type": "WebPage",
            "@id": page_url(t, "home") + "#page",
            "url": page_url(t, "home"),
            "name": t["home_title"],
            "description": t["home_desc"],
            "inLanguage": t["lang"],
            "isPartOf": {"@id": SITE + "/#site"},
            "about": {"@id": SITE + "/#app"},
        },
        {
            "@type": "SoftwareApplication",
            "@id": SITE + "/#app",
            "name": "Amanfold",
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Chrome, Edge, Firefox, Android, iOS",
            "description": t["home_desc"],
            "url": page_url(t, "home"),
            "image": SITE + "/assets/og.png",
            "license": "https://www.apache.org/licenses/LICENSE-2.0",
            "isAccessibleForFree": True,
            "publisher": {"@id": SITE + "/#org"},
            "offers": offers,
        },
        {
            "@type": "FAQPage",
            "@id": page_url(t, "home") + "#faq",
            "inLanguage": t["lang"],
            "mainEntity": [
                {"@type": "Question", "name": plain(t[f"q{i}"]), "acceptedAnswer": {"@type": "Answer", "text": plain(t[f"a{i}"])}}
                for i in range(1, 7)
            ],
        },
    ]
    return layout(t, "home", frm, t["home_title"], t["home_desc"], body, body_class="home", ld=ld)


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------


def security(t, frm):
    secs = []
    toc = []
    for i in range(1, 11):
        sid = f"s{i}"
        paras = f"<p>{t[f'sec_{i}_p']}</p>"
        if f"sec_{i}_p2" in t:
            paras += f"<p>{t[f'sec_{i}_p2']}</p>"
        extra = ""
        if i == 9:
            extra = f'<p><a class="btn btn-ghost" href="{REVIEW}" rel="noopener">{t["sec_review"]}</a></p>'
        if i == 10:
            extra = f'<p><a class="btn btn-ghost" href="{REPORT}" rel="noopener">{t["sec_report"]}</a></p>'
        cls = ' class="callout"' if i == 9 else ""
        secs.append(f'<section id="{sid}"{cls}><h2>{t[f"sec_{i}_h"]}</h2>{paras}{extra}</section>')
        toc.append(f'<li><a href="#{sid}">{t[f"sec_{i}_h"]}</a></li>')
    sees = "".join(f"<li>{x}</li>" for x in items(t["stores_sees_list"]))
    cannot = "".join(f"<li>{x}</li>" for x in items(t["stores_cannot_list"]))
    body = f"""
<section class="page-head">
  <div class="wrap narrow">
    <p class="badge"><span class="dot" aria-hidden="true"></span>{t["beta_badge"]}</p>
    <h1>{t["sec_h1"]}</h1>
    <p class="lead">{t["sec_lead"]}</p>
  </div>
</section>
<div class="wrap doc-grid">
  <nav class="toc" aria-labelledby="toc-h">
    <h2 id="toc-h" class="toc-h">{t["sec_toc"]}</h2>
    <ol>{"".join(toc)}</ol>
  </nav>
  <article class="doc">
    {secs[0]}
    <aside class="stores stores-inline folded" aria-labelledby="stores-h">
      <h3 id="stores-h">{t["stores_h"]}</h3>
      <div class="stores-cols">
        <div><p class="stores-k">{icon(frm, "show", "i i-sm")}<span>{t["stores_sees"]}</span></p><ul>{sees}</ul></div>
        <div><p class="stores-k stores-no">{icon(frm, "hide", "i i-sm")}<span>{t["stores_cannot"]}</span></p><ul class="no">{cannot}</ul></div>
      </div>
    </aside>
    {"".join(secs[1:])}
  </article>
</div>
"""
    ld = [
        org_ld(),
        {
            "@type": "TechArticle",
            "@id": page_url(t, "security") + "#article",
            "headline": t["sec_title"],
            "description": t["sec_desc"],
            "url": page_url(t, "security"),
            "inLanguage": t["lang"],
            "author": {"@id": SITE + "/#org"},
            "publisher": {"@id": SITE + "/#org"},
            "image": SITE + "/assets/og.png",
        },
        crumbs_ld(t, "security", t["nav_security"]),
    ]
    return layout(t, "security", frm, t["sec_title"] + " · Amanfold", t["sec_desc"], body, ld=ld)


# ---------------------------------------------------------------------------
# Privacy, confirm, leave, 404
# ---------------------------------------------------------------------------


def fill(t, frm, text):
    return text.format(
        operator=LEGAL[t["lang"]]["operator"],
        law=LEGAL[t["lang"]]["law"],
        support=SUPPORT,
        support_url=href(t, "support", frm),
        security_url=href(t, "security", frm),
        issues_url=ISSUES,
    )


SECTION_IDS = {"support": {4: "delete"}}


def doc_page(t, frm, page, key, crumb, lead_link=""):
    """A plain reading page built from t[key + "_sections"]."""
    parts = []
    for i, (h, blocks) in enumerate(t[key + "_sections"]):
        inner = ""
        for b in blocks:
            if isinstance(b, list):
                inner += '<ul class="bul">' + "".join(f"<li>{fill(t, frm, x)}</li>" for x in b) + "</ul>"
            else:
                inner += f"<p>{fill(t, frm, b)}</p>"
        sid = SECTION_IDS.get(page, {}).get(i, f"s{i + 1}")
        parts.append(f'<section id="{sid}"><h2>{h}</h2>{inner}</section>')
    updated = f'<p class="muted small">{t[key + "_updated"]}</p>' if key + "_updated" in t else ""
    body = f"""
<section class="page-head">
  <div class="wrap narrow">
    <h1>{t[key + "_h1"]}</h1>
    {updated}
    <p class="lead">{t[key + "_lead"]}{lead_link}</p>
  </div>
</section>
<div class="wrap narrow"><article class="doc">{"".join(parts)}</article></div>
"""
    ld = [
        org_ld(),
        {
            "@type": "WebPage",
            "@id": page_url(t, page) + "#page",
            "url": page_url(t, page),
            "name": t[key + "_title"],
            "description": t[key + "_desc"],
            "inLanguage": t["lang"],
            "publisher": {"@id": SITE + "/#org"},
        },
        crumbs_ld(t, page, crumb),
    ]
    return layout(t, page, frm, t[key + "_title"] + " · Amanfold", t[key + "_desc"], body, ld=ld)


def privacy(t, frm):
    link = f' <a href="{href(t, "security", frm)}">{t["read_security"]}</a>'
    return doc_page(t, frm, "privacy", "priv", t["footer_privacy"], link)


def terms(t, frm):
    return doc_page(t, frm, "terms", "terms", t["footer_terms"])


def support(t, frm):
    return doc_page(t, frm, "support", "help", t["footer_support"])


def get_page(t, frm):
    """Where the beta invitation email's button goes: the store links."""

    def group(key):
        rows = []
        for name, url in STORES[key]:
            if url:
                action = f'<a class="btn btn-sm" href="{url}" rel="noopener">{t["get_title"]}</a>'
            else:
                action = f'<span class="tag tag-muted">{t["get_soon"]}</span>'
            rows.append(f'<li><span dir="ltr">{name}</span>{action}</li>')
        return f'<h2>{t["get_" + key]}</h2><ul class="get-list">{"".join(rows)}</ul>'

    soon = any(url is None for g in STORES.values() for _, url in g)
    steps = "".join(f"<li>{x}</li>" for x in t["get_steps"].split("|"))
    body = f"""
<section class="page-head">
  <div class="wrap narrow">
    <h1>{t["get_h1"]}</h1>
    <p class="lead">{t["get_lead"]}</p>
  </div>
</section>
<div class="wrap narrow"><article class="doc">
  <section id="stores">{group("phone")}{group("browser")}
  {f'<p class="muted small">{t["get_soon_note"]}</p>' if soon else ""}</section>
  <section id="steps"><h2>{t["get_steps_h"]}</h2><ol>{steps}</ol></section>
  <p class="callout">{t["get_not_invited"]} <a href="{href(t, "home", frm, "#join")}">{t["nav_join"]}</a></p>
  <p>{t["get_help"]} <a href="{href(t, "support", frm)}">{t["footer_support"]}</a></p>
</article></div>
"""
    # Not for search engines: it is the invitation landing page.
    return layout(t, "get", frm, t["get_title"] + " · Amanfold", t["get_desc"], body, robots="noindex,nofollow")


def status_page(t, frm, page, title, inner, action):
    body = f"""
<section class="status">
  <div class="wrap narrow">
    <div class="status-card folded" id="status" data-action="{action}">
      {inner}
    </div>
  </div>
</section>
"""
    return layout(t, page, frm, title + " · Amanfold", title, body, robots="noindex,nofollow")


def state(name, ic, h, p, links, frm, hidden=True):
    return f"""<div class="state" data-state="{name}"{" hidden" if hidden else ""}>
  {icon(frm, ic, "i i-lg") if ic else '<span class="spinner" aria-hidden="true"></span>'}
  <h1 tabindex="-1">{h}</h1>
  {f"<p>{p}</p>" if p else ""}
  {f'<p class="cta-row">{links}</p>' if links else ""}
</div>"""


def confirm(t, frm):
    home_l = f'<a class="btn btn-ghost" href="{href(t, "home", frm)}">{t["back_home"]}</a>'
    again = f'<a class="btn" href="{href(t, "home", frm, "#join")}">{t["join_again"]}</a>'
    sec = f'<a class="btn" href="{href(t, "security", frm)}">{t["read_security"]}</a>'
    inner = "".join(
        [
            state("ask", "done", t["conf_ask_h"], t["conf_ask_p"], f'<button class="btn" type="button" data-confirm>{t["conf_btn"]}</button>', frm, hidden=False),
            state("working", None, t["conf_working"], "", "", frm),
            state("ok", "done", t["conf_ok_h"], t["conf_ok_p"], sec + home_l, frm),
            state("bad", "warning", t["conf_bad_h"], t["conf_bad_p"], again, frm),
            state("missing", "warning", t["conf_missing_h"], t["conf_missing_p"], home_l, frm),
            state("error", "warning", t["join_err_other"], t["conf_err_p"], home_l, frm),
        ]
    )
    return status_page(t, frm, "confirm", t["conf_title"], inner, "confirm")


def leave(t, frm):
    home_l = f'<a class="btn btn-ghost" href="{href(t, "home", frm)}">{t["back_home"]}</a>'
    btn = f'<button class="btn btn-danger" type="button" data-leave>{t["leave_btn"]}</button>'
    inner = "".join(
        [
            state("ask", "delete", t["leave_h"], t["leave_p"], btn + home_l, frm, hidden=False),
            state("working", None, t["join_sending"], "", "", frm),
            state("ok", "done", t["leave_ok_h"], t["leave_ok_p"], home_l, frm),
            state("missing", "warning", t["conf_missing_h"], t["conf_missing_p"], home_l, frm),
            state("error", "warning", t["join_err_other"], t["conf_err_p"], home_l, frm),
        ]
    )
    return status_page(t, frm, "leave", t["leave_title"], inner, "leave")


def not_found():
    # Served for any missing path, so all links are absolute from the root.
    t = EN
    body = f"""
<section class="status">
  <div class="wrap narrow"><div class="status-card"><div class="state">
    {'<svg class="i i-lg" aria-hidden="true"><use href="/assets/icons.svg#af-search"></use></svg>'}
    <h1>{t["nf_h"]}</h1><p>{t["nf_p"]}</p>
    <p class="cta-row"><a class="btn" href="/">{t["back_home"]}</a><a class="btn btn-ghost" href="/ar/" lang="ar">{AR["back_home"]}</a></p>
  </div></div></div>
</section>"""
    page = layout(t, "home", "404.html", t["nf_title"] + " · Amanfold", t["nf_p"], body, robots="noindex")
    # make every relative asset/link absolute
    return re.sub(r'(href|src)="(?!https?:|/|#)([^"]*)"', lambda m: f'{m.group(1)}="/{m.group(2)}"', page)


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def write(rel, text):
    p = OUT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    builders = {
        "home": home,
        "security": security,
        "privacy": privacy,
        "terms": terms,
        "support": support,
        "get": get_page,
        "confirm": confirm,
        "leave": leave,
    }
    for t in (EN, AR):
        for page, path in PAGES.items():
            rel = lang_root(t) + path + "index.html"
            write(rel, builders[page](t, rel))
    write("404.html", not_found())

    a = OUT / "assets"
    a.mkdir(exist_ok=True)
    shutil.copy(HERE / "assets" / "site.css", a / "site.css")
    shutil.copy(HERE / "assets" / "site.js", a / "site.js")
    shutil.copytree(HERE / "fonts", a / "fonts")
    shutil.copy(BRAND / "logo" / "amanfold-logo.svg", a / "logo.svg")
    shutil.copy(BRAND / "logo" / "amanfold-logo-white.svg", a / "logo-white.svg")
    # The brand favicon switches colour with an inline <style>, which the
    # site's CSP (style-src 'self') would block; use plain fills instead.
    fav = (BRAND / "app-icon" / "favicon.svg").read_text()
    fav = re.sub(r"<style>.*?</style>", "", fav).replace("<path ", '<path fill="#0B6E4F" ', 1)
    (a / "favicon.svg").write_text(fav)
    shutil.copy(BRAND / "app-icon" / "favicon.ico", a / "favicon.ico")
    shutil.copy(BRAND / "app-icon" / "png" / "app-icon-180.png", a / "apple-touch-icon.png")
    for n in (192, 512):
        shutil.copy(BRAND / "app-icon" / "png" / f"app-icon-{n}.png", a / f"app-icon-{n}.png")
    shutil.copy(BRAND / "app-icon" / "safari-pinned-tab.svg", a / "safari-pinned-tab.svg")
    write(
        "site.webmanifest",
        json.dumps(
            {
                "name": "Amanfold",
                "short_name": "Amanfold",
                "description": EN["home_desc"],
                "start_url": "/",
                "scope": "/",
                "display": "browser",
                "lang": "en",
                "dir": "ltr",
                "background_color": "#F4F6F3",
                "theme_color": "#0B6E4F",
                "icons": [
                    {"src": "/assets/app-icon-192.png", "sizes": "192x192", "type": "image/png"},
                    {"src": "/assets/app-icon-512.png", "sizes": "512x512", "type": "image/png"},
                    {"src": "/assets/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
    )
    if (HERE / "assets" / "og.png").exists():
        shutil.copy(HERE / "assets" / "og.png", a / "og.png")
    # The sprite hides itself with an inline style attribute, which a strict
    # CSP (no 'unsafe-inline' styles) reports. It is only used via <use>.
    sprite = (BRAND / "icons" / "sprite.svg").read_text()
    (a / "icons.svg").write_text(sprite.replace(' style="display:none"', ""))
    # tokens.css is the brand's single source of colour, type and spacing.
    tokens = (BRAND / "tokens" / "tokens.css").read_text()
    (a / "site.css").write_text(tokens + "\n" + (a / "site.css").read_text())

    # Each URL lists its language twin, so search engines show Arabic
    # readers the Arabic page and English readers the English one.
    def alternates(p):
        return "".join(
            f'<xhtml:link rel="alternate" hreflang="{h}" href="{SITE}/{r}{PAGES[p]}"/>'
            for h, r in (("en", ""), ("ar", "ar/"), ("x-default", ""))
        )

    urls = "".join(
        f"\n<url><loc>{SITE}/{lang_root(t)}{PAGES[p]}</loc>{alternates(p)}</url>"
        for t in (EN, AR)
        for p in ("home", "security", "privacy", "terms", "support")
    )
    write(
        "sitemap.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">'
        f"{urls}\n</urlset>\n",
    )
    write("robots.txt", ROBOTS.replace("{SITE}", SITE))
    write(
        ".well-known/security.txt",
        f"Contact: {REPORT}\nPolicy: {SITE}/security/#s10\nPreferred-Languages: en, ar\n"
        "Expires: 2027-11-28T00:00:00Z\nCanonical: https://amanfold.com/.well-known/security.txt\n",
    )
    print("built", sum(1 for _ in OUT.rglob("*") if _.is_file()), "files into", OUT, "(preview)" if PREVIEW else "")


if __name__ == "__main__":
    main()
