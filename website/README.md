# amanfold.com

The public website and beta waitlist, in English and Arabic (right to left).

- `i18n.py` holds every word on the site, one dictionary per language with the same keys. Edit copy here.
- `build.py` writes the finished site into `../site/`, which is committed and served as plain files (Caddy, see `deploy/`). No build step runs on the server.
- `assets/site.css` and `assets/site.js` are copied as they are; `brand/tokens/tokens.css` is put in front of the CSS so colours, type and spacing come from the brand.
- `fonts/` has self-hosted WOFF2 subsets of Readex Pro and IBM Plex (SIL OFL, see `fonts/OFL.txt`).

```sh
python3 website/build.py            # rebuild site/ after any change, then commit both
python3 website/build.py --preview  # links to .../index.html, for hosts without folder indexes
```

CI rebuilds the site and fails if `site/` is out of date.

## Privacy and security rules

- No cookies, no analytics, no third-party requests of any kind (fonts included).
- No inline scripts or styles, so the site runs under the strict CSP in `deploy/Caddyfile`:
  `default-src 'self'; connect-src 'self' https://api.amanfold.com`.
- The waitlist is double opt-in through the Amanfold server (`POST /v1/waitlist`, see `docs/SERVER.md`). The confirm and leave links carry their token after `#`, so it never reaches a web server log, and the page removes it from the address bar once read. Confirming needs a button press (a POST from script), so mail scanners that open links, even ones that run scripts, do not confirm sign-ups by themselves.
- The API address is the `af-api` meta tag (`API` in `build.py`).

## Pages

| Path | Arabic | |
| --- | --- | --- |
| `/` | `/ar/` | Home: problems we fix, features, security summary, pricing, questions, waitlist |
| `/security/` | `/ar/security/` | Plain-language security explainer, audit status, how to report issues |
| `/privacy/` | `/ar/privacy/` | Privacy notice for the site and waitlist |
| `/get/` | `/ar/get/` | "Get Amanfold": store links (fill in `STORES` in `build.py` as each store approves), linked from the beta invitation email; `noindex` |
| `/beta/confirm/` | `/ar/beta/confirm/` | Opened from the waitlist email |
| `/beta/leave/` | `/ar/beta/leave/` | Leave the waitlist |

Every page links to its twin in the other language, with `hreflang` alternates for search engines. The English logo is used in both languages, per the brand rules.

## Search engines and sharing

`build.py` writes all of this; nothing is hand-edited in `site/`.

- Every indexable page has a canonical URL, `hreflang` alternates (en, ar, x-default), Open Graph and Twitter card tags with the 1200×630 `og.png`, and its alt text in the page's language (`og_image_alt` in `i18n.py`).
- Pages marked `noindex` (404, waitlist confirm and leave) get no canonical or alternates.
- Structured data is a JSON-LD block in `<head>`: Organization, WebSite, SoftwareApplication with the plan prices, and FAQPage (built from the same questions shown on the page) on the home page; TechArticle and breadcrumbs on Security; WebPage and breadcrumbs on Privacy. A JSON-LD block is data, never executed, so the strict CSP still holds.
- `sitemap.xml` lists both languages with their alternates. `robots.txt` blocks nothing, so crawlers can read the `noindex` on the waitlist pages.
- `site.webmanifest`, the 192/512 app icons and the Safari pinned-tab icon come from `brand/app-icon/`.
- Keep titles under about 60 characters and descriptions under about 160, in both languages.
