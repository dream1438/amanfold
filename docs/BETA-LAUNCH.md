# Public beta launch checklist

What has to be true before Amanfold opens its public beta, who does it, and
where it stands. "Owner" is the person who holds the accounts and signing
keys; everything else is done in pull requests.

Status: ✅ done · 🔧 in a pull request · ⏳ waiting on the owner · ⬜ not started

## 1. Trust and labelling

| | Item | Who |
| --- | --- | --- |
| ✅ | Apps, extension and website say "Beta" and "not yet independently audited" | — |
| ✅ | In-app beta note reworded for a public beta: honest about the missing audit without telling people not to use it | PR |
| ✅ | Internal security reviews done; open items listed in `docs/SECURITY.md` | — |
| ⬜ | Independent audit: paid from first revenue, beta label removed after its findings are fixed | Owner, later |
| ⏳ | Formal trademark search for "Amanfold" (classes 9 and 42) before store listings go public | Owner |

## 2. Legal pages (required by every store)

| | Item | Who |
| --- | --- | --- |
| ✅ | Privacy notice covers the apps, extension, accounts and sync, not only the website | PR |
| ✅ | Terms of service (`/terms/`, English and Arabic) | PR |
| ✅ | Operator (the owner's Dubai LLC, from its trade licence) and governing law (Dubai / UAE) filled into `LEGAL` in `website/build.py` | Done |
| ⏳ | Trade licence lists trading activities only; ask the Dubai Department of Economy and Tourism about adding an IT / online services activity before charging for subscriptions | Owner |
| ⬜ | Native Arabic review of the legal and support pages | Owner or a reviewer they choose |
| ⬜ | Optional: a lawyer reads the terms and privacy notice | Owner |

## 3. Support

| | Item | Who |
| --- | --- | --- |
| ✅ | Support page (`/support/`): contact, bug reports, security reports, lost password, account deletion | PR |
| ✅ | `support@amanfold.com` mailbox created (2026-12-11; the mail plan is a trial that must be renewed before 2027-11-28) | Owner |
| ✅ | Account deletion inside the Android app, iOS app and extension (Apple guideline 5.1.1(v); Google Play account deletion policy) | PR |
| ✅ | Server command to delete an account for someone who can no longer sign in (the support page promises it) | PR |

## 4. Getting people in

| | Item | Who |
| --- | --- | --- |
| ✅ | Waitlist with double opt-in on amanfold.com | — |
| ✅ | Invite-only sign-up mode, so only invited waitlist addresses can create accounts while the beta grows in waves | PR |
| ✅ | `amanfold-server invite waitlist N` sends "you're in" emails in batches (English or Arabic) | — |
| 🔧 | "Get Amanfold" page (`/get/`, `/ar/get/`) for the invitation email button; stores show "Coming soon" until their link is filled into `STORES` in `website/build.py` | PR; links after store approval |
| ⬜ | Update the website FAQ and devices copy once the apps are installable (agreed 2026-11-29) | PR, after store approval |

## 5. Release builds

| | Item | Who |
| --- | --- | --- |
| ✅ | Release workflow: on a `v*` tag, build the extension zips (Chrome, Edge, Firefox) and Android App Bundle, and attach them to a draft GitHub release | — |
| 🔧 | iOS App Store build in the release workflow, signed in CI with an App Store Connect API key (no Mac needed); optional TestFlight upload | PR |
| ✅ | Android targets API 36 (Google Play requirement since 31 August 2026) and native libraries are 16 KB aligned | PR |
| ⏳ | Android upload key: create it once, add it to the repository secrets (steps in `docs/RELEASE.md`) | Owner |
| ⏳ | Apple Developer team ID and App Store Connect API key (Admin role) as repository secrets, for the signed iOS build (steps in `docs/RELEASE.md`) | Owner |
| ⬜ | Real-device testing on at least one Android phone and one iPhone (security item A1) | Owner |

## 6. Store accounts and listings

| | Item | Who |
| --- | --- | --- |
| ✅ | Store listing text, permission justifications and privacy/data-safety answers, English and Arabic (`docs/STORE-LISTINGS.md`) | PR |
| ✅ | Firefox data-collection declaration: email and encrypted vault are sent to our server (was "none") | PR |
| ✅ | Extension screenshots (project files: `extension-screenshots/`) | — |
| ⬜ | Phone screenshots for Play and the App Store (from CI emulator runs) | PR |
| ⏳ | Google Play Console account ($25 once) | Owner |
| ⏳ | Apple Developer Program ($99 a year), as the company (needs the D-U-N-S number, applied for 2026-12-11) | Owner |
| ⏳ | Chrome Web Store developer account ($5 once) | Owner |
| ⏳ | Firefox Add-ons (AMO) and Microsoft Edge Add-ons accounts (free) | Owner |
| ⬜ | Submit: Play internal testing → open testing; TestFlight → App Store; Chrome, Edge, Firefox | Owner presses submit, Claude prepares |

## 7. Payments

The website already says everything is free during the beta, and the terms
say nobody is charged unless they choose a paid plan. Store billing (App
Store, Google Play) and web billing are built before the beta label comes
off, unless the owner decides otherwise.

## 8. Operations on launch day

| | Item | Who |
| --- | --- | --- |
| ✅ | Server live at api.amanfold.com with HTTPS, hourly encrypted backups, uptime and backup alerts (GitHub runs the check about every 6 hours) | — |
| ⬜ | Restore test: restore last night's backup into a scratch container and open a vault | Owner runs, Claude guides |
| ⬜ | Deploy the server with invite-only sign-up switched on (`AMANFOLD_SIGNUP=invite`); remove any `AMANFOLD_INVITE_URL` line from the server `.env` so invitations link to `/get/` | Owner approves in the server thread |
| ⬜ | First invite wave: 50 addresses, watch CPU and memory for 48 hours, then grow | Owner |
