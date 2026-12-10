# Store listings

Text and answers to paste into each store, in English and Arabic. Keep the
facts here in step with the privacy notice (`website/i18n.py`, `priv_sections`)
and `docs/SECURITY.md`. The Arabic name is always two words: أمان فولد.

Links every store asks for:

- Website: https://amanfold.com
- Privacy policy: https://amanfold.com/privacy/ (Arabic: https://amanfold.com/ar/privacy/)
- Terms: https://amanfold.com/terms/
- Support: https://amanfold.com/support/ and support@amanfold.com
- Account deletion (Google Play asks for a web link): https://amanfold.com/support/#delete
- Source code: https://github.com/dream1438/amanfold

Category: Productivity (Play, App Store secondary: Utilities; Chrome:
Productivity / Tools; Firefox: Privacy & Security).

## Shared copy

**Name:** Amanfold: Password Manager (Beta) · أمان فولد: مدير كلمات المرور (تجريبي)

**Short description (80 characters):**

- EN: Passwords and cards, end-to-end encrypted, free on every device. Public beta.
- AR: كلمات المرور والبطاقات، مشفّرة من طرف إلى طرف، مجانًا على كل أجهزتك. نسخة تجريبية.

**Full description (EN):**

> Amanfold keeps your passwords, payment cards, one-time codes and notes safe,
> and fills them in for you on every device, free.
>
> Private by design. Everything is encrypted on your device before it is
> synced. We cannot read your vault, and your master password never leaves
> your device.
>
> Warns you about fake sites. Amanfold only fills a login on the exact site it
> belongs to, and warns you when a site only looks like one you use.
>
> Share with family and teams. Shared vaults with clear roles, and safety
> numbers so you know you are sharing with the right person.
>
> A way back in. Your recovery kit (24 words and a Secret Key) lets you get
> back in if you forget your master password. Nobody else can, not even us.
>
> No ads, no trackers, no analytics. Open source under the Apache License 2.0.
>
> Public beta: Amanfold has been reviewed internally but not yet by an
> independent security auditor. We will publish that audit before the beta
> label comes off. Everything is free during the beta.
>
> In English and Arabic.

**Full description (AR):**

> يحفظ أمان فولد كلمات مرورك وبطاقات الدفع والرموز المؤقتة والملاحظات بأمان،
> ويملؤها لك على كل أجهزتك، مجانًا.
>
> الخصوصية في أساس التصميم. كل شيء يُشفَّر على جهازك قبل مزامنته. لا نستطيع
> قراءة خزنتك، ولا تغادر كلمة مرورك الرئيسية جهازك.
>
> يحذّرك من المواقع المزيّفة. لا يملأ أمان فولد بيانات الدخول إلا في الموقع
> الذي تخصّه تمامًا، وينبّهك حين يشبه موقعٌ موقعًا تستخدمه.
>
> شارك مع عائلتك وفريقك. خزائن مشتركة بأدوار واضحة، وأرقام أمان لتتأكد أنك
> تشارك مع الشخص الصحيح.
>
> طريق للعودة. مجموعة الاسترداد (24 كلمة ومفتاح سري) تعيدك إلى حسابك إن نسيت
> كلمة مرورك الرئيسية. لا يستطيع أحد غيرك ذلك، ولا نحن.
>
> بلا إعلانات ولا تتبّع ولا أدوات تحليل. مفتوح المصدر بموجب رخصة أباتشي 2.0.
>
> نسخة تجريبية عامة: راجعنا أمان فولد داخليًا لكنه لم يخضع بعد لتدقيق أمني
> مستقل. سننشر ذلك التدقيق قبل إزالة وصف "تجريبي". كل شيء مجاني خلال النسخة
> التجريبية.
>
> بالعربية والإنجليزية.

## Privacy answers

These are the same for every store. What leaves the device:

| Data | Sent to our server? | Readable by us? | Why |
| --- | --- | --- | --- |
| Email address | Yes | Yes | Sign-in, codes, security notices |
| Passwords, usernames, sites, notes, one-time codes | Yes, encrypted | No | Sync between your devices and shared vaults |
| Payment cards | Yes, encrypted | No | Sync |
| Device name (e.g. "Pixel 8") | Yes | Yes | Your list of signed-in devices |
| Names of people you invite (email) | Yes | Yes | Shared vault invitations |
| IP address | Seen, not stored | — | Rate limiting in memory |
| Analytics, crash reports, advertising ID, location, contacts | No | — | — |

Data is encrypted in transit (HTTPS with a pinned server key). Users can
delete their account in the app, and by email (support page).

### Google Play, Data safety form

- Does your app collect or share any of the required user data types? **Yes**.
- Is all user data encrypted in transit? **Yes**.
- Do you provide a way for users to request that their data is deleted? **Yes** (in-app and https://amanfold.com/support/#delete).
- Personal info → Email address: **Collected**, not shared. Purpose: Account management, App functionality. Required.
- Financial info → "User payment info" and Personal info → "Other info" (passwords): Google treats data the developer cannot read (end-to-end encrypted) as **not collected**. Declare them only if a reviewer asks; note it in the review notes.
- App activity, App info and performance, Device or other IDs, Location: **Not collected**.
- No data is shared with third parties.

### Apple, App Privacy ("nutrition label")

- Contact Info → Email Address: **Collected**, linked to the user, not used for tracking. Purpose: App Functionality.
- Everything else: **Data Not Collected**. End-to-end encrypted vault contents do not count as collected under Apple's definition.
- Tracking: **No**.
- Account deletion: in the app (Settings → Account → Delete account), required by guideline 5.1.1(v).

### Chrome Web Store, Privacy practices tab

- Single purpose: "Store, fill and sync the user's own passwords, payment cards and one-time codes, end-to-end encrypted."
- Data usage: tick **Personally identifiable information** (email address) and **Authentication information** (stored passwords, sent only end-to-end encrypted). Tick the three certifications (not sold, not used for unrelated purposes, not used for credit).
- Remote code: **No**. All code, including the WebAssembly security core, is in the package.

Permission justifications:

| Permission | Why |
| --- | --- |
| `storage` | Keeps the encrypted vault and settings on the device. |
| `alarms` | Locks the vault after the chosen idle time and clears copied passwords. |
| `webNavigation` | Knows which site a frame belongs to, so logins are only offered on their exact site. |
| `clipboardWrite` | Copies a password or code when the user presses Copy. |
| `offscreen` (Chrome) | Empties the clipboard after a timeout; a service worker cannot do this itself. |
| Host access to all sites | Finds login forms and fills them on any site the user has saved, and warns on look-alike sites. Nothing is read from a page until the user asks to fill, except the site address. |

### Firefox Add-ons

The manifest declares `data_collection_permissions` with the email address
(`personallyIdentifyingInfo`) and the encrypted vault (`authenticationInfo`,
`financialAndPaymentInfo`) as required, because both are sent to our server,
even though the vault is unreadable there. Source upload: AMO asks for the
source of minified code; upload a zip of the repository tag and point to
`extension/README.md` for the build steps.

### Microsoft Edge Add-ons

Same package and answers as Chrome.

## Reviewer notes (all stores)

> Amanfold is a password manager. To test, create an account with any email
> address you can read: we send an 8-digit code. Save the recovery kit when
> asked. A demo account would defeat the end-to-end encryption, so we do not
> provide one; if you prefer, write to support@amanfold.com and we will invite
> a reviewer address.

When invite-only sign-up is on, add each store's reviewer address with
`amanfold-server waitlist add <email>` before submitting.

## Screenshots

- Extension: `extension-screenshots/` in the project files (1280×800 for
  Chrome; Firefox takes any size).
- Phones: still to make, from the CI emulator runs (Play: at least 2, 1080×1920;
  App Store: 6.9" 1320×2868 and 6.5" 1284×2778).
