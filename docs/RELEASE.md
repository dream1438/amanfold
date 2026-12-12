# Making a release

Releases are built by GitHub Actions (`.github/workflows/release.yml`), never
on a laptop, so every store package can be traced to a commit.

## Steps

1. Make sure `main` is green.
2. Tag it: `git tag v0.2.0 && git push origin v0.2.0` (or on GitHub: Releases →
   Draft a new release → choose a new tag `v0.2.0` on `main`).
3. The **Release** workflow builds:
   - `amanfold-chrome-0.2.0.zip`: Chrome Web Store and Microsoft Edge Add-ons
   - `amanfold-firefox-0.2.0.zip`: Firefox Add-ons
   - `amanfold-source-0.2.0.zip`: the source, which Firefox Add-ons asks for
   - `amanfold-android-0.2.0.aab`: Google Play (signed with the upload key)
   - `amanfold-ios-0.2.0.ipa`: the App Store (only when the App Store
     Connect secrets below are set; also uploaded to TestFlight if
     `IOS_UPLOAD_TESTFLIGHT` is `true`)
   - `SHA256SUMS`
4. It attaches them to a **draft** pre-release. Check it, then upload each file
   to its store (store text and privacy answers: `docs/STORE-LISTINGS.md`).
5. Publish the GitHub release once the stores have accepted the build.

The Android `versionCode` and the iOS build number come from the tag
(`1.2.3` → `10203`), so each tag must be higher than the last. The server image is built separately on
every push to `main` (`server-image.yml`) and deployed from the server
thread.

The Safari extension is not in this workflow yet.

## Android upload key (owner, once)

Google Play signs the app that people install with its own key (Play App
Signing). We sign uploads with an **upload key**. If it is ever lost or
leaked, Google can replace it, so it is not as precious as the app key, but
keep it private.

On your computer, with Java installed (Android Studio includes it):

```sh
keytool -genkeypair -v -keystore amanfold-upload.jks -alias upload \
  -keyalg RSA -keysize 4096 -validity 10000
```

Choose a strong password (the same one for the store and the key is fine)
and keep the `.jks` file and password in your password manager.

Then add four repository secrets (GitHub → the repository → Settings →
Secrets and variables → Actions → New repository secret):

| Secret | Value |
| --- | --- |
| `ANDROID_UPLOAD_KEYSTORE_B64` | the file, base64: `base64 -w0 amanfold-upload.jks` (macOS: `base64 -i amanfold-upload.jks`; Windows PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("amanfold-upload.jks"))`) |
| `ANDROID_UPLOAD_KEYSTORE_PASSWORD` | the keystore password |
| `ANDROID_UPLOAD_KEY_ALIAS` | `upload` |
| `ANDROID_UPLOAD_KEY_PASSWORD` | the key password |

Without these the workflow still runs, but the App Bundle is unsigned and
Play will refuse it.

## First upload to Google Play

1. Play Console → Create app → name "Amanfold: Password Manager (Beta)",
   app, free.
2. Accept Play App Signing when asked.
3. Fill in the store listing, Data safety, content rating and target
   audience from `docs/STORE-LISTINGS.md`.
4. Testing → Internal testing → create a release → upload the `.aab`.
   New personal developer accounts must run a closed test with at least 12
   testers for 14 days before they can publish to everyone; invite those
   testers to the beta first (`amanfold-server invite add`).

## iOS: building and signing without a Mac (owner, once)

The iOS app is built, signed and (optionally) uploaded by GitHub's macOS
runners. Nobody needs a Mac, a certificate file or a provisioning profile:
Xcode uses an **App Store Connect API key** to register the app and use
Apple's cloud-managed signing certificates. Apple keeps the signing keys;
the repository only holds the API key.

This needs the Apple Developer Program membership (organisation account for
the company) to be active.

1. **Team ID.** developer.apple.com → Account → Membership details → Team
   ID (10 characters).
2. **API key.** App Store Connect → Users and Access → Integrations → App
   Store Connect API → Team Keys → Generate API Key. Name it
   "GitHub release", role **Admin** (cloud signing and registering the App
   Group and AutoFill capability need Admin; App Manager is not enough).
   Download the `.p8` file (Apple lets you download it **once**) and note the
   **Key ID** and the **Issuer ID** shown above the list. Keep the `.p8` in
   your password manager.
3. **Repository secrets** (GitHub → Settings → Secrets and variables →
   Actions → New repository secret):

   | Secret | Value |
   | --- | --- |
   | `APPLE_TEAM_ID` | the Team ID |
   | `APP_STORE_CONNECT_KEY_ID` | the Key ID |
   | `APP_STORE_CONNECT_ISSUER_ID` | the Issuer ID |
   | `APP_STORE_CONNECT_KEY_P8_B64` | the `.p8` file, base64 (Windows PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("AuthKey_XXXX.p8"))`) |

4. **App record.** App Store Connect → Apps → + → New App: platform iOS,
   name "Amanfold: Password Manager", bundle ID `com.amanfold.app` (if it
   is not in the list yet, run the workflow once from Actions → Release →
   Run workflow: the archive step registers it), SKU `amanfold-ios`.
5. **Upload to TestFlight automatically (optional).** Settings → Secrets and
   variables → Actions → Variables → New repository variable
   `IOS_UPLOAD_TESTFLIGHT` = `true`. Tagged releases then upload the build
   to App Store Connect, where it appears under TestFlight after Apple's
   processing (about 15 to 30 minutes). Nothing is submitted for App Review
   until you press Submit in App Store Connect. Without the variable, the
   `.ipa` is only attached to the draft release.

Without the secrets the iOS job prints a warning and the rest of the
release still builds.

### Checking the setup without a release

Actions → Release → Run workflow, with a version such as `0.1.1`. It builds
everything, including the signed `.ipa` (download it from the run's
artifacts), but creates no release and uploads nothing.

### If the iOS job fails

* **"No Accounts" / "not authorized"**: the key is not Admin, or a secret
  has a typo or extra spaces.
* **"Your team has no devices from which to generate a provisioning
  profile"**: Xcode wants one registered device for the development
  signing step of the archive. Add an iPhone in developer.apple.com →
  Certificates, Identifiers & Profiles → Devices (its identifier is in
  Finder or iTunes, or at a UDID website opened on the phone) and run the
  workflow again.
* **App Group or AutoFill errors**: in Identifiers, check that
  `com.amanfold.app` and `com.amanfold.app.autofill` have the App Groups
  capability with `group.com.amanfold.app` and the AutoFill Credential
  Provider capability ticked.
* **"SDK version issue"**: App Store Connect wants a newer Xcode. The job
  picks the newest Xcode 26 on the runner; when Apple raises the minimum
  again, change `runs-on` to the newer `macos-*` image.

### Export compliance

`Info.plist` says `ITSAppUsesNonExemptEncryption = NO`: the app only uses
standard encryption to protect the person's own data and to sign in, which
is exempt, so App Store Connect does not ask the export question on each
build. France may still require a declaration if the app is offered there;
the App Store Connect "App Encryption Documentation" page explains it.

