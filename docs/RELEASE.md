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
   - `SHA256SUMS`
4. It attaches them to a **draft** pre-release. Check it, then upload each file
   to its store (store text and privacy answers: `docs/STORE-LISTINGS.md`).
5. Publish the GitHub release once the stores have accepted the build.

The Android `versionCode` comes from the tag (`1.2.3` → `10203`), so each
tag must be higher than the last. The server image is built separately on
every push to `main` (`server-image.yml`) and deployed from the server
thread.

iOS and Safari builds need the Apple Developer account; they are not in this
workflow yet.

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
