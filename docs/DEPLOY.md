# Deploying the Amanfold server

This puts the sync server ([SERVER.md](SERVER.md)) and the website live on
`api.amanfold.com` and `amanfold.com`, on one small Linux server.

> **Beta, not independently audited.** See [SECURITY.md](SECURITY.md).

## What runs where

```text
           internet
              │  443 (HTTPS, HTTP/3)   80 (redirect + certificate checks)
        ┌─────▼──────────────────────────────────────────────┐
        │ Caddy   api.amanfold.com → server:8080              │
        │         amanfold.com     → site/ (static files)     │
        │         www.amanfold.com → redirect to amanfold.com │
        ├────────────────────────────────────────────────────┤
        │ amanfold-server   (port 8080, not published)        │──► SMTP (Resend)
        │   /data/amanfold.db  (SQLite, ciphertext + emails)  │
        ├────────────────────────────────────────────────────┤
        │ backup   hourly snapshot → restic (encrypted) ──────│──► Backblaze B2
        └────────────────────────────────────────────────────┘    or Storage Box
```

Everything is in [`deploy/`](../deploy):

| File | |
| --- | --- |
| `compose.yaml` | The three services. The server container is read-only, has no Linux capabilities and listens only on the host's loopback (`127.0.0.1:8080`). Caddy uses the host network so it sees every client's real IPv4 and IPv6 address (rate limits depend on it); its admin API is off. The backup container keeps only the capabilities it needs. |
| `server.Dockerfile` | Builds the server into a distroless image (no shell, runs as uid 65532). CI publishes it as `ghcr.io/dream1438/amanfold-server`. |
| `Caddyfile` | Automatic Let's Encrypt certificates, HSTS, strict CSP, the same security headers on errors and redirects. **No access log**: we keep no record of who connects. |
| `backup/` | Hourly `sqlite3 .backup`, integrity check, `restic` upload (encrypted before it leaves the server), retention 48 hourly / 30 daily / 12 weekly / 24 monthly, daily read-back check, optional health-check ping. |
| `env.example` | Every setting, with examples. Copied to `.env` on the server. |
| `cloud-init.yaml` | First-boot setup for Hetzner or DigitalOcean: SSH keys only, firewall (22, 80, 443), automatic security updates, fail2ban, Docker. |
| `scripts/prepare-host.sh` | The same as `cloud-init.yaml`, for hosts without a cloud-config box (Hostinger VPS). |
| `scripts/install.sh` | First start: creates the server keys and backup password, then starts everything. Never overwrites existing secrets. |
| `scripts/update.sh` | Backup, pull the new image, restart. |
| `scripts/restore.sh` | List snapshots, or restore one. |

The workflow `.github/workflows/server-image.yml` builds the images and runs
the whole stack on every change (API and site through Caddy over IPv4 and
IPv6, a real backup, failed and successful restores). Only pushes to `main`
publish the server image, with signed build provenance.

## Monthly cost (beta)

| | Choice | Cost |
| --- | --- | --- |
| Server | Hostinger VPS KVM 1 (1 vCPU, 4 GB, 50 GB) or Hetzner Cloud CX23 (2 vCPU, 4 GB, 40 GB) | about $5–7 at first (Hostinger, higher on renewal) or €4–5 (Hetzner) |
| Email | Resend free tier (3,000 emails/month, 100/day) | €0, then $20 for 50,000 |
| Backups | Backblaze B2 (a few GB) or Hetzner Storage Box BX11 (1 TB) | under €0.10, or about €3.20 |
| Certificates | Let's Encrypt via Caddy | €0 |
| Monitoring | UptimeRobot + healthchecks.io free plans | €0 |
| Domain | amanfold.com at Hostinger (already paid) | — |

## Step by step

Steps marked **you** need your own accounts or payment. Never paste a
password, API key or the server's secrets into a chat; they go only into the
provider's website or the server's `.env` file.

### 1. Create an SSH key (you, once, on your computer)

macOS / Linux terminal, or Windows PowerShell:

```sh
ssh-keygen -t ed25519 -C "eslam-amanfold"
```

Press Enter to accept the location and choose a passphrase. Your **public**
key is in `~/.ssh/id_ed25519.pub`; that one is safe to paste into the host's
website.

### 2. Create the server (you)

**Hetzner Cloud** (recommended): console.hetzner.cloud → New project
"Amanfold" → Add server.

* Location: Falkenstein or Nuremberg (Germany), or Helsinki.
* Image: **Ubuntu 26.04 LTS** (24.04 LTS also works). Type: **Shared vCPU, x86, CX23**.
* Networking: public IPv4 and IPv6.
* SSH keys: add the public key from step 1.
* Backups: optional (+20%); our own off-site backups already cover the data.
* Cloud config: paste the whole of [`deploy/cloud-init.yaml`](../deploy/cloud-init.yaml).
* Name: `amanfold-1`. Create, and note the IPv4 and IPv6 addresses.

Also add a Hetzner **Firewall** allowing inbound TCP 22, 80, 443 and UDP 443
only, applied to the server.

**DigitalOcean**: the same, with a Basic $6 Droplet, Ubuntu 26.04 LTS, your SSH
key, and `cloud-init.yaml` under *Advanced options → Add initialization scripts*.

**Hostinger VPS** (same account as the domain):

1. hostinger.com → **VPS** → choose **KVM 1** (1 vCPU, 4 GB RAM, 50 GB
   disk), which is plenty for the beta. KVM 2 only if you expect thousands
   of active users. A 12- or 24-month term keeps the price low; check the
   renewal price on the checkout page.
2. During setup:
   * **Location**: a European data center (Netherlands, Germany, France,
     Lithuania or the UK, whichever is offered). Europe is a good middle
     point for users in the Middle East, Africa and Europe, and EU privacy
     law suits a password manager.
   * **Operating system**: *Plain OS* → **Ubuntu 26.04 LTS** (24.04 LTS also works). Not a control
     panel, not "Docker" or "Coolify" templates, and no "application".
   * **Root password**: let your password manager generate a long one and
     save it there. You will rarely need it.
   * **SSH key**: paste the public key from step 1 (or later under
     *VPS → Settings → SSH keys*).
   * Malware scanner (Monarx): fine to leave on.
3. hPanel → **VPS → Security → Firewall** → create a firewall named
   `amanfold` with *accept* rules for TCP 22, TCP 80, TCP 443 and UDP 443
   (everything else is dropped), and **activate** it for this VPS.
4. Note the VPS's **IPv4** and **IPv6** addresses on the VPS overview page.
5. Log in: on your computer, `ssh root@<IPv4>`. Or, without any setup,
   use **VPS → Browser terminal** in hPanel. Then run:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/dream1438/amanfold/main/deploy/scripts/prepare-host.sh | sh
   ```

   It turns on the server's own firewall, automatic security updates and
   fail2ban, installs Docker, and fetches the setup files to
   `/opt/amanfold`. If your SSH key is installed it also turns off password
   logins.
6. Optional: *VPS → Snapshots & backups* lets you take a snapshot before a
   big change. Our own hourly backups (step 6) are what protect the data.

Then continue with step 3. Your domain is already at Hostinger, so the DNS
records go in the same hPanel.

### 3. Point the domain at the server (you, at Hostinger)

hPanel → **Domains** → amanfold.com → **DNS / Nameservers** → *DNS records*
(the domain must be using Hostinger's nameservers, which is the default).
Delete the existing `A`, `AAAA` and `CNAME` records for `@`, `www` and `api`
(Hostinger's parking page), then add:

| Type | Name | Points to / Value | TTL |
| --- | --- | --- | --- |
| A | `api` | server IPv4 | 3600 |
| AAAA | `api` | server IPv6 | 3600 |
| A | `@` | server IPv4 | 3600 |
| AAAA | `@` | server IPv6 | 3600 |
| CNAME | `www` | `amanfold.com` | 3600 |
| CAA | `@` | `0 issue "letsencrypt.org"` | 3600 |
| CAA | `@` | `0 issue "sectigo.com"` | 3600 |
| CAA | `@` | `0 iodef "mailto:<your email>"` | 3600 |

The CAA records mean only Let's Encrypt (and ZeroSSL, Caddy's fallback, which
uses Sectigo) may issue certificates for amanfold.com: a second line of
defence against a forged certificate for the API.

Check after a few minutes: `nslookup api.amanfold.com` shows the server IP.

### 4. Log in to the server

```sh
ssh root@<server IPv4>
```

### 5. Set up email (you)

**Hostinger Email** (simplest if your domain is at Hostinger, and what the
beta uses): hPanel → **Emails** → amanfold.com → **Create email account**
`no-reply@amanfold.com`. Give it a long random password whose only symbols
are `-` `_` `.` or `~` (other symbols would need URL escaping). Hostinger
adds its own MX, SPF and DKIM records automatically. Add the DMARC record
below. In step 7 the setting is:

```
AMANFOLD_SMTP_URL=smtps://no-reply%40amanfold.com:<password>@smtp.hostinger.com:465
```

Hostinger limits how many emails a mailbox may send per day. That is plenty
for a beta, but move to a sending service such as Resend before a big launch.

**Or Resend:**

resend.com → sign up → **Domains → Add domain** `amanfold.com`, region
**EU (Ireland)** if the server is in Europe. Resend shows about four records;
add each one in Hostinger DNS exactly as shown (they look like this):

| Type | Name | Value |
| --- | --- | --- |
| TXT | `resend._domainkey` | `p=MIGfMA0G…` (DKIM key, copy from Resend) |
| MX | `send` | `feedback-smtp.eu-west-1.amazonses.com`, priority 10 |
| TXT | `send` | `v=spf1 include:amazonses.com ~all` |

Then add a DMARC policy so nobody else can send mail as amanfold.com (this
matters for a password manager, since phishers love to impersonate one):

| Type | Name | Value |
| --- | --- | --- |
| TXT | `_dmarc` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` |

Click **Verify** in Resend. Then **API Keys → Create**, permission *Sending
access*, domain amanfold.com. Copy the key straight into `.env` in step 7.

If you later add mailboxes at amanfold.com (for example Hostinger Email for
`support@`), add that provider's MX, SPF and DKIM records too; the ones
above do not conflict with them.

### 6. Set up backup storage (you)

**Backblaze B2** (recommended): backblaze.com → B2 Cloud Storage →
**Create bucket**:

* Name `amanfold-backups`, **Private**, region **EU Central**.
* **Object Lock: Enable**. Then open the bucket's *Object Lock* settings →
  default retention **Compliance**, **30 days**.
* *Lifecycle settings*: **Keep prior versions for this number of days: 31**.

Object Lock is what protects the backups if the server itself is ever taken
over: the server's key can add backups and hide old ones, but nobody, not
even you or Backblaze, can delete any version for 30 days. Restic keeps
working normally; its deletions become hidden versions that the lifecycle
rule cleans up after the lock expires. Storage grows by about a month of
history, which at beta size is still pennies.

Then **Application Keys → Add**: access to `amanfold-backups` only, *Read and
Write*. Note the endpoint shown on the bucket (for example
`s3.eu-central-003.backblazeb2.com`), the keyID and the applicationKey.

**Or Google Drive** (free, what the beta uses for now). Set
`RESTIC_REPOSITORY=rclone:gdrive:amanfold-backups` in step 7, then on the
server run `sudo sh scripts/rclone-drive.sh` from `/opt/amanfold/deploy`. It
walks you through connecting Drive. One step runs `rclone authorize "drive"`
on your own computer (Windows: `winget install Rclone.Rclone`), where you
sign in to Google; paste what it prints back into the server terminal. The
scope `drive.file` means the server can only see the files it created.

Backups are encrypted by restic before they leave the server, so Google
only stores unreadable data. The catch: **Drive has no Object Lock.**
Someone who took over the server could use its Drive token to delete the
backups. Use Drive for the beta only, and move to B2 with Object Lock (or a
Storage Box with snapshots) before inviting many users. Also keep the
Drive account protected with two-step verification.

**Or Hetzner Storage Box**: order a BX11, enable *SSH support* and
**automatic snapshots** (daily, keep 30), so a compromised server cannot wipe
the history. The install script prints a backup SSH key to add under the
Storage Box's SSH keys.

Optional: healthchecks.io → new check, period 1 hour, grace 2 hours. Copy
its ping URL. You get an email if backups stop. Without it the uptime check
on GitHub (step 9) still opens an issue when the last good backup is more
than 3 hours old.

### 7. Fill in the settings (on the server)

```sh
cd /opt/amanfold/deploy
nano .env
```

Fill in `ACME_EMAIL` (your email), `AMANFOLD_SMTP_URL` as
`smtps://resend:<Resend API key>@smtp.resend.com:465`, the backup settings
from step 6 (`RESTIC_REPOSITORY` with your B2 endpoint and bucket,
`AWS_ACCESS_KEY_ID` = keyID, `AWS_SECRET_ACCESS_KEY` = applicationKey) and
`BACKUP_PING_URL`. Save with Ctrl+O, Enter, Ctrl+X.

### 8. Start (on the server)

```sh
sh scripts/install.sh
```

It prints two things:

* **The backup password.** Save it in your password manager now, and print
  it with your recovery kit. Without it the backups cannot be restored.
* **The OPAQUE public key.** Not secret. Send it to Claude: it gets pinned
  in the browser extension and the mobile apps, so they refuse an impostor
  server.

Check it works:

```sh
curl -s https://api.amanfold.com/v1/server
docker compose ps
docker compose exec backup /usr/local/bin/backup.sh   # first backup now
```

Also keep an offline copy of `secrets/amanfold-secrets.json` (for example as
a secure note in your password manager). It is in every backup, but if both
the server and the backup password were lost, every user would have to
re-pin a new server key.

### 9. Monitoring (you)

uptimerobot.com → **New monitor**, HTTPS, URL
`https://api.amanfold.com/v1/server`, every 5 minutes, keyword
`opaque_public_key`. Add a second for `https://amanfold.com`. You get an
email when either goes down. UptimeRobot also warns before a certificate
expires (Caddy renews 30 days early, so a warning means something is wrong).

GitHub also checks for free (`.github/workflows/uptime.yml`): it opens an
issue, which GitHub emails to you, when the server or website is down or when
backups stop. GitHub delays frequent schedules, in practice to about every 6
hours, so add UptimeRobot if you want to hear about an outage within minutes.

### 10. Make the server image public (you, once)

After the first merge to `main`, GitHub → your profile → **Packages** →
`amanfold-server` → *Package settings* → **Change visibility → Public**.
Until then the server builds the image itself (about 10 minutes).

## Sharing a server with other sites

When nginx on the server already owns ports 80 and 443 (for example a VPS
that also hosts another website), run Amanfold without its own Caddy:

1. Do **not** run `scripts/prepare-host.sh`; the server's own firewall,
   SSH and fail2ban setup stay as they are. Docker must be installed.
2. `sudo git clone https://github.com/dream1438/amanfold.git /opt/amanfold`
3. In `deploy/.env`, set `COMPOSE_PROFILES=` (empty). `ACME_EMAIL` is then
   not needed. Fill in the rest as in step 7.
4. `cd /opt/amanfold/deploy && sudo sh scripts/install.sh` starts the
   server (on `127.0.0.1:8080` only) and backups.
5. Install the nginx site and certificates:

   ```sh
   sudo cp nginx/amanfold.conf /etc/nginx/sites-available/amanfold.conf
   sudo ln -s ../sites-available/amanfold.conf /etc/nginx/sites-enabled/
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx --redirect -d api.amanfold.com -d amanfold.com -d www.amanfold.com
   ```

   The DNS records from step 3 must already point at this server.

The nginx site sets the same headers as the Caddy setup, writes no access
log, and *replaces* `X-Forwarded-For` with the real client address (the
server trusts the rightmost address, so appending would let clients pick
their own rate-limit identity). nginx sees IPv6 clients directly.

### Keeping the other sites safe

Amanfold is capped so it can never take the machine from the other sites
(TERMINAL) however much traffic it gets:

* **CPU and memory ceilings** (`deploy/.env`): `AMANFOLD_CPUS` (default 1)
  and `AMANFOLD_MEM` (default 1g, no swap). Keep them well below the VPS's
  size. Amanfold also gets a lower CPU share than other containers when the
  machine is busy, and the kernel's out-of-memory killer picks Amanfold's
  containers before anything else. Backups are capped at half a CPU and
  768 MB, at the lowest priority.
* **Load shedding.** Past `AMANFOLD_MAX_IN_FLIGHT` requests the server
  answers "busy" at once instead of queueing, so overload costs almost
  nothing.
* **nginx limits** (in `nginx/amanfold.conf`, all named `amanfold_*` so they
  cannot clash with TERMINAL's): 20 requests a second per address with
  bursts of 80, 2 a second (bursts of 20) on sign-in, sign-up, recovery and
  the waitlist, 40 connections per address, and timeouts for slow clients.
  Requests over the limit get `429` from nginx and never reach the server.
* **Disk**: 40 MiB per vault and 256 MiB per account, plus 512 MiB of
  uploads per account per hour.
* Port `127.0.0.1:8080` must be free on the host; check with
  `sudo ss -ltnp | grep 8080` before the first start.

Trade-off: anything that compromises another site on the same machine
reaches the Amanfold server too. Vaults stay end-to-end encrypted, but the
server could be taken offline or its key stolen to impersonate it. Move
Amanfold to its own server before leaving beta.

## Routine work

| Task | Command (in `/opt/amanfold/deploy`) |
| --- | --- |
| Update | `sh scripts/update.sh` |
| Logs | `docker compose logs -f server` |
| Status | `docker compose ps` |
| Backups | `docker compose exec backup restic snapshots` |
| Why a backup failed | `docker compose logs --tail 50 backup` (the lines above `backup: FAILED`) |
| Restore | `sh scripts/restore.sh` (list), `sh scripts/restore.sh latest` |
| Pin an exact build | set `AMANFOLD_IMAGE=ghcr.io/dream1438/amanfold-server@sha256:<digest>` in `.env` (the digest is on the workflow run's summary page), then `docker compose up -d` |
| Invitation counts | `docker compose exec server amanfold-server invite status` |
| Invite the next 50 from the waitlist | `docker compose exec server amanfold-server invite waitlist 50` (add `--dry-run` first to see who) |
| Invite one address (a friend, a store reviewer) | `docker compose exec server amanfold-server invite add someone@example.com` (add `ar` for an Arabic email) |
| Delete an account for someone who cannot sign in | after they confirm from that address: `docker compose exec server amanfold-server account delete someone@example.com --yes` |
| Check an image is genuine | on your computer: `gh attestation verify oci://ghcr.io/dream1438/amanfold-server:latest -R dream1438/amanfold`. It proves the image was built by this repository's workflow from `main`. |

Sign-up is invite-only while `AMANFOLD_SIGNUP=invite` (the default in
`compose.yaml`). Grow the beta in waves: invite a batch, watch CPU and
memory (`docker stats`) for a day or two, then invite the next. Set
`AMANFOLD_SIGNUP=open` and run `docker compose up -d` to let anyone in.

Before every update of the live server, review what changed since the last
deploy: run Claude Code's `/security-review` on the commits between the
deployed build and the one about to go out (for example
`git diff <deployed>..<new>`), and check that CI and the weekly `audit`
workflow are green. Fix anything High or Critical first.

Dependencies: Dependabot opens grouped update pull requests every Monday
(`.github/dependabot.yml`), and the `audit` workflow checks `main` against
the latest advisories each week even when nothing else changed. Merge
security updates promptly, then deploy as above.

Ubuntu installs security updates every night and reboots at 04:00 server
time when a kernel update needs it; the containers come back on their own.

Test a restore at least once a month on a throwaway server: create a new
server from step 2, copy `.env` and `secrets/restic-password`, run
`sh scripts/restore.sh latest`, and sign in with a test account.

## What a stolen server would reveal

The server holds ciphertext only (see SERVER.md). Someone who copies the
whole machine gets: account email addresses, public keys, vault sizes and
sharing relationships, and the server's own key (letting them impersonate the
server to apps that have not pinned it, but not read any vault). They do not
get master passwords, Secret Keys, vault keys or any item. Backups contain the
same and are additionally encrypted with the restic password.

## Not covered yet

* **One server.** If it fails, restore from backup onto a new one (under an
  hour of data loss, because backups are hourly). High availability needs
  Postgres and a shared rate-limit store (SERVER.md, *Limits*).
* **No status page or alerting by SMS**; email alerts only.
* **`AMANFOLD_ALLOWED_ORIGINS`** is passed through for the website's waitlist
  form; it takes effect once the server supports it.
