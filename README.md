# Restic Backup Manager

A self-hosted web frontend and cron scheduler for [restic](https://restic.net/), written in Rust and designed to run in a Docker container with host directories mounted in for backup.

## Features

- **Restic Repository Management**: Local paths, S3/MinIO, Backblaze B2, SFTP, REST servers, and Rclone backends. Repository passwords and backend credentials (e.g., `AWS_ACCESS_KEY_ID`, `B2_ACCOUNT_KEY`) are encrypted at rest in SQLite using AES-256-GCM. Supports `init`, connection testing, `stats`, `check` (metadata or `--read-data`), `prune`, and `unlock`.
- **Scheduled Backups & Retention**: Built-in 5-field cron scheduler (plus `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`) with next-run preview, overlap protection, manual runs, cancellation, full restic backup flags (tags, hostname override, `--exclude`, `--iexclude`, `--exclude-caches`, `--exclude-if-present`, `--exclude-larger-than`, `--one-file-system`, `--skip-if-unchanged`, compression, read concurrency, pack size, upload/download limits, extra args), and automatic post-backup `restic forget` retention policies (`--keep-last/hourly/daily/weekly/monthly/yearly/within`, `--group-by`, `--prune`).
- **Mapped Container Path Picker**: Browse directories mapped under `BACKUP_ROOTS` (default `/sources`) directly from the web UI when configuring backup jobs.
- **Snapshots & Content Explorer**: List snapshots with tag/host filters, browse snapshot directory trees with breadcrumbs and filtering, download individual files directly via `restic dump`, restore files/folders via `restic restore`, or forget snapshots.
- **Authentication & Passkeys**:
  - Username & password login using Argon2id password hashing and `HttpOnly` SQLite-backed session cookies.
  - On first start, automatically creates the `admin` account with a cryptographically random 24-character password written to the server logs.
  - Native WebAuthn/FIDO2 **Passkey** registration and passwordless sign-in (supports ES256, EdDSA, and RS256; discoverable credentials only).
  - Multi-user admin management.

## Quick Start (Docker Compose)

1. Edit `docker-compose.yml` to mount the host paths you want to back up under `/sources` (read-only recommended):

   ```yaml
   volumes:
     - ./data:/data
     - ./backups:/backups
     - /path/on/host/photos:/sources/photos:ro
     - /path/on/host/documents:/sources/documents:ro
   ```

2. Build and start the container:

   ```bash
   docker compose up -d --build
   ```

3. Retrieve the randomly generated first-start `admin` password from the logs:

   ```bash
   docker compose logs restic-backup-manager
   ```

   Look for the startup banner:

   ```text
   ======================================================================
   FIRST START: Initial admin account created!
     Username: admin
     Password: <random-24-char-password>
   Sign in and change this password. The web UI asks for a new one.
   ======================================================================
   ```

4. Open `http://localhost:8080` and sign in. The UI asks you to replace the generated password before you continue. Then add a repository, and configure your backup schedules.

## Configuration (Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `BIND_ADDR` | `0.0.0.0:8080` | Listen address and port |
| `DATA_DIR` | `./data` (`/data` in Docker) | Directory for SQLite DB, `secret.key`, and default restic cache |
| `DATABASE_URL` | `sqlite://<DATA_DIR>/manager.db?mode=rwc` | SQLite connection string |
| `RESTIC_BIN` | `restic` | Path to `restic` executable |
| `RESTIC_CACHE_DIR` | `<DATA_DIR>/restic-cache` | Restic cache directory |
| `BACKUP_ROOTS` | `/sources` if it exists, else none | Colon-separated root paths that the UI path picker can browse. If there are none, the path picker is empty. |
| `ALLOW_UNRESTRICTED_PATHS` | `false` | Allow browsing outside `BACKUP_ROOTS` |
| `ADMIN_USERNAME` | `admin` | Initial admin username created on first start |
| `ADMIN_PASSWORD` | *(random)* | Optional fixed initial admin password of at least 12 characters. If unset, the server generates a random password and logs it. |
| `APP_SECRET_KEY` | *(auto-generated)* | Optional 64-hex-char (32-byte) key for encrypting stored repository secrets |
| `WEBAUTHN_RP_ID` | *(unset, passkeys disabled)* | WebAuthn Relying Party ID, for example `backups.example.com`. Required for passkeys. |
| `WEBAUTHN_RP_ORIGIN` | *(unset, passkeys disabled)* | Exact origin that users open in the browser, for example `https://backups.example.com`. Required for passkeys. |
| `WEBAUTHN_RP_NAME` | `Restic Backup Manager` | Display name shown during Passkey registration |
| `COOKIE_SECURE` | `true` if `WEBAUTHN_RP_ORIGIN` starts with `https://`, else `false` | Marks the session cookie `Secure`. Set `true` when serving over HTTPS. |
| `TRUST_PROXY_HEADERS` | `false` | Set `true` only behind a reverse proxy that sets `X-Forwarded-For`. The login rate limit then uses the last address in that header instead of the TCP peer address. |
| `SESSION_TTL_HOURS` | `168` (7 days) | Session lifetime in hours |
| `SCHEDULER_INTERVAL_SECS` | `15` | How often the scheduler checks for due cron jobs |

## Login rate limit

The server rejects password logins with status 429 after 5 failed attempts for one username, or 20 failed attempts from one client address, within 15 minutes. A successful login resets the count for that username. One client address can start 30 passkey sign-ins per minute. The counts are held in memory, so a restart clears them.

Behind a reverse proxy, every request comes from the proxy's address. Set `TRUST_PROXY_HEADERS=true` so that the per-address limit applies to each client separately.

## Enable passkeys

Passkeys are disabled until you set both `WEBAUTHN_RP_ID` and `WEBAUTHN_RP_ORIGIN`. If only one is set, the server exits at startup with an error. The server never derives these values from request headers.

Browsers require HTTPS or `localhost` for WebAuthn. Behind a reverse proxy that terminates TLS, set:

```yaml
environment:
  WEBAUTHN_RP_ID: "backups.example.com"
  WEBAUTHN_RP_ORIGIN: "https://backups.example.com"
  COOKIE_SECURE: "true"
```

For local use without TLS, set:

```yaml
environment:
  WEBAUTHN_RP_ID: "localhost"
  WEBAUTHN_RP_ORIGIN: "http://localhost:8080"
```

`WEBAUTHN_RP_ORIGIN` must match the scheme, host, and port in the browser's address bar. A passkey works only for the `WEBAUTHN_RP_ID` it was registered with, so changing that value invalidates existing passkeys.

Sign-in uses discoverable credentials only, so you do not enter a username. Registration requires the authenticator to create a discoverable credential. A hardware security key registered before this requirement existed might hold a non-discoverable credential, which can no longer sign in; register that key again.

## Local Development

```bash
cargo test
cargo run
```

## CI / GitHub Packages

Pushes to `main` or `v*` version tags trigger [.github/workflows/publish.yml](.github/workflows/publish.yml), which runs `cargo test --locked` and publishes a multi-architecture (`linux/amd64`, `linux/arm64`) Docker image to GitHub Container Registry (`ghcr.io/<owner>/<repo>`).

