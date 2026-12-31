# Alpha Harness — Private Render Deployment

This deployment runs the FastAPI backend, bundled React/Vite frontend, WebSocket telemetry,
background simulation engine, SQLite operational database, DuckDB catalog, and AES-GCM sealing
key inside a single persistent Docker web service on Render.

Because SQLite, DuckDB, and the background workers are in-process, the service **must** stay
at **1 instance** (`numInstances: 1`) with `--workers 1`.

## Required Render Environment Variables

Configure these in the Render service's **Environment** settings. Never commit secrets to Git.

| Variable | Requirement | Notes |
| --- | --- | --- |
| `ALPHA_HARNESS_ACCESS_USERNAME` | **Required (Secret)** | Private website login username (must not contain `:`) |
| `ALPHA_HARNESS_ACCESS_PASSWORD` | **Required (Secret)** | Long, unique password for private website access |
| `ALPHA_HARNESS_CLOUD` | `1` | Set in `render.yaml` and `Dockerfile` |
| `ALPHA_HARNESS_DATA_DIR` | `/var/lib/alpha-harness` | Persistent disk mount path |
| `ALPHA_HARNESS_ALLOWED_HOSTS` | Comma-separated hostnames | e.g. `alpha-harness.onrender.com` (plus custom domains) |
| `ALPHA_HARNESS_ALLOWED_ORIGINS` | Comma-separated HTTPS origins | e.g. `https://alpha-harness.onrender.com` (no trailing slash) |
| `ALPHA_HARNESS_SESSION_SECRET` | Optional (Secret) | Optional extra HMAC key; defaults to credential + disk-salt derivation |

Render automatically injects `PORT` and `RENDER_EXTERNAL_HOSTNAME`. `RENDER_EXTERNAL_HOSTNAME`
is added to both allowlists automatically; explicit allowlist variables cover custom domains
and subdomain changes.

## Private Access & WebSocket Authentication

- **Fail-closed startup**: If `ALPHA_HARNESS_CLOUD=1` (or `RENDER` is set) and either
  `ALPHA_HARNESS_ACCESS_USERNAME` or `ALPHA_HARNESS_ACCESS_PASSWORD` is missing, startup
  raises `RuntimeError` immediately.
- **Browser & WebSocket compatible**: Signing in at `/_access/login` (via the self-contained
  private access gate served on unauthenticated page visits) issues an `HttpOnly`, `Secure`,
  `SameSite=Lax` HMAC-SHA256 signed session cookie (`ah_access`). Chrome and Edge
  automatically attach this cookie to same-origin `fetch()` calls, static assets, page
  refreshes, and `wss://.../ws` WebSocket handshakes without exposing credentials in URLs or
  requiring custom JavaScript WebSocket headers.
- **HTTPS & Security Headers**: Non-`/healthz` requests arriving over plain HTTP
  (`X-Forwarded-Proto: http`) redirect (`308`) on `GET`/`HEAD` or are refused (`403`) on
  writes. Responses include `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`,
  and `Cache-Control: no-store` on API and auth endpoints.
- **Brute-force protection**: Failed sign-ins are rate-limited per client IP (5 failures / 60s
  with exponential backoff up to 15 minutes) plus a global failure cooldown (25 failures / 60s),
  returning HTTP `429` with `Retry-After`. No passwords, cookies, or `Authorization` headers
  are ever logged.

## Persistent Storage, Encryption, and Backup / Restore

All persistent files live under `ALPHA_HARNESS_DATA_DIR` (`/var/lib/alpha-harness`):

- `harness.db` — SQLite operational database (credentials, cookies, simulation records, tasks,
  studies, trials, preferences, LLM keys).
- `key` — AES-256-GCM master sealing key (`0600`). Created only if absent; never overwritten.
- `catalog.duckdb` — DuckDB analytical catalog (data fields, datasets, alpha PnL series).
- `backups/` — Automatic pre-migration SQLite snapshots created by `VACUUM INTO` before
  version upgrades.
- `.access_salt` — Deployment-persistent salt mixed into private cookie signing (`0600`).

### Manual Backup and Restore Procedure

Never import or overwrite local databases automatically during deploy. Before any risky upgrade
or manual migration, run inside the Render Shell (or against a local `DATA_DIR`):

```bash
# 1. Create a verified backup archive (uses SQLite VACUUM INTO + SHA-256 manifest)
cd /app/backend
uv run --no-sync python -m alpha_harness.backup create \
  --data-dir /var/lib/alpha-harness \
  --output-dir /var/lib/alpha-harness/manual-backups

# 2. Verify archive checksums, 32-byte key, and SQLite PRAGMA integrity_check
uv run --no-sync python -m alpha_harness.backup verify \
  /var/lib/alpha-harness/manual-backups/alpha-harness-backup-YYYYMMDD-HHMMSS.tar.gz

# 3. Restore to a clean target directory (refuses to overwrite existing files unless --force)
uv run --no-sync python -m alpha_harness.backup restore \
  /path/to/alpha-harness-backup-YYYYMMDD-HHMMSS.tar.gz \
  --data-dir /var/lib/alpha-harness
```

Copy the generated `.tar.gz` off-platform for safe storage. Keep `key` paired with `harness.db`:
without the exact matching `key`, sealed BRAIN credentials, cookies, and LLM API keys cannot
be decrypted.

## Manual Deployment Steps (Render)

1. Confirm all CI and Docker image checks pass on `deploy/render-cloud-readiness`.
2. In Render, create a new Blueprint (or Web Service) pointing to
   `https://github.com/Hardik-OG/alpha-harness` on branch `deploy/render-cloud-readiness`.
3. Verify settings from `render.yaml`:
   - Runtime: `docker`, Plan: `standard` (`1c-2g`), Region: `singapore`, Instances: `1`
   - Persistent disk mounted at `/var/lib/alpha-harness` (`10 GB`)
   - Health check path: `/healthz`
   - `autoDeployTrigger: off` (manual deploys only)
4. Enter `ALPHA_HARNESS_ACCESS_USERNAME` and `ALPHA_HARNESS_ACCESS_PASSWORD` as Render secrets.
5. Update `ALPHA_HARNESS_ALLOWED_HOSTS` / `ALPHA_HARNESS_ALLOWED_ORIGINS` if Render assigns a
   different `.onrender.com` subdomain or you attach a custom domain.
6. Trigger the initial deploy manually and watch build + startup logs.
7. Verify over HTTPS in Chrome/Edge:
   - `GET /healthz` returns `200 {"ok": true}`
   - Unauthenticated `GET /` returns `401` private access gate
   - Sign in with private credentials -> SPA loads, WebSocket `/ws` connects (`wss://.../ws`)
   - Deep routes (`/matrix`, `/data`, `/pool/stored`, `/tasks`) survive browser refresh
   - BRAIN sign-in, identity verification popup, catalog sync, and a 1-alpha test simulation work
   - Restart service manually in Render and confirm SQLite, DuckDB, `key`, and session persist.
