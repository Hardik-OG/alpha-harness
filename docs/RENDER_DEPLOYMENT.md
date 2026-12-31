# Alpha Harness — private Render deployment

This deployment keeps the existing FastAPI + bundled React application in one long-running
Docker web service. It deliberately uses one instance and a persistent disk because the app
owns SQLite, DuckDB, an encryption key, WebSocket connections, and background simulation
workers.

## What this changes

- The production image builds the current Vite frontend and serves it from FastAPI.
- Render's persistent disk stores the operational database, analytical catalog, and sealing key.
- HTTP Basic authentication protects every HTTP route except the minimal `/healthz` liveness
  endpoint. The WebSocket endpoint applies the same credentials and checks the browser origin.
- The public GitHub repository contains no website password, BRAIN password, API key, or
  generated database.
- The Render Blueprint has `autoDeploy: false`. Creating the Blueprint does not deploy it.

## Required Render environment secrets

Set these in the Render service's Environment page. Do not commit real values to GitHub.

| Variable | Requirement |
| --- | --- |
| `ALPHA_HARNESS_ACCESS_USERNAME` | Required; website login username, no colon |
| `ALPHA_HARNESS_ACCESS_PASSWORD` | Required; use a unique, long password |
| `ALPHA_HARNESS_CLOUD` | Set to `1` |
| `ALPHA_HARNESS_DATA_DIR` | `/var/lib/alpha-harness` |
| `ALPHA_HARNESS_ALLOWED_HOSTS` | Comma-separated service and custom hostnames |
| `ALPHA_HARNESS_ALLOWED_ORIGINS` | Comma-separated HTTPS origins, no trailing slash |

Render supplies `PORT` and `RENDER_EXTERNAL_HOSTNAME`. The application includes the
Render hostname in its host and WebSocket-origin allowlists automatically; the explicit
allowlist variables are for custom domains and operational clarity.

HTTP Basic authentication is used so the existing React UI does not need a second, divergent
account/session system. The browser prompts for the website credentials on first access.
TLS must remain enabled; never expose this service over plain HTTP.

## Deployment sequence

1. Review and merge the cloud-readiness pull request only after the checks below pass.
2. In Render, create a Blueprint from this repository and select the
   `deploy/render-cloud-readiness` branch for the initial review environment.
3. Confirm the service is in Singapore and the 10 GB persistent disk is attached at
   `/var/lib/alpha-harness`.
4. Add the website username and password as Render secrets. Do not put them in the Blueprint.
5. Confirm the service hostname and add any custom subdomain to both allowlists.
6. Build the image and inspect the build log for missing frontend assets or Python packages.
7. Deploy manually. Do not enable automatic deployment until the release process is proven.
8. Verify `/healthz`, website authentication, BRAIN sign-in, data sync, a small simulation,
   WebSocket telemetry, and persistence across a controlled restart.

## Data and key handling

The mounted disk is the source of truth. Do not run multiple service instances against it:
SQLite and DuckDB are not configured as a multi-host shared database. Back up the entire
`/var/lib/alpha-harness` directory before upgrades and before any disk migration. The
`key` file must be backed up with `harness.db`; without the matching key, stored encrypted
credentials and cookies cannot be decrypted. Restrict access to Render's disk and service
secrets.

The app's SQLite startup migration is additive but may remove known retired columns. Take a
backup before deploying a new application version. Render persistent disks are not a substitute
for off-platform backups.

## Known production constraints to validate

- The service must remain a single instance because the app has in-process workers and local DBs.
- Render persistent disks require a paid service plan and can constrain zero-downtime deploys.
- The current BRAIN identity-verification flow may open a separate browser page; validate this
  on the hosted HTTPS origin.
- Desktop-only routes such as opening a local log folder or BRAIN desktop window are not
  available in a browser-hosted deployment and should report their existing unsupported state.
- The app's current update watcher is designed for its desktop launcher. Cloud deployments
  should use controlled Render deploys, not self-install updates.
- Do not import local data automatically until a tested, encrypted backup/restore procedure
  has been exercised.

## Pre-deployment checklist

- [ ] Docker image builds successfully.
- [ ] Frontend typecheck and production build pass.
- [ ] Backend lint/type checks pass.
- [ ] Website credentials are set as Render secrets.
- [ ] No credentials or local databases are present in the image or Git history.
- [ ] Health endpoint returns only liveness status.
- [ ] Unauthenticated HTTP and WebSocket requests are rejected.
- [ ] Authenticated UI and API requests work over HTTPS.
- [ ] BRAIN login and identity verification work.
- [ ] A small simulation completes and is recorded.
- [ ] SQLite, DuckDB, and the key survive a controlled restart.
- [ ] Backup and restore have been tested.
