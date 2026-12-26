# CyberShield

A self-contained SOC portfolio lab. Follow a fictional sign-in from telemetry through detection, investigation, assignment, resolution and reporting. The app runs offline after installation and needs no paid API or external feed.

![Security dashboard with synthetic activity and severity charts](docs/overview.png)

## Start locally

Use macOS or Linux, Python 3.12 recommended, Node 24 and npm. Run these commands in the project root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm ci
npm run build
.venv/bin/python app.py
```

Open [localhost:5050](http://127.0.0.1:5050). Stop with Ctrl+C. For later starts only the last command is required. Rebuild after frontend changes. For hot reload leave Flask running and use `npm run dev` in another terminal. Vite proxies API requests to Flask.

For Docker, build with `docker build -t cybershield .` and run with `docker run --rm -p 127.0.0.1:5050:10000 cybershield`. This uses a temporary local database. The image serves both the static UI and API through Gunicorn.

## Five-minute investigation

1. In the read-only demo switch the time range and hover over hourly activity. Select a severity to open the full alerts list filtered by severity. Chart ranges affect the overview only. Times display in the browser's local timezone.
2. Start a Security Analyst sandbox. Select **Simulate event** and **Five failed logins**. Search the logs for `alex.demo` and filter by Login failure.
3. In Security alerts open the newest repeated-failure alert. Inspect the triggering event and review the rule explanation. Create an incident, assign an analyst, set Investigating and save a fictional note.
4. Reopen the incident. Resolve it with a note describing the evidence reviewed. Confirm that the linked alert is resolved. Inspect Audit history and download a CSV in Reports.
5. Explore fictional indicators and their related logs. Recheck the SHA-256 baseline in File integrity. Use the workspace button to switch roles by starting a fresh sandbox.

## Architecture

```mermaid
flowchart LR
    UI[React + TypeScript + Recharts] -->|Same-origin REST| API[Flask on Gunicorn]
    API --> Gate[JWT verification and role checks]
    Gate --> Demo[Reproducible viewer snapshot]
    Gate --> Store[SQLAlchemy workspace]
    Store --> DB[(SQLite or PostgreSQL)]
    API --> Rules[Offline simulation and detection]
    API --> Hash[SHA-256 sample verifier]
    Hash --> Samples[agent.conf and policy.conf]
    API --> CSV[CSV reports]
```

```mermaid
sequenceDiagram
    participant A as Analyst
    participant F as Flask
    participant R as Detection rules
    participant D as Workspace row
    A->>F: Simulate five failures
    F->>D: Load by verified JWT subject
    F->>R: Evaluate each event against local history
    R-->>F: High alert with evidence ID
    F->>D: Commit logs, alert and audit entry
    A->>F: Open case, assign and resolve
    F->>D: Save history and linked alert state
    D-->>F: Version check at commit
    F-->>A: Activity entry or conflict
```

- `simulation.py` generates a deterministic day of fictional activity relative to each session. Documentation IP ranges and an invalid domain keep indicators fictional. Suspicious successes from a flagged source or new device are Critical. The fifth failure for the same account and source within 300 seconds is High. Additional failures above that threshold do not create duplicate alerts. A normal success is a negative control. Other rules model role changes, overdue reviews and relay observations.
- `app.py` verifies signed bearer tokens, validates inputs, restricts role actions, scopes every lookup to the current workspace and serves the production build. SQLAlchemy stores one versioned JSON snapshot per sandbox. A concurrent write to a loaded older version returns a conflict. Each write rewrites the snapshot. This deliberately favors small temporary datasets.
- `src/main.tsx` renders the workspace. The rule assistant maps alert types to reasons and defensive actions. Reports export full datasets independently of list filters. Wide tables scroll inside their panels.
- Integrity checks run on state reads, including Recheck. Only the two named files in `samples/` are compared with fixed digests. No API accepts a path. A modified, missing or symlinked sample fails verification. These are on-demand checks. No background watcher, real network probing, uploaded files or external model calls are involved.

## Access and retention

| Capability | Viewer / demo | Security Analyst | Admin |
|---|---|---|---|
| Read, investigate rules, recheck files, export | Yes | Yes | Yes |
| Simulate events, create and edit incidents | No | Yes | Yes |
| Reset own simulation while retaining audit history | No | No | Yes |

JWT authentication grants an anonymous lab session. Anyone can choose a role for a **new** sandbox. The role never grants access to another sandbox. There are no personal accounts or identity verification. Assignments use fictional names. Use fictional notes only. Notes appear in case history and audit exports.

Tokens live in browser session storage. Anyone holding a token can use that session until expiry. Switching workspaces replaces the browser token without revoking earlier copies. Sessions expire after one hour. Expired rows become inaccessible and are deleted when another successful session is created. A local restart without a stable signing key invalidates existing tokens. Reload to return to the demo. Data is a snapshot updated on refresh and mutations, with no live ingest.

## Configuration and Render Free

| Environment variable | Purpose |
|---|---|
| JWT_SECRET | Random signing secret of at least 32 characters. Generated per process locally when absent. Required on Render. Use a secret manager or environment injection. |
| DATABASE_URL | Defaults to sqlite:///cybershield.db under Flask's instance folder. Accepts postgresql:// or postgres:// connection URLs. Use a dedicated empty database with create-table permission. |
| PORT | Container HTTP port, default 10000. Local app.py uses loopback port 5050. |
| TEST_DATABASE_URL | Optional dedicated disposable database for tests. Defaults to in-memory SQLite. Never point at application data. |

The app reads process environment variables directly. Keep environment files, tokens and databases out of version control. To generate a local secret use `python3 -c 'import secrets; print(secrets.token_hex(32))'`.

The included [Render Blueprint](render.yaml) describes a single free Docker web service, generated signing secret, disabled automatic redeploys and a database-aware `GET /health` check. It provisions no database. When ready to publish, review the [Blueprint fields](https://render.com/docs/blueprint-spec) and [free service limits](https://render.com/docs/free) before connecting a repository. Free local storage is ephemeral and idle services may spin down. A restart or redeploy can end SQLite sandboxes early. Supply a separate PostgreSQL URL if persistence across restarts is needed. No deployment is part of local setup.

### Exact Render settings

Use a Docker web service on the Free plan with the repository root as the working directory. [Render builds the Dockerfile](https://render.com/docs/docker) and runs its CMD. Leave both the Build Command and Docker Command overrides empty. The equivalent local build is `docker build -f Dockerfile -t cybershield .`. The UI stage runs `npm ci` then `npm run build`. The Python stage installs requirements and runs as an unprivileged user.

The effective startup command runs under sh.

```sh
exec gunicorn --bind 0.0.0.0:${PORT:-10000} --workers 1 --threads 4 'app:create_app()'
```

Set [health check](https://render.com/docs/health-checks) path to `/health`. Expect HTTP 200 and `{"status":"ok"}`. The Blueprint generates the only required application secret, JWT_SECRET. For manual setup configure it as a secret. Render supplies [PORT](https://render.com/docs/web-services). Leave DATABASE_URL unset for temporary SQLite. Redeploys, restarts and spin-downs discard the local database. Do not set TEST_DATABASE_URL on the service.

## Verification and boundaries

```sh
.venv/bin/python -m pip install ruff==0.17.8
.venv/bin/ruff check *.py
.venv/bin/ruff format --check *.py
.venv/bin/python -m pytest -q
npm run lint
npm run typecheck
npm run build
# With Google Chrome installed and the app running on port 5050
mkdir -p .check
node smoke.mjs
```

Pytest covers authentication, expiry, role restrictions, isolation, detection thresholds, validation, lifecycle transitions, exports and integrity checks. Browser smoke tests check dashboard rendering, page width, incident creation and resolution, navigation and CSV download at 1440, 390 and 320 pixels. Screenshots land in .check. GitHub Actions is configured to lint Python and TypeScript, run SQLite and PostgreSQL tests, build the UI and Docker image, start the container, check health and run Chrome smoke tests.

Local checks passed with SQLite and PostgreSQL 16.2 (26 cases per database), Python 3.9.6 and Node 24. Docker, Python 3.12, hosted Actions and Render remain unverified. This is a portfolio simulation. Before any broader public exposure, add deployment-level request throttling and monitor resource consumption. The sandbox count and event limits are basic capacity controls. The audit stream is application history without independent tamper-proof archival. There are no schema migrations or durable user management.

See the [REST API reference](API.md) for payloads and response semantics.
