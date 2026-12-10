# VulnWatch — CVE monitoring for the software you actually run

**Oumar Mballo · INF601 Advanced Programming in Python · Final Project · Cybersecurity (MPS in Informatics)**

- **Live site:** <https://vulnwatch-5kkh.onrender.com>
- **Walkthrough recording:** `<your recording link>`

VulnWatch tracks the products in your environment, pulls the newest CVEs for each one from
the NVD (National Vulnerability Database) API, ranks them by CVSS severity on a dashboard, and
lets you mark each one open, mitigated, or risk-accepted. The same watchlist is exposed to an
AI agent through an **MCP server**, and the code was reviewed during development with a
custom **Agent Skill**.

---

## The problem and why it matters

New CVEs are published every day — tens of thousands a year. Enterprise vulnerability
scanners (Tenable, Qualys) answer "what affects me?", but they're expensive, heavy, and built
for organizations with security teams. Students, small teams, and home-lab operators are left
reading raw NVD feeds, which list everything for every product.

VulnWatch answers one focused question: **what's new and dangerous for the software I actually
run?** You list your products once; VulnWatch keeps the newest matching CVEs, sorts them by
severity, and tracks your remediation decisions so nothing urgent gets lost.

## Features

- **Register / log in / log out** with Django's authentication system.
- **Watchlist with a form**: add a product (and optional vendor); VulnWatch immediately
  fetches its newest CVEs from NVD. Remove a product through a Bootstrap **confirmation modal**.
- **Per-product CVE view**: severity badges, CVSS score, publish date, description, link to
  NVD, and filters by severity and status.
- **Remediation tracking**: mark each CVE *Open*, *Mitigated*, or *Risk accepted*.
  Re-syncing from NVD never resets a status.
- **Dashboard**: summary tiles, a severity doughnut chart and a remediation bar chart
  (Chart.js), the most urgent open findings, and the newest disclosures.
- **Django admin** for Watches and CVEs (filters, search, inline CVEs, editable status).
- **MCP server** so Claude Code can list, search, sync, prioritize, and triage the watchlist.
- **Security by default**: login-protected, owner-scoped views; no committed secrets;
  DEBUG off unless explicitly enabled (see *Applying feedback* below).

## Choices

**API: NVD CVE API 2.0 (NIST).** The authoritative public source for CVEs and CVSS scores;
free, no paid plan, and an optional free API key raises the rate limit. It reuses the
`requests` client pattern from Mini Project 1. Two API quirks are handled in
`tracker/nvd.py`:
- NVD returns keyword matches **oldest first** with no sort option, so when there are more
  matches than requested, the client makes a second request starting near the end of the
  results to get the newest ones.
- NVD allows **5 requests per rolling 30 seconds** without a key (50 with a free key). A
  client-side `RateLimiter` tracks recent requests and waits before sending one that would
  exceed the limit, so bursts such as syncing a whole watchlist stay within it. If NVD still
  answers with its rate-limit code (HTTP 403), the client shows a readable message instead
  of crashing.

**Framework: Django.** Built-in auth covers register/login, the ORM and migrations cover the
database, and the admin is a free management interface — which left time for the dashboard and
the agentic layer. Mini Project 6 was also Django.

## Architecture

```
Browser ──► Django views (tracker/views.py) ──┐
                                               ├──► services.py ──► nvd.py ──► NVD API 2.0
Claude Code ──stdio──► MCP server ─────────────┘        │
          (mcp_server/server.py)                         ▼
                                                SQLite: User ─< Watch ─< CVE
```

The web views and the MCP tools both call the **same** `tracker/services.py`, so the website
and the agent behave identically (same sync rules, same ranking).

| File | Role |
|---|---|
| `vulnwatch/settings.py` | Settings; all secrets and DEBUG come from the environment / `.env` |
| `tracker/models.py` | `Watch` (FK → User) and `CVE` (FK → Watch) with severity + remediation status |
| `tracker/nvd.py` | NVD API client: newest-results paging, CVSS v4.0/v3.x/v2 parsing, error handling (no Django imports, unit-testable) |
| `tracker/services.py` | `sync_watch`, `prioritized_findings`, dashboard counts — shared by views and MCP |
| `tracker/views.py` | Pages; every private view `@login_required` and owner-scoped |
| `tracker/templates/` | Bootstrap 5 templates; Chart.js on the dashboard |
| `tracker/tests.py` | Offline tests (NVD mocked): parsing, sync, ranking, access control |
| `mcp_server/server.py` | FastMCP server exposing VulnWatch as tools |
| `.claude/skills/secure-django-review/SKILL.md` | Agent Skill used to review the code |
| `render.yaml` | Render deployment blueprint |

**Pages (7):** Home, About, Register, Log in, Dashboard, Watchlist (form), Product detail.

## Run it locally

Requires Python 3.10+.

```bash
python -m venv venv
venv\Scripts\activate            # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt

copy .env.example .env           # macOS/Linux: cp .env.example .env
```

`.env` (git-ignored) turns DEBUG on for local development. Leave `DJANGO_SECRET_KEY` empty
locally — a random development key is generated automatically.

**Initialize the database and create an admin account:**

```bash
python manage.py makemigrations
python manage.py migrate
python manage.py createsuperuser
```

(`makemigrations` should report "No changes detected" — the migration is committed.)

**Run the development server:**

```bash
python manage.py runserver
```

Open <http://127.0.0.1:8000>, register, and add a product such as `openssl`, or vendor
`apache` + product `log4j`. The admin is at <http://127.0.0.1:8000/admin>.

**Run the tests** (offline — the NVD API is mocked):

```bash
python manage.py test
```

> On Windows, use `py` in place of `python` if `python` isn't on your PATH.

## Deploy (public server)

VulnWatch is deployed on **Render** (free web service) with gunicorn and whitenoise.

1. Push this repo to GitHub.
2. In Render: **New → Blueprint**, select the repo. Render reads `render.yaml`.
3. Fill the prompted values: `DJANGO_SUPERUSER_USERNAME`, `DJANGO_SUPERUSER_PASSWORD`
   (strong and unique), `DJANGO_SUPERUSER_EMAIL`, and optionally `NVD_API_KEY`.
   `DJANGO_SECRET_KEY` is generated by Render; `DJANGO_DEBUG` is `False`.
4. Deploy. The build runs `pip install` + `collectstatic`; each start runs `migrate`, creates
   the superuser if missing, and launches `gunicorn vulnwatch.wsgi:application`.
   Render's hostname is added to `ALLOWED_HOSTS` automatically.

In production (`DEBUG=False`) the app forces HTTPS, uses secure cookies, and refuses to start
without a real `DJANGO_SECRET_KEY`.

> **Note:** Render's free tier uses an ephemeral disk, so the SQLite data resets when the
> service restarts or redeploys. Register a fresh account to try the live site.

## Agentic component

### MCP server (`mcp_server/server.py`)

A FastMCP server (same pattern as Mini Project 7) that loads Django and works on VulnWatch's
own database for one user, set with `VULNWATCH_USER`.

| Tool | What it does |
|---|---|
| `list_watchlist()` | Products on the watchlist with total and open CVE counts |
| `search_cves(product, vendor="", limit=10)` | Live NVD lookup without saving (check a product before adding it) |
| `add_watch(product, vendor="")` | Add a product and fetch its newest CVEs |
| `sync_watchlist()` | Refresh every product from NVD |
| `get_prioritized_findings(limit=10, min_severity="")` | Open CVEs ranked by CVSS, most urgent first |
| `set_remediation_status(cve_id, status)` | Mark a CVE `open`, `mitigated`, or `accepted` |

Each tool returns a readable `Error: ...` message instead of crashing the server (bad user,
NVD rate limit, unknown CVE, invalid status).

**Register with Claude Code** — run from the project folder after creating your account in the
web app (replace the username and the path):

```powershell
# Windows PowerShell: put the command right after the name, with no `--` separator.
# (When Claude Code is installed as a PowerShell script, PowerShell swallows `--`
# and passes `--%` through literally, so the usual form fails.)
claude mcp add vulnwatch py "C:\path\to\vulnwatch\mcp_server\server.py" --env VULNWATCH_USER=yourusername
```

```bash
# macOS / Linux
claude mcp add vulnwatch --env VULNWATCH_USER=yourusername -- python /path/to/vulnwatch/mcp_server/server.py
```

Verify with `/mcp` in Claude Code (`vulnwatch · connected · 6 tools`), then try:

> Use the vulnwatch tools to add apache log4j to my watchlist, show my five most urgent open
> findings, and mark the top one as mitigated.

The status change shows up immediately on the website's dashboard — same database.
A recorded run (Claude Code finding **Log4Shell, CVE-2021-44228** and marking it mitigated)
is in [`docs/mcp-demo.md`](docs/mcp-demo.md).

### Agent Skill (`.claude/skills/secure-django-review/SKILL.md`)

A Claude Code skill that turns my Pentest Week findings into a repeatable review: DEBUG off by
default, no committed secrets, explicit `ALLOWED_HOSTS`, `@login_required` on private views,
owner-scoped lookups (no IDOR), POST + CSRF for state changes, and admin exposure. It reports
a PASS/FAIL table with file:line evidence and never edits code on its own.

Because it lives in `.claude/skills/`, Claude Code discovers it automatically in this project.
Run it with:

> Use the secure-django-review skill on this project.

**How I used it during development:** I ran it before the first deployment (report in
[`docs/security-review.md`](docs/security-review.md)), and again in Claude Code after deploying
(transcript in [`docs/mcp-demo.md`](docs/mcp-demo.md)): six PASS, one NOTE on admin exposure,
verdict "Safe to commit." The access-control rules it checks are also enforced by
`AccessControlTests` in `tracker/tests.py`.

**Why both an MCP server and a skill:** the Hermes Lab comparison confirmed my Week-13 plan.
A skill is portable know-how — a procedure an agent follows the same way every time, in any
harness — which fits a security review. An MCP server exposes an application's live data and
actions as callable tools, which a skill can't do — that fits triaging the watchlist. They're
complementary: the skill packages a procedure; the MCP server exposes the app.

## Applying feedback (iterative development)

- **Mini Project 5 feedback — folder structure (−2):** VulnWatch is a proper package: a
  `vulnwatch` project package plus a `tracker` app, with business logic split into
  `services.py` and the API client in `nvd.py`.
- **Mini Project 5 feedback — AI Usage (−1):** the AI Usage section below lists the specific
  changes made to AI-generated code, not just which tasks used AI.
- **Pentest Week findings against my MP6 site:** DEBUG on in production, a committed
  SECRET_KEY, and an exposed admin. Fixed here by design: DEBUG and SECRET_KEY come from the
  environment (production refuses to start without a key), there's no committed secret
  (not even a dev fallback — a random key is generated at runtime), and a strong superuser
  password is required at deploy time.
- **Quiz feedback (SQL login question):** login uses Django's auth (hashed passwords, ORM
  queries) rather than hand-written SQL, covering both injection and password hashing.
- **Instructor feedback on my outline:** the outline was approved with one action item:
  *"scope the NVD calls to its rate limits."* Applied by (1) adding a client-side
  sliding-window `RateLimiter` in `tracker/nvd.py` that enforces NVD's published limits
  (5 requests / 30 s, or 50 with a key) before each request, so a burst such as the MCP
  `sync_watchlist` tool waits instead of being rejected; (2) capping each sync at 20 results
  and at most two requests; (3) syncing only when the user adds a product or clicks
  *Refresh*, never on page loads; (4) supporting the optional `NVD_API_KEY`; and (5) handling
  NVD's HTTP 403 rate-limit response with a clear message. `RateLimiterTests` in
  `tracker/tests.py` verify the limiter with a simulated clock. The feedback also singled
  out the `secure-django-review` skill; it was built and run as planned (see
  `docs/security-review.md`).
- **Design change from the outline:** the outline listed a separate `RemediationStatus`
  model; I kept status as a field on `CVE` (open / mitigated / accepted) because each CVE has
  exactly one status, so a separate table added a join without adding information.

## Known limitations and next steps

- **Keyword matching is broad.** NVD's `keywordSearch` matches any CVE whose description
  *mentions* the product, so watching `openssl` also returns CVEs in other software that uses
  OpenSSL (for example Mosquitto or a Perl module). Adding the vendor narrows it; the precise
  fix is matching on NVD CPE product identifiers (`cpeName` / `virtualMatchString`), which is
  the next improvement I'd make.
- **Ephemeral data on the free host.** Render's free tier resets SQLite on restart; a
  production deployment would use PostgreSQL.
- **One CVE, several products.** A CVE that matches two watched products is stored (and
  counted) once per product, since remediation status is tracked per product.

## AI Usage

I used Claude through Claude Code as my development harness, per the course AI Use Policy.

**What I decided:** the project concept and the need it addresses; the NVD API and Django;
the features, pages, and data model; the security requirements (taken from my own Pentest
Week findings); the choice to build both an MCP server and an Agent Skill (confirmed in the
Hermes Lab); reusing my Mini Project 7 FastMCP structure; and deploying to Render.

**What AI generated:** the first drafts of the Django code, templates, NVD client, MCP server,
SKILL.md, tests, and this README, from my outline and requirements.

**Design points I reviewed and can explain:**
- NVD returns keyword matches oldest-first with no sort option, so the client requests the
  newest page instead of the first one.
- CVSS parsing handles v4.0/v3.1/v3.0/v2 and prefers NVD's Primary score over third-party
  scores; unscored CVEs sort last instead of breaking the ranking.
- The MCP server sets `DJANGO_ALLOW_ASYNC_UNSAFE`, because FastMCP calls tools inside an
  event loop where Django blocks database access by default.
- The local-development SECRET_KEY is generated at runtime instead of being a committed
  fallback string — the issue I flagged on a classmate's project in Pentest Week.

**Changes I made while testing and deploying:**
- After instructor feedback on the outline, added the client-side NVD `RateLimiter` and its
  tests (the first version only reacted to NVD's 403 after the fact).
- Testing with `openssl` showed keyword search returns CVEs from other products that mention
  OpenSSL; documented it under *Known limitations* with the CPE-based fix.
- Registering the MCP server on Windows: the documented `-- python server.py` form failed
  (`missing required argument` / `unknown option '--%'`) because PowerShell rewrites `--` and
  `--%` when Claude Code is installed as a script; the README now shows the form that works.
- Deployed to Render from `render.yaml`; verified on the live site that registration, NVD
  sync, the dashboard, and `/admin` work, and that an unknown URL returns a plain 404 rather
  than a debug page (the Pentest Week finding).

I tested the app locally and on the live deployment, ran the test suite, and can explain every
part of the code.
