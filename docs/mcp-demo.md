# Agentic component — demo runs

Both runs below were made in **Claude Code** on my machine, in the `vulnwatch` project
folder, against the local VulnWatch database (Dec 9, 2026). The website (`runserver`) was
open at the same time, so every change the agent made was visible on the dashboard.

## Setup

```powershell
claude mcp add vulnwatch py "C:\Users\oumar\OneDrive\vulnwatch\mcp_server\server.py" --env VULNWATCH_USER=o_mballo2@mail.fhsu.edu
claude mcp get vulnwatch
```

```
vulnwatch:
  Scope: Local config (private to you in this project)
  Status: √ Connected
  Type: stdio
  Command: py
  Args: C:\Users\oumar\OneDrive\vulnwatch\mcp_server\server.py
  Environment:
    VULNWATCH_USER=o_mballo2@mail.fhsu.edu
```

## Demo 1 — Claude Code driving the MCP server

**Prompt:**

> Use the vulnwatch tools to show my watchlist, add apache log4j to it, then show my five
> most urgent open findings and mark the top one as mitigated.

**What the agent did:** `list_watchlist` → `add_watch("log4j", "apache")` →
`get_prioritized_findings(limit=5)` → `set_remediation_status("CVE-2021-44228", "mitigated")`.

**Result (Claude Code's summary):**

Watchlist before adding Log4j:

| Product | Total CVEs | Open | Last synced |
|---|---|---|---|
| openssl | 20 | 19 | 2026-12-09 |

Added **apache log4j**: 20 CVEs pulled from NVD.

Top 5 most urgent open findings (by CVSS):

| # | CVE | Product | Severity | Score | Status |
|---|---|---|---|---|---|
| 1 | CVE-2021-44228 (Log4Shell) | apache log4j | CRITICAL | 10.0 | **mitigated** (just updated) |
| 2 | CVE-2026-120665 | openssl | CRITICAL | 9.8 | open |
| 3 | CVE-2026-126708 | openssl | CRITICAL | 9.8 | open |
| 4 | CVE-2022-23305 | apache log4j | CRITICAL | 9.8 | open |
| 5 | CVE-2021-45046 | apache log4j | CRITICAL | 9.0 | open |

> I marked CVE-2021-44228 (Log4Shell), the top-ranked finding, as mitigated. The other four
> remain open.

**On the website:** after a refresh, the dashboard showed log4j on the watchlist, one more CVE
in the *Mitigated* bar, and Log4Shell gone from *Most urgent open findings* — the agent and
the web app share one database through `tracker/services.py`.

## Demo 2 — the `secure-django-review` Agent Skill

**Prompt:**

> Use the secure-django-review skill on this project.

Claude Code loaded the skill (`Skill(secure-django-review) — Successfully loaded skill`), read
4 files, and ran 7 shell commands (`git ls-files`, greps for secrets and decorators, a check
of every `<form method="post">` for `{% csrf_token %}`). Its report:

| # | Check | Result | Evidence |
|---|---|---|---|
| 1 | DEBUG off by default | PASS | `settings.py:41` reads `DJANGO_DEBUG`, default `False` |
| 2 | No committed secrets | PASS | `settings.py:43` SECRET_KEY from env; production raises `ImproperlyConfigured` if unset; no `.env`/`db.sqlite3` tracked; only `password=` hits are test fixtures in `tracker/tests.py` |
| 3 | Explicit ALLOWED_HOSTS | PASS | `settings.py:55-63` from `DJANGO_ALLOWED_HOSTS`, no `"*"`; secure cookies when DEBUG off (`:154-155`) |
| 4 | Private views login-protected | PASS | `dashboard`, `watch_list`, `watch_detail`, `watch_sync`, `watch_delete`, `cve_status` all `@login_required`; `home`, `about`, `register` correctly public |
| 5 | Owner-scoped lookups (no IDOR) | PASS | every `get_object_or_404` includes the owner (`views.py:98, 121, 129, 140`); no pk-only lookups |
| 6 | State changes POST + CSRF | PASS | `@require_POST` on sync/delete/status; every POST form has `{% csrf_token %}`; the create-watch POST is handled in a method branch, acceptable because GET only renders the form |
| 7 | Admin exposure | NOTE | `/admin/` routed; recommends a strong superuser password and login throttling (e.g. `django-axes`) |

> **Verdict: Safe to commit.** No FAILs. One NOTE (admin exposure) — informational only,
> matching your accepted-risk stance from the Pentest Week report. I didn't change any files.

The skill reported and left every decision to me, as its instructions require.
