# secure-django-review — run log

Output of the `secure-django-review` Agent Skill (`.claude/skills/secure-django-review/SKILL.md`)
run against VulnWatch during development, before the first deployment.

| # | Check | Result | Evidence | Fix if FAIL |
|---|---|---|---|---|
| 1 | DEBUG off by default | PASS | `vulnwatch/settings.py:41` reads `DJANGO_DEBUG`, default `False` | — |
| 2 | No committed secrets | PASS | `settings.py:43` reads `DJANGO_SECRET_KEY`; dev fallback is a random key generated at runtime (`settings.py:49`); `.env` and `db.sqlite3` are git-ignored and not tracked | — |
| 2b | Secret-looking literals | NOTE | `tracker/tests.py` contains throwaway test passwords (`pw-Strong-123`) for fixture users only | none needed |
| 3 | Explicit ALLOWED_HOSTS + secure cookies | PASS | `settings.py:55` from `DJANGO_ALLOWED_HOSTS`, no `"*"`; secure cookies when DEBUG off (`settings.py:154-155`) | — |
| 4 | Private views login-protected | PASS | `dashboard`, `watch_list`, `watch_detail`, `watch_sync`, `watch_delete`, `cve_status` all `@login_required`; `home`, `about`, `register` are intentionally public | — |
| 5 | Owner-scoped lookups (no IDOR) | PASS | `views.py:98,121,129` `get_object_or_404(Watch, pk=pk, owner=request.user)`; `views.py:140` `get_object_or_404(CVE, pk=pk, watch__owner=request.user)`; dashboard queries filter `watch__owner=request.user` | — |
| 6 | State changes are POST + CSRF | PASS | `watch_sync`, `watch_delete`, `cve_status` use `@require_POST`; every `method="post"` form has `{% csrf_token %}` (7/7) | — |
| 7 | Admin exposure | NOTE | `/admin/` routed (`vulnwatch/urls.py:11`) | Use a strong unique superuser password in production; consider login throttling |

**Verdict: Safe to commit.** No failures; two notes.

The same ownership rules are enforced by tests in `tracker/tests.py`
(`AccessControlTests`): another user's watch returns 404, and another user's
status change is rejected.
