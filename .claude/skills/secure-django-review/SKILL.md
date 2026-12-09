---
name: secure-django-review
description: Security review of a Django project against the Pentest Week findings (DEBUG on in production, committed SECRET_KEY, open ALLOWED_HOSTS, missing login or ownership checks, state changes over GET). Use when adding or changing a view, model, URL, or setting, or before committing or deploying a Django app.
---

# Secure Django review

A repeatable checklist built from the findings in my INF601 Pentest Week report
(DEBUG = True in production, SECRET_KEY committed to the repo, exposed admin)
plus the ownership check that protected my app. Run every check, then report.

## Checks

1. **DEBUG off by default.** In `settings.py`, `DEBUG` must come from an
   environment variable and default to `False`. FAIL if it is hard-coded `True`.

2. **No committed secrets.** `SECRET_KEY` must come from the environment, with
   no secret literal in the file. Also run `git ls-files` and FAIL if `.env`,
   `db.sqlite3`, or any token file is tracked, and grep the tracked files for
   `SECRET_KEY =`, `api_key`, `token`, and `password` literals.

3. **Explicit ALLOWED_HOSTS.** FAIL if it contains `"*"`. When DEBUG is off,
   `SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE` should be `True`.

4. **Every private view is login-protected.** In each `views.py`, list every
   view function. Any view that reads or changes user data must have
   `@login_required` (or `LoginRequiredMixin`). Public pages (home, about,
   register) are fine without it — say so explicitly.

5. **Every lookup is owner-scoped (no IDOR).** Every `get_object_or_404(...)`
   and `.filter(...)` on user data must include the owner, e.g.
   `get_object_or_404(Watch, pk=pk, owner=request.user)` or
   `filter(watch__owner=request.user)`. FAIL on any lookup by `pk` alone.

6. **State changes are POST + CSRF.** Views that create, update, or delete
   must reject GET (`@require_POST` or a method check), and every `<form
   method="post">` in the templates must contain `{% csrf_token %}`.

7. **Admin exposure.** Note whether `/admin/` is routed. Not a failure on its
   own (see my Pentest Week argument), but recommend a strong superuser
   password and login throttling for production.

## Report format

Reply with a table, one row per check:

| # | Check | Result (PASS / FAIL / NOTE) | Evidence (file:line) | Fix if FAIL |

Then a one-line verdict: "Safe to commit" or "Fix N issue(s) first". Don't
change any files unless I ask — this skill reports, I decide.
