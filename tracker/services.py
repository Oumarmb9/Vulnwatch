# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Business logic shared by the web views and the MCP server.

Keeping this in one module means the website and the agent tools behave the
same way: both sync through ``sync_watch`` and both rank findings through
``prioritized_findings``.
"""

from datetime import timezone as dt_timezone

from django.conf import settings
from django.db.models import Count, F
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import CVE
from .nvd import fetch_cves

# Most to least severe; used for ordering and for the dashboard chart.
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]


def _to_aware(value):
    """Turn NVD's timestamp string (UTC, no offset) into an aware datetime."""
    if not value:
        return None
    parsed = parse_datetime(value)
    if parsed is None:
        return None
    if timezone.is_naive(parsed):
        parsed = timezone.make_aware(parsed, dt_timezone.utc)
    return parsed


def sync_watch(watch, limit=20):
    """Pull the newest CVEs for one watched product from NVD and save them.

    Existing CVEs are updated in place and keep their remediation status, so
    re-syncing never wipes out triage work. Returns how many CVEs were new.
    """
    results = fetch_cves(watch.keyword, limit=limit, api_key=settings.NVD_API_KEY)
    new_count = 0
    for item in results:
        _, created = CVE.objects.update_or_create(
            watch=watch,
            cve_id=item["id"],
            defaults={
                "description": item["description"],
                "severity": item["severity"],
                "score": item["score"],
                "published": _to_aware(item["published"]),
            },
        )
        new_count += int(created)
    watch.last_synced = timezone.now()
    watch.save(update_fields=["last_synced"])
    return new_count


def prioritized_findings(user, limit=10, min_severity=None):
    """Open CVEs for this user, highest CVSS score first (unscored last)."""
    findings = CVE.objects.filter(
        watch__owner=user, status=CVE.Status.OPEN
    ).select_related("watch")
    if min_severity:
        min_severity = min_severity.upper()
        if min_severity in SEVERITY_ORDER:
            allowed = SEVERITY_ORDER[: SEVERITY_ORDER.index(min_severity) + 1]
            findings = findings.filter(severity__in=allowed)
    return findings.order_by(F("score").desc(nulls_last=True), "-published")[:limit]


def severity_counts(user):
    """{severity: count} for every CVE on this user's watchlist, in severity order."""
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    rows = CVE.objects.filter(watch__owner=user).values("severity").annotate(n=Count("id"))
    for row in rows:
        counts[row["severity"]] = row["n"]
    return counts


def status_counts(user):
    """{status label: count} for this user's CVEs."""
    counts = {label: 0 for _, label in CVE.Status.choices}
    labels = dict(CVE.Status.choices)
    rows = CVE.objects.filter(watch__owner=user).values("status").annotate(n=Count("id"))
    for row in rows:
        counts[labels[row["status"]]] = row["n"]
    return counts
