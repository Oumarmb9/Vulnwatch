# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Tests for VulnWatch. Run with:  python manage.py test

The NVD API is mocked, so the tests run offline and never hit rate limits.
"""

from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.urls import reverse

from . import services
from .models import CVE, Watch
from .nvd import RateLimiter, parse_cve

FAKE_RESULTS = [
    {"id": "CVE-2026-0001", "description": "critical bug", "severity": "CRITICAL",
     "score": 9.8, "published": "2026-03-01T10:00:00.000"},
    {"id": "CVE-2026-0002", "description": "medium bug", "severity": "MEDIUM",
     "score": 5.3, "published": "2026-04-01T10:00:00.000"},
    {"id": "CVE-2026-0003", "description": "not scored yet", "severity": "UNKNOWN",
     "score": None, "published": "2026-05-01T10:00:00.000"},
]


class NVDParsingTests(TestCase):
    def test_primary_v31_score_is_used(self):
        cve = {
            "id": "CVE-2026-1111",
            "published": "2026-01-01T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "desc"}],
            "metrics": {"cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
                {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            ]},
        }
        parsed = parse_cve(cve)
        self.assertEqual(parsed["severity"], "CRITICAL")
        self.assertEqual(parsed["score"], 9.8)


class RateLimiterTests(TestCase):
    """Instructor feedback on the outline: keep NVD calls within its rate limits."""

    def test_sixth_call_waits_for_the_window(self):
        clock = {"t": 0.0}
        slept = []

        def fake_sleep(seconds):
            slept.append(seconds)
            clock["t"] += seconds

        limiter = RateLimiter(window=30.0, now=lambda: clock["t"], sleep=fake_sleep)
        for _ in range(5):          # 5 calls at t=0: within NVD's no-key limit
            limiter.wait(5)
        self.assertEqual(slept, [])
        limiter.wait(5)             # 6th call must wait until t=30
        self.assertEqual(slept, [30.0])

    def test_calls_spread_out_never_wait(self):
        clock = {"t": 0.0}
        limiter = RateLimiter(window=30.0, now=lambda: clock["t"],
                              sleep=lambda s: self.fail("should not sleep"))
        for _ in range(12):
            limiter.wait(5)
            clock["t"] += 7         # one call every 7 s stays under 5 per 30 s


@mock.patch("tracker.services.fetch_cves", return_value=FAKE_RESULTS)
class SyncTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user("alice", password="pw-Strong-123")
        self.watch = Watch.objects.create(owner=self.user, product="django")

    def test_sync_saves_cves(self, _fetch):
        self.assertEqual(services.sync_watch(self.watch), 3)
        self.assertEqual(self.watch.cves.count(), 3)
        self.assertIsNotNone(Watch.objects.get(pk=self.watch.pk).last_synced)

    def test_resync_keeps_remediation_status(self, _fetch):
        services.sync_watch(self.watch)
        cve = self.watch.cves.get(cve_id="CVE-2026-0001")
        cve.status = CVE.Status.MITIGATED
        cve.save()
        self.assertEqual(services.sync_watch(self.watch), 0)  # nothing new
        cve.refresh_from_db()
        self.assertEqual(cve.status, CVE.Status.MITIGATED)

    def test_prioritized_findings_order(self, _fetch):
        services.sync_watch(self.watch)
        ids = [c.cve_id for c in services.prioritized_findings(self.user)]
        self.assertEqual(ids, ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"])
        high_only = services.prioritized_findings(self.user, min_severity="HIGH")
        self.assertEqual([c.cve_id for c in high_only], ["CVE-2026-0001"])


class AccessControlTests(TestCase):
    """The Pentest Week lesson: every view is login-protected and owner-scoped."""

    def setUp(self):
        self.alice = User.objects.create_user("alice", password="pw-Strong-123")
        self.bob = User.objects.create_user("bob", password="pw-Strong-123")
        self.alice_watch = Watch.objects.create(owner=self.alice, product="openssl")
        self.alice_cve = CVE.objects.create(watch=self.alice_watch, cve_id="CVE-2026-9999")

    def test_dashboard_requires_login(self):
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("login"), response["Location"])

    def test_other_users_watch_is_404(self):
        self.client.login(username="bob", password="pw-Strong-123")
        response = self.client.get(reverse("watch_detail", args=[self.alice_watch.pk]))
        self.assertEqual(response.status_code, 404)

    def test_other_user_cannot_change_status(self):
        self.client.login(username="bob", password="pw-Strong-123")
        response = self.client.post(
            reverse("cve_status", args=[self.alice_cve.pk]), {"status": "mitigated"}
        )
        self.assertEqual(response.status_code, 404)
        self.alice_cve.refresh_from_db()
        self.assertEqual(self.alice_cve.status, CVE.Status.OPEN)

    def test_owner_pages_load(self):
        self.client.login(username="alice", password="pw-Strong-123")
        for name, args in [("dashboard", []), ("watch_list", []),
                           ("watch_detail", [self.alice_watch.pk])]:
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 200, name)
