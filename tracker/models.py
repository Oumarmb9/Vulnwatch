# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Database models for VulnWatch.

    User (one) --> Watch (many)   a product a user monitors
    Watch (one) --> CVE (many)    vulnerabilities found for that product

Each CVE carries its own remediation status (open / mitigated / accepted),
so the status is tracked per product the user watches.
"""

from django.conf import settings
from django.db import models


class Watch(models.Model):
    """A product (and optional vendor) that a user wants CVE alerts for."""

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="watches"
    )
    vendor = models.CharField(max_length=100, blank=True, help_text="Optional, e.g. apache")
    product = models.CharField(max_length=100, help_text="e.g. log4j, openssl, django")
    created_at = models.DateTimeField(auto_now_add=True)
    last_synced = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["product"]
        constraints = [
            models.UniqueConstraint(
                fields=["owner", "vendor", "product"], name="unique_watch_per_owner"
            )
        ]

    @property
    def keyword(self):
        """The search phrase sent to the NVD API."""
        return f"{self.vendor} {self.product}".strip()

    def __str__(self):
        return self.keyword


class CVE(models.Model):
    """One vulnerability that matched a watched product."""

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"
        NONE = "NONE", "None"
        UNKNOWN = "UNKNOWN", "Not yet scored"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        MITIGATED = "mitigated", "Mitigated"
        ACCEPTED = "accepted", "Risk accepted"

    watch = models.ForeignKey(Watch, on_delete=models.CASCADE, related_name="cves")
    cve_id = models.CharField("CVE ID", max_length=30)
    description = models.TextField(blank=True)
    severity = models.CharField(
        max_length=10, choices=Severity.choices, default=Severity.UNKNOWN
    )
    score = models.FloatField(null=True, blank=True)
    published = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.OPEN)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-score", "-published"]
        verbose_name = "CVE"
        constraints = [
            models.UniqueConstraint(fields=["watch", "cve_id"], name="unique_cve_per_watch")
        ]

    BADGES = {
        "CRITICAL": "text-bg-danger",
        "HIGH": "text-bg-warning",
        "MEDIUM": "text-bg-info",
        "LOW": "text-bg-secondary",
    }

    @property
    def badge(self):
        """Bootstrap badge class for this CVE's severity."""
        return self.BADGES.get(self.severity, "text-bg-light")

    @property
    def nvd_url(self):
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"

    def __str__(self):
        return self.cve_id
