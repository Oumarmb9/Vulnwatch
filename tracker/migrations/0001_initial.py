import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="Watch",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("vendor", models.CharField(blank=True, help_text="Optional, e.g. apache", max_length=100)),
                ("product", models.CharField(help_text="e.g. log4j, openssl, django", max_length=100)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("last_synced", models.DateTimeField(blank=True, null=True)),
                (
                    "owner",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="watches",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ["product"],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("owner", "vendor", "product"), name="unique_watch_per_owner"
                    )
                ],
            },
        ),
        migrations.CreateModel(
            name="CVE",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("cve_id", models.CharField(max_length=30, verbose_name="CVE ID")),
                ("description", models.TextField(blank=True)),
                (
                    "severity",
                    models.CharField(
                        choices=[
                            ("CRITICAL", "Critical"),
                            ("HIGH", "High"),
                            ("MEDIUM", "Medium"),
                            ("LOW", "Low"),
                            ("NONE", "None"),
                            ("UNKNOWN", "Not yet scored"),
                        ],
                        default="UNKNOWN",
                        max_length=10,
                    ),
                ),
                ("score", models.FloatField(blank=True, null=True)),
                ("published", models.DateTimeField(blank=True, null=True)),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("open", "Open"),
                            ("mitigated", "Mitigated"),
                            ("accepted", "Risk accepted"),
                        ],
                        default="open",
                        max_length=10,
                    ),
                ),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "watch",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="cves",
                        to="tracker.watch",
                    ),
                ),
            ],
            options={
                "verbose_name": "CVE",
                "ordering": ["-score", "-published"],
                "constraints": [
                    models.UniqueConstraint(fields=("watch", "cve_id"), name="unique_cve_per_watch")
                ],
            },
        ),
    ]
