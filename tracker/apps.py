# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""App configuration for the tracker app."""

from django.apps import AppConfig


class TrackerConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tracker"
    verbose_name = "Vulnerability tracker"
