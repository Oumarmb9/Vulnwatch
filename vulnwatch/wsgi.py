# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""WSGI entry point (used by gunicorn in production)."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vulnwatch.settings")

application = get_wsgi_application()
