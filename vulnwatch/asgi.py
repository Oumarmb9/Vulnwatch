# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""ASGI entry point."""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vulnwatch.settings")

application = get_asgi_application()
