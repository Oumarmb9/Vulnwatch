# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Top-level URL configuration for VulnWatch."""

from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("django.contrib.auth.urls")),  # login / logout
    path("", include("tracker.urls")),
]
