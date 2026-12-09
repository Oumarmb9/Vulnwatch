# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""URL routes for the tracker app."""

from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("about/", views.about, name="about"),
    path("register/", views.register, name="register"),
    path("dashboard/", views.dashboard, name="dashboard"),
    path("watchlist/", views.watch_list, name="watch_list"),
    path("watchlist/<int:pk>/", views.watch_detail, name="watch_detail"),
    path("watchlist/<int:pk>/sync/", views.watch_sync, name="watch_sync"),
    path("watchlist/<int:pk>/delete/", views.watch_delete, name="watch_delete"),
    path("cves/<int:pk>/status/", views.cve_status, name="cve_status"),
]
