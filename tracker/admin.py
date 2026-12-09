# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Django admin configuration for VulnWatch."""

from django.contrib import admin

from .models import CVE, Watch


class CVEInline(admin.TabularInline):
    model = CVE
    extra = 0
    fields = ("cve_id", "severity", "score", "status", "published")
    readonly_fields = ("cve_id", "severity", "score", "published")
    show_change_link = True


@admin.register(Watch)
class WatchAdmin(admin.ModelAdmin):
    list_display = ("product", "vendor", "owner", "cve_count", "last_synced")
    list_filter = ("owner",)
    search_fields = ("product", "vendor", "owner__username")
    inlines = [CVEInline]

    @admin.display(description="CVEs")
    def cve_count(self, obj):
        return obj.cves.count()


@admin.register(CVE)
class CVEAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "watch", "severity", "score", "status", "published")
    list_filter = ("severity", "status", "watch__owner")
    list_editable = ("status",)
    search_fields = ("cve_id", "description", "watch__product")
    date_hierarchy = "published"
