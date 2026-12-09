# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Views for VulnWatch.

Every page that touches user data is wrapped in @login_required, and every
lookup is scoped to request.user (the ownership check from Pentest Week), so
one user can never see or change another user's watchlist.
"""

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from . import services
from .forms import WatchForm
from .models import CVE, Watch
from .nvd import NVDError


def home(request):
    return render(request, "tracker/home.html")


def about(request):
    return render(request, "tracker/about.html")


def register(request):
    """Create an account, then log the new user straight in."""
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = UserCreationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, "Account created. Add a product to start monitoring.")
            return redirect("watch_list")
    else:
        form = UserCreationForm()
    return render(request, "registration/register.html", {"form": form})


@login_required
def dashboard(request):
    """Summary of the user's exposure: charts plus the most urgent open CVEs."""
    severity = services.severity_counts(request.user)
    status = services.status_counts(request.user)
    my_cves = CVE.objects.filter(watch__owner=request.user)
    context = {
        "watch_count": request.user.watches.count(),
        "cve_count": my_cves.count(),
        "open_count": my_cves.filter(status=CVE.Status.OPEN).count(),
        "urgent_count": my_cves.filter(
            status=CVE.Status.OPEN, severity__in=["CRITICAL", "HIGH"]
        ).count(),
        "top_findings": services.prioritized_findings(request.user, limit=5),
        "newest": my_cves.select_related("watch").order_by("-published")[:5],
        "chart_data": {
            "severity": {"labels": list(severity.keys()), "counts": list(severity.values())},
            "status": {"labels": list(status.keys()), "counts": list(status.values())},
        },
    }
    return render(request, "tracker/dashboard.html", context)


@login_required
def watch_list(request):
    """List watched products, and add a new one (GET shows the form, POST saves)."""
    if request.method == "POST":
        form = WatchForm(request.POST)
        if form.is_valid():
            vendor = form.cleaned_data["vendor"]
            product = form.cleaned_data["product"]
            if Watch.objects.filter(owner=request.user, vendor=vendor, product=product).exists():
                messages.warning(request, "You're already watching that product.")
                return redirect("watch_list")
            watch = form.save(commit=False)
            watch.owner = request.user
            watch.save()
            _sync_with_message(request, watch)
            return redirect("watch_detail", pk=watch.pk)
    else:
        form = WatchForm()

    watches = request.user.watches.all()
    return render(request, "tracker/watch_list.html", {"form": form, "watches": watches})


@login_required
def watch_detail(request, pk):
    """CVEs for one watched product, filterable by severity and status."""
    watch = get_object_or_404(Watch, pk=pk, owner=request.user)
    cves = watch.cves.all()

    severity = request.GET.get("severity", "")
    status = request.GET.get("status", "")
    if severity in CVE.Severity.values:
        cves = cves.filter(severity=severity)
    if status in CVE.Status.values:
        cves = cves.filter(status=status)

    return render(request, "tracker/watch_detail.html", {
        "watch": watch,
        "cves": cves,
        "severity": severity,
        "status": status,
        "severity_choices": CVE.Severity.choices,
        "status_choices": CVE.Status.choices,
    })


@login_required
@require_POST
def watch_sync(request, pk):
    watch = get_object_or_404(Watch, pk=pk, owner=request.user)
    _sync_with_message(request, watch)
    return redirect("watch_detail", pk=watch.pk)


@login_required
@require_POST
def watch_delete(request, pk):
    watch = get_object_or_404(Watch, pk=pk, owner=request.user)
    name = str(watch)
    watch.delete()
    messages.info(request, f'Stopped watching "{name}".')
    return redirect("watch_list")


@login_required
@require_POST
def cve_status(request, pk):
    """Set a CVE's remediation status (open / mitigated / accepted)."""
    cve = get_object_or_404(CVE, pk=pk, watch__owner=request.user)
    new_status = request.POST.get("status", "")
    if new_status in CVE.Status.values:
        cve.status = new_status
        cve.save(update_fields=["status", "updated_at"])
        messages.success(request, f"{cve.cve_id} marked {cve.get_status_display().lower()}.")
    else:
        messages.error(request, "Unknown status.")
    return redirect("watch_detail", pk=cve.watch_id)


def _sync_with_message(request, watch):
    """Sync one watch from NVD and report the result as a flash message."""
    try:
        new = services.sync_watch(watch)
    except NVDError as exc:
        messages.error(request, f"Could not fetch CVEs for {watch}: {exc}")
    else:
        messages.success(request, f"Synced {watch}: {new} new CVE(s).")
