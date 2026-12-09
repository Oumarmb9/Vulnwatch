# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""MCP server that exposes VulnWatch to an AI agent (Claude Code) as tools.

Built on the same FastMCP pattern as Mini Project 7, but instead of wrapping a
remote REST API it loads Django and works directly with VulnWatch's own
database through the same services module the website uses. The agent acts as
one VulnWatch user, named by the VULNWATCH_USER environment variable.

Register with Claude Code (see README):
    claude mcp add vulnwatch --env VULNWATCH_USER=<username> -- python <path>/mcp_server/server.py
"""

import os
import sys
from pathlib import Path

# Make the project importable no matter which folder Claude Code starts us in.
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vulnwatch.settings")
# FastMCP calls our (synchronous) tools from inside its asyncio event loop.
# Django blocks ORM queries there by default; this single-user stdio server is
# the documented case where allowing it is safe.
os.environ.setdefault("DJANGO_ALLOW_ASYNC_UNSAFE", "true")

import django  # noqa: E402

django.setup()

from django.contrib.auth import get_user_model  # noqa: E402
from mcp.server.fastmcp import FastMCP  # noqa: E402

from tracker import services  # noqa: E402
from tracker.models import CVE, Watch  # noqa: E402
from tracker.nvd import NVDError, fetch_cves  # noqa: E402

mcp = FastMCP("vulnwatch")


def _user():
    """The VulnWatch account this agent manages."""
    username = os.environ.get("VULNWATCH_USER", "")
    if not username:
        raise RuntimeError("Set VULNWATCH_USER to the VulnWatch username the agent should manage.")
    try:
        return get_user_model().objects.get(username=username)
    except get_user_model().DoesNotExist:
        raise RuntimeError(f"No VulnWatch user named '{username}'. Register in the web app first.")


def _cve_dict(cve):
    return {
        "cve_id": cve.cve_id,
        "product": str(cve.watch),
        "severity": cve.severity,
        "score": cve.score,
        "status": cve.status,
        "published": cve.published.date().isoformat() if cve.published else None,
        "description": cve.description[:300],
        "url": cve.nvd_url,
    }


@mcp.tool()
def list_watchlist() -> list[dict] | str:
    """List the products on my VulnWatch watchlist with CVE totals and open counts."""
    try:
        user = _user()
        return [
            {
                "product": w.product,
                "vendor": w.vendor,
                "total_cves": w.cves.count(),
                "open_cves": w.cves.filter(status=CVE.Status.OPEN).count(),
                "last_synced": w.last_synced.isoformat() if w.last_synced else None,
            }
            for w in user.watches.all()
        ]
    except Exception as exc:  # report, don't crash the server
        return f"Error: {exc}"


@mcp.tool()
def search_cves(product: str, vendor: str = "", limit: int = 10) -> list[dict] | str:
    """Look up the newest CVEs for any product directly from the NVD, without saving them.

    Use this to check a product before deciding to add it to the watchlist.
    """
    try:
        keyword = f"{vendor} {product}".strip()
        return fetch_cves(keyword, limit=limit)
    except (NVDError, ValueError) as exc:
        return f"Error: {exc}"


@mcp.tool()
def add_watch(product: str, vendor: str = "") -> dict | str:
    """Add a product to my watchlist and immediately fetch its newest CVEs from NVD."""
    try:
        user = _user()
        product, vendor = product.strip().lower(), vendor.strip().lower()
        if not product:
            return "Error: product is required."
        watch, created = Watch.objects.get_or_create(owner=user, vendor=vendor, product=product)
        new = services.sync_watch(watch)
        return {"product": str(watch), "already_watched": not created, "new_cves": new,
                "total_cves": watch.cves.count()}
    except (NVDError, RuntimeError) as exc:
        return f"Error: {exc}"


@mcp.tool()
def sync_watchlist() -> dict | str:
    """Refresh every product on my watchlist from NVD. Returns new CVEs found per product."""
    try:
        user = _user()
        results = {}
        for watch in user.watches.all():
            try:
                results[str(watch)] = services.sync_watch(watch)
            except NVDError as exc:
                results[str(watch)] = f"failed: {exc}"
        return results
    except RuntimeError as exc:
        return f"Error: {exc}"


@mcp.tool()
def get_prioritized_findings(limit: int = 10, min_severity: str = "") -> list[dict] | str:
    """My open CVEs ranked by CVSS score, most urgent first.

    Optionally only include min_severity and above (CRITICAL, HIGH, MEDIUM, LOW).
    """
    try:
        findings = services.prioritized_findings(_user(), limit=limit, min_severity=min_severity or None)
        return [_cve_dict(cve) for cve in findings]
    except RuntimeError as exc:
        return f"Error: {exc}"


@mcp.tool()
def set_remediation_status(cve_id: str, status: str) -> str:
    """Set a CVE on my watchlist to open, mitigated, or accepted (risk accepted)."""
    try:
        user = _user()
        status = status.strip().lower()
        if status not in CVE.Status.values:
            return f"Error: status must be one of {', '.join(CVE.Status.values)}."
        cves = CVE.objects.filter(watch__owner=user, cve_id=cve_id.strip().upper())
        if not cves.exists():
            return f"Error: {cve_id} is not on your watchlist."
        updated = cves.update(status=status)
        return f"{cve_id.upper()} marked {status} ({updated} record(s) updated)."
    except RuntimeError as exc:
        return f"Error: {exc}"


if __name__ == "__main__":
    mcp.run()  # stdio transport, launched by Claude Code
