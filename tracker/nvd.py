# INF601 - Advanced Programming in Python
# Oumar Mballo
# Final Project - VulnWatch

"""Client for the NVD (National Vulnerability Database) CVE API 2.0.

Pure Python on purpose -- no Django imports -- so it can be unit-tested and
reused by both the web app and the MCP server. Builds on the requests-client
pattern from Mini Project 1: one function per call, timeouts, and clear errors.

API docs: https://nvd.nist.gov/developers/vulnerabilities
"""

import collections
import time

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = 30  # seconds; NVD can be slow
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}

# NVD's published limits: requests per rolling 30-second window.
LIMIT_WITHOUT_KEY = 5
LIMIT_WITH_KEY = 50
WINDOW_SECONDS = 30.0


class NVDError(Exception):
    """Raised when the NVD API can't be reached or returns an error."""


class RateLimiter:
    """Client-side sliding-window limiter so VulnWatch stays under NVD's limits.

    Before each request, ``wait`` checks how many requests were made in the
    last 30 seconds; if the limit is reached it sleeps until the oldest one
    leaves the window. This prevents bursts (e.g. syncing a whole watchlist)
    from being rejected by NVD in the first place.
    """

    def __init__(self, window=WINDOW_SECONDS, now=time.monotonic, sleep=time.sleep):
        self.window = window
        self.calls = collections.deque()
        self._now = now
        self._sleep = sleep

    def wait(self, max_calls):
        while True:
            current = self._now()
            while self.calls and current - self.calls[0] >= self.window:
                self.calls.popleft()
            if len(self.calls) < max_calls:
                self.calls.append(current)
                return
            self._sleep(self.window - (current - self.calls[0]))


_limiter = RateLimiter()


def fetch_cves(keyword, limit=20, api_key=None, session=None):
    """Return the most recent CVEs matching ``keyword`` as a list of dicts.

    NVD returns keyword matches oldest-first and has no sort parameter, so if
    there are more matches than ``limit`` we make a second request starting
    near the end of the result set to get the newest ones.
    """
    if not keyword or not keyword.strip():
        raise ValueError("A product or keyword is required.")

    limit = max(1, min(int(limit), 200))
    data = _get(
        {"keywordSearch": keyword.strip(), "resultsPerPage": limit},
        api_key,
        session,
    )

    total = data.get("totalResults", 0)
    if total > limit:
        data = _get(
            {
                "keywordSearch": keyword.strip(),
                "resultsPerPage": limit,
                "startIndex": total - limit,
            },
            api_key,
            session,
        )

    return [
        parse_cve(item["cve"])
        for item in data.get("vulnerabilities", [])
        if "cve" in item
    ]


def _get(params, api_key=None, session=None):
    """Make one GET request to the NVD API and return the decoded JSON."""
    http = session or requests
    headers = {"apiKey": api_key} if api_key else {}
    _limiter.wait(LIMIT_WITH_KEY if api_key else LIMIT_WITHOUT_KEY)
    try:
        response = http.get(NVD_URL, params=params, headers=headers, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise NVDError(f"Could not reach the NVD API: {exc}") from exc

    if response.status_code == 403:
        # NVD signals rate limiting with 403.
        raise NVDError(
            "NVD rate limit reached. Wait about 30 seconds and try again, "
            "or set a free NVD_API_KEY."
        )
    if response.status_code != 200:
        raise NVDError(f"NVD API returned HTTP {response.status_code}.")

    try:
        return response.json()
    except ValueError as exc:
        raise NVDError("NVD API returned a response that is not valid JSON.") from exc


def parse_cve(cve):
    """Flatten one NVD ``cve`` object into the fields VulnWatch stores."""
    description = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
        "",
    )
    severity, score = severity_and_score(cve.get("metrics", {}))
    return {
        "id": cve.get("id", ""),
        "description": description,
        "severity": severity,
        "score": score,
        "published": cve.get("published"),
    }


def _pick(entries):
    """Prefer the NVD's own (Primary) score over third-party (Secondary) ones."""
    for entry in entries:
        if entry.get("type") == "Primary":
            return entry
    return entries[0]


def severity_and_score(metrics):
    """Return (SEVERITY, base_score) from a CVE's metrics, newest CVSS first.

    CVSS v3.x and v4.0 keep baseSeverity inside cvssData; v2 keeps it one
    level up. CVEs that haven't been scored yet come back as ("UNKNOWN", None).
    """
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        entries = metrics.get(key)
        if entries:
            data = _pick(entries).get("cvssData", {})
            return _normalize(data.get("baseSeverity")), data.get("baseScore")

    entries = metrics.get("cvssMetricV2")
    if entries:
        entry = _pick(entries)
        return _normalize(entry.get("baseSeverity")), entry.get("cvssData", {}).get("baseScore")

    return "UNKNOWN", None


def _normalize(severity):
    severity = (severity or "").upper()
    return severity if severity in VALID_SEVERITIES else "UNKNOWN"
