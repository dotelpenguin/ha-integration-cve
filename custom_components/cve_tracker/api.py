"""NVD (National Vulnerability Database) client and CVE ranking.

This module has no Home Assistant imports so it can be unit-tested on its own.

Data source: the NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities).
NVD records also carry CISA's Known Exploited Vulnerabilities (KEV) data
(``cisaExploitAdd``, ``cisaActionDue`` ...), so one source gives us both the
CVSS risk rating and the "being exploited in the wild" signal.

Per refresh we run, for the lookback window:

* one query per CVSS v3 and v4 severity band that can reach ``min_score``
  (``cvssV3Severity=HIGH`` ...), filtered by publish date;
* one ``hasKev`` query filtered by the date CISA added the CVE to KEV, so an
  older CVE that just started being exploited also shows up.

Results are de-duplicated, filtered by score / keyword / KEV, then ranked.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
import logging
from typing import Any
from urllib.parse import urlencode

import aiohttp
from yarl import URL

from .const import (
    MAX_PAGES_PER_QUERY,
    NVD_API_URL,
    NVD_DETAIL_URL,
    REQUEST_DELAY_NO_KEY,
    REQUEST_DELAY_WITH_KEY,
    REQUEST_TIMEOUT,
    RESULTS_PER_PAGE,
    SEVERITY_BANDS,
    SORT_NEWEST,
    SORT_RISK,
)

_LOGGER = logging.getLogger(__name__)

_NVD_DATE_FMT = "%Y-%m-%dT%H:%M:%S.000"  # NVD assumes UTC when no offset is given.
_DESCRIPTION_MAX = 300

# Preferred metric order when a CVE has several CVSS versions.
_METRIC_KEYS: tuple[tuple[str, str], ...] = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


class NvdError(Exception):
    """Base error."""


class NvdRateLimitError(NvdError):
    """NVD rejected the request because of rate limiting (403/429/503)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"NVD rate-limited the request (HTTP {status})")
        self.status = status


class NvdAuthError(NvdError):
    """The API key was rejected."""


@dataclass(slots=True)
class CveItem:
    """One CVE, flattened for state attributes."""

    cve_id: str
    published: str | None
    last_modified: str | None
    status: str | None
    score: float | None
    severity: str | None
    cvss_version: str | None
    vector: str | None
    description: str
    known_exploited: bool
    kev_added: str | None
    kev_due: str | None
    kev_name: str | None
    kev_action: str | None
    cwes: list[str]
    vendor: str | None
    product: str | None
    url: str

    def as_dict(self) -> dict[str, Any]:
        """Return a plain dict for state attributes."""
        return asdict(self)


@dataclass(slots=True)
class CveFilter:
    """User-configurable filter and ranking."""

    min_score: float = 7.0
    lookback_days: int = 7
    known_exploited_only: bool = False
    keyword: str | None = None
    sort_by: str = SORT_RISK


@dataclass(slots=True)
class CveSnapshot:
    """Ranked, filtered result of one refresh."""

    cves: list[CveItem]
    fetched_at: str
    window_start: str
    window_end: str
    raw_count: int = 0
    requests: int = 0
    warnings: list[str] = field(default_factory=list)

    def top(self, n: int) -> list[CveItem]:
        """Top *n* CVEs in ranked order."""
        return self.cves[:n]

    def latest(self, n: int) -> list[CveItem]:
        """Newest *n* matching CVEs (publish or KEV-add date), whatever the ranking."""
        return sorted(self.cves, key=_recency, reverse=True)[:n]

    @property
    def known_exploited(self) -> list[CveItem]:
        """Matching CVEs that are in CISA KEV, in ranked order."""
        return [c for c in self.cves if c.known_exploited]

    @property
    def highest_score(self) -> float | None:
        """Highest CVSS score among matching CVEs."""
        scores = [c.score for c in self.cves if c.score is not None]
        return max(scores) if scores else None

    def severity_counts(self) -> dict[str, int]:
        """Matching CVEs per severity."""
        counts: dict[str, int] = {}
        for c in self.cves:
            key = (c.severity or "UNKNOWN").lower()
            counts[key] = counts.get(key, 0) + 1
        return counts


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #


def _pick_metric(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None, str | None]:
    """Return (score, severity, version, vector) from an NVD ``metrics`` block.

    Newest CVSS version wins; within a version NVD's own ("Primary") score is
    preferred over the CNA's ("Secondary").
    """
    for key, version in _METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None
        if score is None:
            continue
        return score, (str(severity).upper() if severity else None), version, data.get("vectorString")
    return None, None, None, None


def _english_description(cve: dict[str, Any]) -> str:
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en" and d.get("value"):
            text = " ".join(str(d["value"]).split())
            return text if len(text) <= _DESCRIPTION_MAX else text[: _DESCRIPTION_MAX - 1] + "…"
    return ""


def _cwes(cve: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for d in weakness.get("description") or []:
            value = d.get("value")
            if value and value.startswith("CWE-") and value not in found:
                found.append(value)
    return found


def _vendor_product(cve: dict[str, Any]) -> tuple[str | None, str | None]:
    """First vulnerable CPE as (vendor, product), e.g. ("fortinet", "fortios").

    Only CVEs NVD has analysed carry CPE configurations; new ones may not.
    """
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria") or "").split(":")
                # cpe:2.3:part:vendor:product:version:...
                if len(parts) > 4 and parts[3] not in ("", "*"):
                    product = parts[4] if parts[4] not in ("", "*", "-") else None
                    return parts[3], product
    return None, None


def parse_cve(raw: dict[str, Any]) -> CveItem | None:
    """Turn one ``vulnerabilities[]`` entry into a CveItem."""
    cve = raw.get("cve") if isinstance(raw, dict) else None
    if not isinstance(cve, dict) or not cve.get("id"):
        return None
    cve_id = str(cve["id"])
    score, severity, version, vector = _pick_metric(cve.get("metrics") or {})
    vendor, product = _vendor_product(cve)
    return CveItem(
        cve_id=cve_id,
        published=cve.get("published"),
        last_modified=cve.get("lastModified"),
        status=cve.get("vulnStatus"),
        score=score,
        severity=severity,
        cvss_version=version,
        vector=vector,
        description=_english_description(cve),
        known_exploited=bool(cve.get("cisaExploitAdd")),
        kev_added=cve.get("cisaExploitAdd"),
        kev_due=cve.get("cisaActionDue"),
        kev_name=cve.get("cisaVulnerabilityName"),
        kev_action=cve.get("cisaRequiredAction"),
        cwes=_cwes(cve),
        vendor=vendor,
        product=product,
        url=NVD_DETAIL_URL.format(cve_id=cve_id),
    )


def _recency(c: CveItem) -> str:
    """Later of publish date and KEV-add date (ISO strings sort correctly)."""
    return max(c.kev_added or "", c.published or "")


def severities_for_min_score(min_score: float) -> list[str]:
    """Severity bands that contain at least one score >= *min_score*."""
    return [sev for sev, (_low, high) in SEVERITY_BANDS.items() if high >= min_score]


def _matches_keyword(item: CveItem, keyword: str) -> bool:
    haystack = " ".join(
        filter(None, (item.cve_id, item.description, item.kev_name, item.vendor, item.product))
    ).lower()
    return all(word in haystack for word in keyword.lower().split())


def rank_cves(items: Iterable[CveItem], flt: CveFilter) -> list[CveItem]:
    """De-duplicate, filter and sort.

    ``risk``: known-exploited first, then highest score, then newest
    (KEV-add date or publish date, whichever is later).
    ``newest``: newest first, score as tie-breaker.
    """
    unique: dict[str, CveItem] = {}
    for item in items:
        # Later queries can carry KEV fields the first one lacked: merge.
        prev = unique.get(item.cve_id)
        if prev is None or (item.known_exploited and not prev.known_exploited):
            unique[item.cve_id] = item

    keyword = (flt.keyword or "").strip()
    selected = [
        c
        for c in unique.values()
        if (c.score is not None and c.score >= flt.min_score)
        and (c.status or "").lower() != "rejected"
        and (c.known_exploited or not flt.known_exploited_only)
        and (not keyword or _matches_keyword(c, keyword))
    ]

    if flt.sort_by == SORT_NEWEST:
        selected.sort(key=lambda c: (_recency(c), c.score or 0.0), reverse=True)
    else:
        selected.sort(
            key=lambda c: (c.known_exploited, c.score or 0.0, _recency(c)), reverse=True
        )
    return selected


# --------------------------------------------------------------------------- #
# Fetching
# --------------------------------------------------------------------------- #


def _fmt(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime(_NVD_DATE_FMT)


class NvdClient:
    """Async client for the NVD CVE API 2.0.

    Pass Home Assistant's shared aiohttp session.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        api_key: str | None = None,
        *,
        base_url: str = NVD_API_URL,
        timeout: int = REQUEST_TIMEOUT,
        sleep: Callable[[float], Any] = asyncio.sleep,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._session = session
        self._api_key = (api_key or "").strip() or None
        self._base_url = base_url
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._sleep = sleep
        self._now = now
        self._delay = REQUEST_DELAY_WITH_KEY if self._api_key else REQUEST_DELAY_NO_KEY
        self._requests_made = 0
        self.last_status: int | None = None
        self.last_url: str | None = None

    @property
    def has_api_key(self) -> bool:
        """True if an API key is configured."""
        return self._api_key is not None

    async def _request(self, params: dict[str, Any], flags: Iterable[str] = ()) -> dict[str, Any]:
        """GET one page. *flags* are value-less parameters such as ``hasKev``."""
        if self._requests_made:
            await self._sleep(self._delay)
        self._requests_made += 1

        query = urlencode(params)
        for flag in flags:
            query = f"{query}&{flag}" if query else flag
        url = f"{self._base_url}?{query}"
        self.last_url = url
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        try:
            async with self._session.get(
                URL(url, encoded=True), headers=headers, timeout=self._timeout
            ) as resp:
                self.last_status = resp.status
                if resp.status in (403, 429, 503):
                    raise NvdRateLimitError(resp.status)
                if resp.status in (401, 404) and self._api_key:
                    # NVD answers 404 with a "message" header for a bad key.
                    raise NvdAuthError(
                        resp.headers.get("message") or f"API key rejected (HTTP {resp.status})"
                    )
                if resp.status != 200:
                    raise NvdError(
                        f"Unexpected HTTP {resp.status}: {resp.headers.get('message') or ''}".strip()
                    )
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError) as err:
            raise NvdError(f"Request failed: {err}") from err

        if not isinstance(data, dict):
            raise NvdError("Unexpected response body")
        return data

    async def _query_all(
        self, params: dict[str, Any], flags: Iterable[str] = ()
    ) -> list[dict[str, Any]]:
        """Run one query, following pagination up to MAX_PAGES_PER_QUERY."""
        flags = tuple(flags)
        out: list[dict[str, Any]] = []
        start = 0
        for _ in range(MAX_PAGES_PER_QUERY):
            page = await self._request(
                {**params, "resultsPerPage": RESULTS_PER_PAGE, "startIndex": start}, flags
            )
            vulns = page.get("vulnerabilities") or []
            out.extend(vulns)
            total = int(page.get("totalResults") or 0)
            start += len(vulns)
            if not vulns or start >= total:
                break
        return out

    async def async_validate(self) -> None:
        """Cheap request to check connectivity and the API key."""
        self._requests_made = 0
        end = self._now()
        await self._request(
            {
                "pubStartDate": _fmt(end - timedelta(days=1)),
                "pubEndDate": _fmt(end),
                "resultsPerPage": 1,
            },
            ("noRejected",),
        )

    async def async_get_snapshot(self, flt: CveFilter) -> CveSnapshot:
        """Fetch, filter and rank CVEs for the lookback window."""
        self._requests_made = 0
        end = self._now()
        start = end - timedelta(days=flt.lookback_days)
        window = {"pubStartDate": _fmt(start), "pubEndDate": _fmt(end)}
        raw: list[dict[str, Any]] = []
        warnings: list[str] = []

        severities = severities_for_min_score(flt.min_score)
        if not flt.known_exploited_only:
            for version_param in ("cvssV3Severity", "cvssV4Severity"):
                for severity in severities:
                    try:
                        raw.extend(
                            await self._query_all(
                                {**window, version_param: severity}, ("noRejected",)
                            )
                        )
                    except (NvdRateLimitError, NvdAuthError):
                        raise
                    except NvdError as err:
                        # e.g. a parameter NVD no longer accepts: keep the rest.
                        msg = f"{version_param}={severity}: {err}"
                        _LOGGER.warning("NVD query failed, skipping: %s", msg)
                        warnings.append(msg)

        # CVEs CISA added to KEV in the window, however old the CVE itself is.
        try:
            raw.extend(
                await self._query_all(
                    {"kevStartDate": _fmt(start), "kevEndDate": _fmt(end)},
                    ("hasKev", "noRejected"),
                )
            )
        except (NvdRateLimitError, NvdAuthError):
            raise
        except NvdError as err:
            msg = f"hasKev: {err}"
            _LOGGER.warning("NVD KEV query failed, skipping: %s", msg)
            warnings.append(msg)

        if not raw and warnings:
            raise NvdError("All NVD queries failed: " + "; ".join(warnings))

        items = [item for item in (parse_cve(r) for r in raw) if item is not None]
        return CveSnapshot(
            cves=rank_cves(items, flt),
            fetched_at=end.isoformat(timespec="seconds"),
            window_start=start.isoformat(timespec="seconds"),
            window_end=end.isoformat(timespec="seconds"),
            raw_count=len(raw),
            requests=self._requests_made,
            warnings=warnings,
        )
