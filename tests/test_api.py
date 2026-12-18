"""Parser, ranking and client tests (no network, no Home Assistant)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from cve_standalone.api import (  # type: ignore[import-not-found]
    CveFilter,
    NvdAuthError,
    NvdClient,
    NvdRateLimitError,
    parse_cve,
    rank_cves,
    severities_for_min_score,
)


def nvd_cve(
    cve_id: str,
    *,
    score: float | None = None,
    severity: str | None = None,
    version: str = "31",
    published: str = "2026-12-15T10:00:00.000",
    kev_added: str | None = None,
    description: str = "A vulnerability.",
    status: str = "Analyzed",
) -> dict[str, Any]:
    """Build one NVD ``vulnerabilities[]`` entry."""
    metrics: dict[str, Any] = {}
    if score is not None:
        metrics[f"cvssMetricV{version}"] = [
            {
                "source": "cna@example.com",
                "type": "Secondary",
                "cvssData": {
                    "version": version,
                    "baseScore": score,
                    "baseSeverity": severity,
                    "vectorString": f"CVSS:{version}/AV:N",
                },
            }
        ]
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": published,
        "lastModified": published,
        "vulnStatus": status,
        "descriptions": [
            {"lang": "es", "value": "Una vulnerabilidad."},
            {"lang": "en", "value": description},
        ],
        "metrics": metrics,
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
    }
    if kev_added:
        cve.update(
            cisaExploitAdd=kev_added,
            cisaActionDue="2027-01-05",
            cisaVulnerabilityName="Example RCE",
            cisaRequiredAction="Apply updates.",
        )
    return {"cve": cve}


def test_parse_prefers_newest_cvss_and_primary() -> None:
    raw = nvd_cve("CVE-2026-0001", score=7.5, severity="HIGH")
    raw["cve"]["metrics"]["cvssMetricV40"] = [
        {"type": "Secondary", "cvssData": {"baseScore": 8.0, "baseSeverity": "HIGH"}},
        {"type": "Primary", "cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}},
    ]
    item = parse_cve(raw)
    assert item is not None
    assert (item.score, item.severity, item.cvss_version) == (9.3, "CRITICAL", "4.0")
    assert item.description == "A vulnerability."
    assert item.cwes == ["CWE-787"]
    assert item.url == "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
    assert item.known_exploited is False


def test_parse_vendor_product_from_cpe() -> None:
    raw = nvd_cve("CVE-2026-0003", score=9.8, severity="CRITICAL")
    raw["cve"]["configurations"] = [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"},
    ]}]}]
    item = parse_cve(raw)
    assert item is not None and (item.vendor, item.product) == ("fortinet", "fortios")
    bare = parse_cve(nvd_cve("CVE-2026-0004"))
    assert bare is not None and (bare.vendor, bare.product) == (None, None)


def test_parse_v2_severity_on_metric() -> None:
    raw = nvd_cve("CVE-2010-1", version="2")
    raw["cve"]["metrics"]["cvssMetricV2"] = [
        {"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"baseScore": 10.0}}
    ]
    item = parse_cve(raw)
    assert item is not None and item.severity == "HIGH" and item.score == 10.0


def test_parse_kev_and_unscored() -> None:
    item = parse_cve(nvd_cve("CVE-2026-0002", kev_added="2026-12-16"))
    assert item is not None
    assert item.known_exploited and item.kev_added == "2026-12-16"
    assert item.score is None
    assert parse_cve({"nope": 1}) is None


def test_severities_for_min_score() -> None:
    assert severities_for_min_score(7.0) == ["HIGH", "CRITICAL"]
    assert severities_for_min_score(9.0) == ["CRITICAL"]
    assert severities_for_min_score(6.9) == ["MEDIUM", "HIGH", "CRITICAL"]
    assert severities_for_min_score(0) == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _items() -> list[Any]:
    raws = [
        nvd_cve("CVE-A", score=9.8, severity="CRITICAL", published="2026-12-10T00:00:00.000"),
        nvd_cve("CVE-B", score=7.2, severity="HIGH", published="2026-12-17T00:00:00.000",
                description="Fortinet FortiOS heap overflow"),
        nvd_cve("CVE-C", score=8.1, severity="HIGH", published="2026-12-12T00:00:00.000",
                kev_added="2026-12-14"),
        nvd_cve("CVE-D", score=5.0, severity="MEDIUM"),
        nvd_cve("CVE-E", score=9.9, severity="CRITICAL", status="Rejected"),
        # Same CVE from the KEV query, now with KEV fields: must win the merge.
        nvd_cve("CVE-A", score=9.8, severity="CRITICAL", published="2026-12-10T00:00:00.000",
                kev_added="2026-12-11"),
    ]
    return [parse_cve(r) for r in raws]


def test_rank_risk() -> None:
    ranked = rank_cves(_items(), CveFilter(min_score=7.0))
    assert [c.cve_id for c in ranked] == ["CVE-A", "CVE-C", "CVE-B"]
    assert ranked[0].known_exploited


def test_snapshot_latest() -> None:
    from cve_standalone.api import CveSnapshot  # type: ignore[import-not-found]

    ranked = rank_cves(_items(), CveFilter(min_score=7.0))
    snap = CveSnapshot(cves=ranked, fetched_at="", window_start="", window_end="")
    # Risk order is A, C, B; newest first is B (12-17), C (KEV 12-14), A (KEV 12-11).
    assert [c.cve_id for c in snap.latest(2)] == ["CVE-B", "CVE-C"]


def test_rank_newest_and_filters() -> None:
    assert [c.cve_id for c in rank_cves(_items(), CveFilter(min_score=7.0, sort_by="newest"))] == [
        "CVE-B", "CVE-C", "CVE-A",
    ]
    assert [c.cve_id for c in rank_cves(_items(), CveFilter(min_score=9.0))] == ["CVE-A"]
    assert [c.cve_id for c in rank_cves(_items(), CveFilter(min_score=0, known_exploited_only=True))] == [
        "CVE-A", "CVE-C",
    ]
    assert [c.cve_id for c in rank_cves(_items(), CveFilter(min_score=0, keyword="FortiOS heap"))] == ["CVE-B"]


# --------------------------------------------------------------------------- #
# Client with a fake aiohttp session
# --------------------------------------------------------------------------- #


class FakeResponse:
    def __init__(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._body = body
        self.headers = headers or {}

    async def json(self, content_type: str | None = None) -> Any:
        return self._body

    async def __aenter__(self) -> FakeResponse:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None


class FakeSession:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[tuple[str, dict[str, str]]] = []

    def get(self, url: Any, headers: dict[str, str], timeout: Any) -> FakeResponse:
        url = str(url)
        self.calls.append((url, headers))
        query = urlsplit(url).query
        return self.handler(parse_qs(query, keep_blank_values=True), query)


NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


async def _no_sleep(_: float) -> None:
    return None


def _client(session: FakeSession, key: str | None = None) -> NvdClient:
    return NvdClient(session, key, sleep=_no_sleep, now=lambda: NOW)  # type: ignore[arg-type]


async def test_snapshot_queries_and_paging() -> None:
    def handler(params: dict[str, list[str]], query: str) -> FakeResponse:
        start = int(params["startIndex"][0])
        if params.get("cvssV3Severity") == ["CRITICAL"]:
            # Two pages: totalResults 3, first page returns 2.
            page = [nvd_cve("CVE-1", score=9.8, severity="CRITICAL"),
                    nvd_cve("CVE-2", score=9.1, severity="CRITICAL")] if start == 0 else [
                    nvd_cve("CVE-3", score=9.0, severity="CRITICAL")]
            return FakeResponse(200, {"totalResults": 3, "vulnerabilities": page})
        if "hasKev" in query:
            return FakeResponse(200, {"totalResults": 1, "vulnerabilities": [
                nvd_cve("CVE-2019-9", score=9.0, severity="CRITICAL", kev_added="2026-12-17")]})
        if params.get("cvssV4Severity") == ["CRITICAL"]:
            return FakeResponse(400, None, {"message": "Invalid parameter"})
        return FakeResponse(200, {"totalResults": 0, "vulnerabilities": []})

    session = FakeSession(handler)
    snap = await _client(session).async_get_snapshot(CveFilter(min_score=9.0, lookback_days=7))

    assert [c.cve_id for c in snap.cves] == ["CVE-2019-9", "CVE-1", "CVE-2", "CVE-3"]
    assert snap.requests == 4  # v3 x2 pages, v4 (failed), hasKev
    assert len(snap.warnings) == 1 and "cvssV4Severity=CRITICAL" in snap.warnings[0]
    first_url = session.calls[0][0]
    assert "pubStartDate=2026-12-11T12%3A00%3A00.000" in first_url
    assert "pubEndDate=2026-12-18T12%3A00%3A00.000" in first_url
    assert first_url.endswith("&noRejected")
    kev_url = session.calls[-1][0]
    assert "kevStartDate=2026-12-11T12%3A00%3A00.000" in kev_url and "&hasKev&noRejected" in kev_url
    assert "apiKey" not in session.calls[0][1]


async def test_kev_only_skips_severity_queries() -> None:
    session = FakeSession(lambda p, q: FakeResponse(200, {"totalResults": 0, "vulnerabilities": []}))
    snap = await _client(session, "k").async_get_snapshot(CveFilter(known_exploited_only=True))
    assert snap.requests == 1 and "hasKev" in session.calls[0][0]
    assert session.calls[0][1]["apiKey"] == "k"


async def test_rate_limit_and_auth_errors() -> None:
    session = FakeSession(lambda p, q: FakeResponse(429, None))
    with pytest.raises(NvdRateLimitError):
        await _client(session).async_get_snapshot(CveFilter())

    session = FakeSession(lambda p, q: FakeResponse(404, None, {"message": "Invalid apiKey"}))
    with pytest.raises(NvdAuthError):
        await _client(session, "bad").async_validate()
