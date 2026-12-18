"""Config flow and setup tests against a real (test) Home Assistant core."""

from __future__ import annotations

from unittest.mock import patch

import pytest

pytest.importorskip("pytest_homeassistant_custom_component")

from homeassistant import config_entries  # noqa: E402
from homeassistant.core import HomeAssistant  # noqa: E402
from homeassistant.data_entry_flow import FlowResultType  # noqa: E402

from custom_components.cve_tracker.api import (  # noqa: E402
    CveItem,
    CveSnapshot,
    NvdAuthError,
)
from custom_components.cve_tracker.const import DOMAIN  # noqa: E402

USER_INPUT: dict = {
    "name": "Critical CVEs",
    "api_key": "",
    "top_n": 5,
    "min_score": 9.0,
    "lookback_days": 7,
    "known_exploited_only": False,
    "keyword": "",
    "sort_by": "risk",
    "scan_interval": 120,
}

OPTIONS_INPUT = {k: v for k, v in USER_INPUT.items() if k not in ("name", "api_key")}


def _item(cve_id: str, score: float, kev: bool = False) -> CveItem:
    return CveItem(
        cve_id=cve_id, published="2026-12-15T00:00:00.000", last_modified=None,
        status="Analyzed", score=score, severity="CRITICAL", cvss_version="3.1",
        vector=None, description="desc", known_exploited=kev,
        kev_added="2026-12-16" if kev else None, kev_due=None, kev_name=None,
        kev_action=None, cwes=[], vendor="acme", product="widget", url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    )


SNAPSHOT = CveSnapshot(
    cves=[_item("CVE-2026-1", 9.8, kev=True), _item("CVE-2026-2", 9.1)],
    fetched_at="2026-12-18T12:00:00+00:00",
    window_start="2026-12-11T12:00:00+00:00",
    window_end="2026-12-18T12:00:00+00:00",
)


async def test_user_flow_creates_entry_and_entities(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM

    with (
        patch("custom_components.cve_tracker.api.NvdClient.async_validate", return_value=None),
        patch(
            "custom_components.cve_tracker.api.NvdClient.async_get_snapshot",
            return_value=SNAPSHOT,
        ),
    ):
        result = await hass.config_entries.flow.async_configure(result["flow_id"], USER_INPUT)
        await hass.async_block_till_done()

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Critical CVEs"
    assert result["data"] == {"api_key": ""}
    assert result["options"]["min_score"] == 9.0
    assert result["options"]["top_n"] == 5

    top = hass.states.get("sensor.critical_cves_top_cves")
    assert top is not None and top.state == "2"
    assert top.attributes["top_cve"] == "CVE-2026-1"
    assert top.attributes["known_exploited_count"] == 1
    assert len(top.attributes["cves"]) == 2
    assert len(top.attributes["latest"]) == 2
    assert top.attributes["top_n"] == 5
    assert hass.states.get("sensor.critical_cves_known_exploited_cves").state == "1"
    assert hass.states.get("sensor.critical_cves_highest_cvss_score").state == "9.8"
    assert hass.states.get("button.critical_cves_refresh_now") is not None


async def test_user_flow_bad_key(hass: HomeAssistant) -> None:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    with patch(
        "custom_components.cve_tracker.api.NvdClient.async_validate",
        side_effect=NvdAuthError("bad"),
    ):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {**USER_INPUT, "api_key": "nope"}
        )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_api_key"}


async def test_options_flow_reloads(hass: HomeAssistant) -> None:
    with (
        patch("custom_components.cve_tracker.api.NvdClient.async_validate", return_value=None),
        patch(
            "custom_components.cve_tracker.api.NvdClient.async_get_snapshot",
            return_value=SNAPSHOT,
        ),
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": config_entries.SOURCE_USER}
        )
        result = await hass.config_entries.flow.async_configure(result["flow_id"], USER_INPUT)
        await hass.async_block_till_done()
        entry = result["result"]

        result = await hass.config_entries.options.async_init(entry.entry_id)
        assert result["type"] is FlowResultType.FORM
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {**OPTIONS_INPUT, "top_n": 1, "known_exploited_only": True}
        )
        await hass.async_block_till_done()

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options["top_n"] == 1
    assert entry.runtime_data.top_n == 1
    assert entry.runtime_data.filter.known_exploited_only is True
    top = hass.states.get("sensor.critical_cves_top_cves")
    assert len(top.attributes["cves"]) == 1


async def test_card_is_served(hass: HomeAssistant, hass_client) -> None:
    with (
        patch("custom_components.cve_tracker.api.NvdClient.async_validate", return_value=None),
        patch(
            "custom_components.cve_tracker.api.NvdClient.async_get_snapshot",
            return_value=SNAPSHOT,
        ),
    ):
        result = await hass.config_entries.flow.async_init(
            DOMAIN, context={"source": config_entries.SOURCE_USER}
        )
        await hass.config_entries.flow.async_configure(result["flow_id"], USER_INPUT)
        await hass.async_block_till_done()

    client = await hass_client()
    resp = await client.get("/cve_tracker_static/cve-tracker-card.js")
    assert resp.status == 200
    assert "customElements.define(\"cve-tracker-card\"" in await resp.text()
