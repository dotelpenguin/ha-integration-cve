"""Diagnostics for CVE Tracker."""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from .const import CONF_API_KEY
from .coordinator import CveTrackerConfigEntry


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: CveTrackerConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    coordinator = entry.runtime_data
    data = coordinator.data
    return {
        "data": async_redact_data(dict(entry.data), {CONF_API_KEY}),
        "options": dict(entry.options),
        "has_api_key": coordinator.client.has_api_key,
        "last_update_success": coordinator.last_update_success,
        "last_exception": repr(coordinator.last_exception),
        "last_http_status": coordinator.client.last_status,
        "last_url": coordinator.client.last_url,
        "snapshot": None
        if data is None
        else {
            "fetched_at": data.fetched_at,
            "window_start": data.window_start,
            "window_end": data.window_end,
            "raw_count": data.raw_count,
            "matching": len(data.cves),
            "requests": data.requests,
            "warnings": data.warnings,
            "top": [c.as_dict() for c in data.top(coordinator.top_n)],
        },
    }
