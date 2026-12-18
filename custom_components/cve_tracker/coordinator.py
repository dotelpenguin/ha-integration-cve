"""Data update coordinator for CVE Tracker."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import CveFilter, CveSnapshot, NvdAuthError, NvdClient, NvdError, NvdRateLimitError
from .const import (
    CONF_KEV_ONLY,
    CONF_KEYWORD,
    CONF_LOOKBACK_DAYS,
    CONF_MIN_SCORE,
    CONF_SCAN_INTERVAL,
    CONF_SORT,
    CONF_TOP_N,
    DEFAULT_LOOKBACK_DAYS,
    DEFAULT_MIN_SCORE,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SORT,
    DEFAULT_TOP_N,
    DOMAIN,
    EVENT_NEW_CVE,
    MAX_LOOKBACK_DAYS,
    MAX_SCAN_INTERVAL,
    MAX_TOP_N,
    MIN_LOOKBACK_DAYS,
    MIN_SCAN_INTERVAL,
    MIN_TOP_N,
    SORT_OPTIONS,
)

_LOGGER = logging.getLogger(__name__)

type CveTrackerConfigEntry = ConfigEntry[CveTrackerCoordinator]


def _clamp(value: Any, low: int, high: int, default: int) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def scan_interval_minutes(entry: ConfigEntry) -> int:
    """Configured refresh interval, clamped to the allowed range."""
    return _clamp(
        entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
        MIN_SCAN_INTERVAL,
        MAX_SCAN_INTERVAL,
        DEFAULT_SCAN_INTERVAL,
    )


def top_n(entry: ConfigEntry) -> int:
    """Configured number of CVEs to expose."""
    return _clamp(entry.options.get(CONF_TOP_N, DEFAULT_TOP_N), MIN_TOP_N, MAX_TOP_N, DEFAULT_TOP_N)


def cve_filter(entry: ConfigEntry) -> CveFilter:
    """Build the filter from the entry's options."""
    opts = entry.options
    try:
        min_score = max(0.0, min(10.0, float(opts.get(CONF_MIN_SCORE, DEFAULT_MIN_SCORE))))
    except (TypeError, ValueError):
        min_score = DEFAULT_MIN_SCORE
    sort_by = opts.get(CONF_SORT, DEFAULT_SORT)
    return CveFilter(
        min_score=min_score,
        lookback_days=_clamp(
            opts.get(CONF_LOOKBACK_DAYS, DEFAULT_LOOKBACK_DAYS),
            MIN_LOOKBACK_DAYS,
            MAX_LOOKBACK_DAYS,
            DEFAULT_LOOKBACK_DAYS,
        ),
        known_exploited_only=bool(opts.get(CONF_KEV_ONLY, False)),
        keyword=(opts.get(CONF_KEYWORD) or "").strip() or None,
        sort_by=sort_by if sort_by in SORT_OPTIONS else DEFAULT_SORT,
    )


class CveTrackerCoordinator(DataUpdateCoordinator[CveSnapshot]):
    """Polls NVD for recent high-risk CVEs."""

    config_entry: CveTrackerConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        entry: CveTrackerConfigEntry,
        client: NvdClient,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(minutes=scan_interval_minutes(entry)),
        )
        self.client = client
        self.filter = cve_filter(entry)
        self.top_n = top_n(entry)
        self._seen_top: set[str] | None = None

    async def _async_update_data(self) -> CveSnapshot:
        try:
            snapshot = await self.client.async_get_snapshot(self.filter)
        except NvdAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except NvdRateLimitError as err:
            hint = "" if self.client.has_api_key else " Adding a free NVD API key raises the limit."
            raise UpdateFailed(f"{err}; will retry next interval.{hint}") from err
        except NvdError as err:
            raise UpdateFailed(str(err)) from err

        self._fire_new_cve_events(snapshot)
        return snapshot

    def _fire_new_cve_events(self, snapshot: CveSnapshot) -> None:
        """Fire an event for each CVE that newly entered the top N.

        Nothing fires on the first refresh after setup or restart, so a reload
        does not replay the whole list.
        """
        top = snapshot.top(self.top_n)
        if self._seen_top is not None:
            for item in top:
                if item.cve_id not in self._seen_top:
                    self.hass.bus.async_fire(
                        EVENT_NEW_CVE,
                        {"entry_id": self.config_entry.entry_id, **item.as_dict()},
                    )
        # Remember everything that has been in the top N while it is still in
        # the window, so a CVE bouncing in and out of the top N fires once.
        still_listed = {c.cve_id for c in snapshot.cves}
        previous = self._seen_top or set()
        self._seen_top = (previous & still_listed) | {c.cve_id for c in top}
