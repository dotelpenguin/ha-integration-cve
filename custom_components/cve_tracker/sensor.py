"""Sensors for CVE Tracker."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .api import CveItem, CveSnapshot
from .const import LATEST_POOL
from .coordinator import CveTrackerConfigEntry, CveTrackerCoordinator
from .entity import CveTrackerEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: CveTrackerConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the sensors."""
    coordinator = entry.runtime_data
    async_add_entities(
        [
            CveTopSensor(coordinator),
            CveKnownExploitedSensor(coordinator),
            CveHighestScoreSensor(coordinator),
        ]
    )


def _top_summary(item: CveItem | None) -> dict[str, Any]:
    return {
        "top_cve": item.cve_id if item else None,
        "top_score": item.score if item else None,
        "top_severity": item.severity if item else None,
        "top_known_exploited": item.known_exploited if item else None,
        "top_description": item.description if item else None,
        "top_url": item.url if item else None,
    }


class CveTopSensor(CveTrackerEntity, SensorEntity):
    """State = number of CVEs in the window that pass the risk filter.

    Attributes carry the top N (configurable) ranked CVEs for dashboards and
    automations, plus a summary of the #1 entry.
    """

    _attr_translation_key = "top_cves"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "CVEs"
    # Large lists: keep them on the live state, out of the recorder database.
    _unrecorded_attributes = frozenset({"cves", "latest", "top_description"})

    def __init__(self, coordinator: CveTrackerCoordinator) -> None:
        super().__init__(coordinator, "top_cves")

    @property
    def native_value(self) -> int | None:
        if (data := self.coordinator.data) is None:
            return None
        return len(data.cves)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        data: CveSnapshot | None = self.coordinator.data
        if data is None:
            return None
        flt = self.coordinator.filter
        top = data.top(self.coordinator.top_n)
        return {
            **_top_summary(top[0] if top else None),
            "known_exploited_count": len(data.known_exploited),
            "severity_counts": data.severity_counts(),
            "min_score": flt.min_score,
            "lookback_days": flt.lookback_days,
            "known_exploited_only": flt.known_exploited_only,
            "keyword": flt.keyword,
            "sort_by": flt.sort_by,
            "fetched_at": data.fetched_at,
            "top_n": self.coordinator.top_n,
            "cves": [c.as_dict() for c in top],
            # Newest matching CVEs whatever the ranking, for the card's
            # "latest" mode (which can filter further by score).
            "latest": [c.as_dict() for c in data.latest(LATEST_POOL)],
        }


class CveKnownExploitedSensor(CveTrackerEntity, SensorEntity):
    """State = matching CVEs that are in CISA's Known Exploited catalog."""

    _attr_translation_key = "known_exploited"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_native_unit_of_measurement = "CVEs"
    _unrecorded_attributes = frozenset({"cves", "top_description"})

    def __init__(self, coordinator: CveTrackerCoordinator) -> None:
        super().__init__(coordinator, "known_exploited")

    @property
    def native_value(self) -> int | None:
        if (data := self.coordinator.data) is None:
            return None
        return len(data.known_exploited)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if (data := self.coordinator.data) is None:
            return None
        kev = data.known_exploited[: self.coordinator.top_n]
        return {
            **_top_summary(kev[0] if kev else None),
            "cves": [c.as_dict() for c in kev],
        }


class CveHighestScoreSensor(CveTrackerEntity, SensorEntity):
    """State = highest CVSS base score among matching CVEs."""

    _attr_translation_key = "highest_score"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_suggested_display_precision = 1

    def __init__(self, coordinator: CveTrackerCoordinator) -> None:
        super().__init__(coordinator, "highest_score")

    @property
    def native_value(self) -> float | None:
        if (data := self.coordinator.data) is None:
            return None
        return data.highest_score

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if (data := self.coordinator.data) is None:
            return None
        best = max(
            (c for c in data.cves if c.score is not None),
            key=lambda c: c.score or 0.0,
            default=None,
        )
        return {
            "cve": best.cve_id if best else None,
            "severity": best.severity if best else None,
            "url": best.url if best else None,
        }
