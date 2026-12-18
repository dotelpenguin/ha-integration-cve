"""Base entity for CVE Tracker."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, NVD_HOME_URL
from .coordinator import CveTrackerCoordinator


class CveTrackerEntity(CoordinatorEntity[CveTrackerCoordinator]):
    """Common device info."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: CveTrackerCoordinator, key: str) -> None:
        super().__init__(coordinator)
        entry = coordinator.config_entry
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="NIST NVD + CISA KEV",
            model="NVD CVE API 2.0",
            entry_type=DeviceEntryType.SERVICE,
            configuration_url=NVD_HOME_URL,
        )
