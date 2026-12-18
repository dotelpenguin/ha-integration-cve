"""Config flow for CVE Tracker."""

from __future__ import annotations

from collections.abc import Mapping
import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_NAME
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    BooleanSelector,
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .api import NvdAuthError, NvdClient, NvdError, NvdRateLimitError
from .const import (
    CONF_API_KEY,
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
    MAX_LOOKBACK_DAYS,
    MAX_SCAN_INTERVAL,
    MAX_TOP_N,
    MIN_LOOKBACK_DAYS,
    MIN_SCAN_INTERVAL,
    MIN_TOP_N,
    SCAN_INTERVAL_STEP,
    SORT_OPTIONS,
)

_LOGGER = logging.getLogger(__name__)

DEFAULT_NAME = "CVE Tracker"

DEFAULT_OPTIONS: dict[str, Any] = {
    CONF_TOP_N: DEFAULT_TOP_N,
    CONF_MIN_SCORE: DEFAULT_MIN_SCORE,
    CONF_LOOKBACK_DAYS: DEFAULT_LOOKBACK_DAYS,
    CONF_KEV_ONLY: False,
    CONF_KEYWORD: "",
    CONF_SORT: DEFAULT_SORT,
    CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL,
}

_API_KEY_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _options_fields(current: Mapping[str, Any]) -> dict[vol.Marker, Any]:
    """Filter / ranking / refresh fields, shared by setup and the options flow."""
    values = {**DEFAULT_OPTIONS, **current}
    return {
        vol.Required(CONF_TOP_N, default=values[CONF_TOP_N]): NumberSelector(
            NumberSelectorConfig(
                min=MIN_TOP_N, max=MAX_TOP_N, step=1, mode=NumberSelectorMode.BOX
            )
        ),
        vol.Required(CONF_MIN_SCORE, default=values[CONF_MIN_SCORE]): NumberSelector(
            NumberSelectorConfig(min=0, max=10, step=0.1, mode=NumberSelectorMode.SLIDER)
        ),
        vol.Required(CONF_LOOKBACK_DAYS, default=values[CONF_LOOKBACK_DAYS]): NumberSelector(
            NumberSelectorConfig(
                min=MIN_LOOKBACK_DAYS,
                max=MAX_LOOKBACK_DAYS,
                step=1,
                mode=NumberSelectorMode.SLIDER,
                unit_of_measurement="d",
            )
        ),
        vol.Required(CONF_KEV_ONLY, default=values[CONF_KEV_ONLY]): BooleanSelector(),
        vol.Optional(
            CONF_KEYWORD, description={"suggested_value": values[CONF_KEYWORD]}
        ): TextSelector(),
        vol.Required(CONF_SORT, default=values[CONF_SORT]): SelectSelector(
            SelectSelectorConfig(
                options=list(SORT_OPTIONS),
                mode=SelectSelectorMode.DROPDOWN,
                translation_key=CONF_SORT,
            )
        ),
        vol.Required(CONF_SCAN_INTERVAL, default=values[CONF_SCAN_INTERVAL]): NumberSelector(
            NumberSelectorConfig(
                min=MIN_SCAN_INTERVAL,
                max=MAX_SCAN_INTERVAL,
                step=SCAN_INTERVAL_STEP,
                mode=NumberSelectorMode.SLIDER,
                unit_of_measurement="min",
            )
        ),
    }


def _clean_options(user_input: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise selector output (numbers arrive as floats)."""
    return {
        CONF_TOP_N: int(user_input[CONF_TOP_N]),
        CONF_MIN_SCORE: round(float(user_input[CONF_MIN_SCORE]), 1),
        CONF_LOOKBACK_DAYS: int(user_input[CONF_LOOKBACK_DAYS]),
        CONF_KEV_ONLY: bool(user_input.get(CONF_KEV_ONLY, False)),
        CONF_KEYWORD: (user_input.get(CONF_KEYWORD) or "").strip(),
        CONF_SORT: user_input[CONF_SORT],
        CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL]),
    }


async def _validate_api_key(hass: HomeAssistant, api_key: str | None) -> str | None:
    """Return an error key, or None if NVD answered."""
    try:
        await NvdClient(async_get_clientsession(hass), api_key).async_validate()
    except NvdAuthError:
        return "invalid_api_key"
    except NvdRateLimitError:
        return "rate_limited"
    except NvdError:
        return "cannot_connect"
    except Exception:
        _LOGGER.exception("Unexpected error testing NVD")
        return "unknown"
    return None


class CveTrackerConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for CVE Tracker.

    Several entries are allowed, e.g. one for "critical, last 7 days" and one
    for "known exploited, last 30 days".
    """

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Initial setup: name, optional API key, filters."""
        errors: dict[str, str] = {}
        if user_input is not None:
            api_key = (user_input.get(CONF_API_KEY) or "").strip()
            if (error := await _validate_api_key(self.hass, api_key or None)) is None:
                return self.async_create_entry(
                    title=(user_input.get(CONF_NAME) or DEFAULT_NAME).strip() or DEFAULT_NAME,
                    data={CONF_API_KEY: api_key},
                    options=_clean_options(user_input),
                )
            errors["base"] = error

        current = user_input or {}
        schema = vol.Schema(
            {
                vol.Required(CONF_NAME, default=current.get(CONF_NAME, DEFAULT_NAME)): TextSelector(),
                vol.Optional(
                    CONF_API_KEY,
                    description={"suggested_value": current.get(CONF_API_KEY, "")},
                ): _API_KEY_SELECTOR,
                **_options_fields(
                    {k: v for k, v in current.items() if k in DEFAULT_OPTIONS}
                ),
            }
        )
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change the NVD API key."""
        return await self._async_api_key_step("reconfigure", user_input)

    async def async_step_reauth(self, entry_data: Mapping[str, Any]) -> ConfigFlowResult:
        """NVD rejected the stored key."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for a new key (or none)."""
        return await self._async_api_key_step("reauth_confirm", user_input)

    async def _async_api_key_step(
        self, step_id: str, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        entry = (
            self._get_reauth_entry()
            if self.source == "reauth"
            else self._get_reconfigure_entry()
        )
        errors: dict[str, str] = {}
        if user_input is not None:
            api_key = (user_input.get(CONF_API_KEY) or "").strip()
            if (error := await _validate_api_key(self.hass, api_key or None)) is None:
                return self.async_update_reload_and_abort(
                    entry, data_updates={CONF_API_KEY: api_key}
                )
            errors["base"] = error
        return self.async_show_form(
            step_id=step_id,
            data_schema=vol.Schema({vol.Optional(CONF_API_KEY): _API_KEY_SELECTOR}),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow."""
        return CveTrackerOptionsFlow()


class CveTrackerOptionsFlow(OptionsFlow):
    """Change filters, top N and refresh interval."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Show the options form."""
        if user_input is not None:
            return self.async_create_entry(data=_clean_options(user_input))
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(_options_fields(self.config_entry.options)),
        )
