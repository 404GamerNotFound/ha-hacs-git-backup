"""Diagnostics support for Git Backup."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.redact import async_redact_data

from . import GitBackupConfigEntry
from .const import CONF_ACCESS_TOKEN, CONF_ENCRYPTION_PASSWORD

TO_REDACT = {CONF_ACCESS_TOKEN, CONF_ENCRYPTION_PASSWORD}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: GitBackupConfigEntry
) -> dict[str, Any]:
    """Return redacted config entry diagnostics."""
    return {
        "entry": async_redact_data(dict(entry.data), TO_REDACT),
        "remote": entry.runtime_data.client.remote_url,
        "display_name": entry.runtime_data.client.display_name,
    }
