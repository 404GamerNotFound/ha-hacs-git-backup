"""The Git Backup integration."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady

from .client import (
    GitAuthenticationError,
    GitBackupClient,
    GitBackupError,
    metadata_salt,
)
from .const import (
    CONF_ACCESS_TOKEN,
    CONF_ENCRYPTION_PASSWORD,
    CONF_REMOTE_URL,
    CONF_USERNAME,
    DATA_BACKUP_AGENT_LISTENERS,
    DOMAIN,
)
from .crypto import derive_key


@dataclass
class GitBackupRuntimeData:
    """Runtime data for a Git Backup config entry."""

    client: GitBackupClient
    encryption_password: str
    metadata_key: bytes


GitBackupConfigEntry = ConfigEntry[GitBackupRuntimeData]


async def async_setup_entry(hass: HomeAssistant, entry: GitBackupConfigEntry) -> bool:
    """Set up Git Backup from a config entry."""
    encryption_password = entry.data[CONF_ENCRYPTION_PASSWORD]
    metadata_key = await hass.async_add_executor_job(
        derive_key,
        encryption_password,
        metadata_salt(entry.data[CONF_REMOTE_URL]),
    )
    client = GitBackupClient(
        Path(hass.config.path(".storage", DOMAIN, entry.entry_id, "repo.git")),
        entry.data[CONF_REMOTE_URL],
        entry.data.get(CONF_USERNAME),
        entry.data.get(CONF_ACCESS_TOKEN),
        metadata_key,
    )
    try:
        await client.verify_repository()
    except GitAuthenticationError as err:
        raise ConfigEntryAuthFailed from err
    except GitBackupError as err:
        raise ConfigEntryNotReady(f"Unable to access backup remote: {err}") from err

    entry.runtime_data = GitBackupRuntimeData(
        client=client,
        encryption_password=encryption_password,
        metadata_key=metadata_key,
    )

    def notify_backup_listeners() -> None:
        for listener in hass.data.get(DATA_BACKUP_AGENT_LISTENERS, []):
            listener()

    entry.async_on_unload(entry.async_on_state_change(notify_backup_listeners))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: GitBackupConfigEntry) -> bool:
    """Unload a Git Backup config entry."""
    return True
