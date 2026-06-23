"""Backup platform for the Git Backup integration."""

from __future__ import annotations

import logging
import os
from collections.abc import AsyncIterator, Callable, Coroutine
from pathlib import Path
from typing import Any, override

from homeassistant.components.backup import (
    AgentBackup,
    BackupAgent,
    BackupAgentError,
    BackupNotFound,
    OnProgressCallback,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.util import slugify

from . import GitBackupConfigEntry
from .client import (
    GitAuthenticationError,
    GitBackupError,
    GitNotFoundError,
)
from .const import DATA_BACKUP_AGENT_LISTENERS, DOMAIN
from .crypto import (
    SALT_SIZE,
    EncryptionError,
    decrypt_stream,
    derive_key,
    encrypt_stream,
    encrypted_size,
    read_encryption_header,
)

_LOGGER = logging.getLogger(__name__)


async def async_get_backup_agents(
    hass: HomeAssistant, **kwargs: Any
) -> list[BackupAgent]:
    """Return an agent for every loaded Git Backup entry."""
    return [
        GitBackupAgent(hass, entry)
        for entry in hass.config_entries.async_loaded_entries(DOMAIN)
    ]


@callback
def async_register_backup_agents_listener(
    hass: HomeAssistant,
    *,
    listener: Callable[[], None],
    **kwargs: Any,
) -> Callable[[], None]:
    """Register a listener for backup agent changes."""
    hass.data.setdefault(DATA_BACKUP_AGENT_LISTENERS, []).append(listener)

    @callback
    def remove_listener() -> None:
        listeners = hass.data.get(DATA_BACKUP_AGENT_LISTENERS, [])
        if listener in listeners:
            listeners.remove(listener)
        if not listeners:
            hass.data.pop(DATA_BACKUP_AGENT_LISTENERS, None)

    return remove_listener


class GitBackupAgent(BackupAgent):
    """Encrypted Git repository backup agent."""

    domain = DOMAIN

    def __init__(self, hass: HomeAssistant, entry: GitBackupConfigEntry) -> None:
        """Initialize the backup agent."""
        super().__init__()
        self._hass = hass
        self._entry = entry
        self._client = entry.runtime_data.client
        self._password = entry.runtime_data.encryption_password
        self.name = entry.title
        self.unique_id = slugify(entry.unique_id or entry.entry_id)

    def _handle_error(self, err: GitBackupError) -> BackupAgentError:
        if isinstance(err, GitAuthenticationError):
            self._entry.async_start_reauth(self._hass)
        return BackupAgentError(f"Git backup operation failed: {err}")

    @override
    async def async_upload_backup(
        self,
        *,
        open_stream: Callable[[], Coroutine[Any, Any, AsyncIterator[bytes]]],
        backup: AgentBackup,
        on_progress: OnProgressCallback,
        **kwargs: Any,
    ) -> None:
        """Encrypt and upload a Home Assistant backup."""
        metadata = backup.as_dict()
        archive_path: Path | None = None
        try:
            if await self._client.backup_exists(backup.backup_id):
                on_progress(bytes_uploaded=backup.size)
                return

            archive_path = await self._client.reserve_temp_archive_path()
            salt = os.urandom(SALT_SIZE)
            key = await self._hass.async_add_executor_job(
                derive_key, self._password, salt
            )
            source = await open_stream()

            async def progress_stream() -> AsyncIterator[bytes]:
                uploaded = 0
                async for chunk in source:
                    uploaded += len(chunk)
                    on_progress(bytes_uploaded=uploaded)
                    yield chunk

            encrypted = encrypt_stream(progress_stream(), key, salt=salt)
            await self._write_encrypted_archive(archive_path, encrypted)
            if archive_path.stat().st_size != encrypted_size(backup.size):
                raise BackupAgentError("Encrypted backup archive size is invalid")
            await self._client.upload_backup(backup.backup_id, archive_path, metadata)
            on_progress(bytes_uploaded=backup.size)
        except GitBackupError as err:
            raise self._handle_error(err) from err
        finally:
            if archive_path is not None:
                await self._hass.async_add_executor_job(_unlink_if_exists, archive_path)

    async def _write_encrypted_archive(
        self, path: Path, stream: AsyncIterator[bytes]
    ) -> None:
        """Write an encrypted archive stream to disk without blocking the loop."""
        handle = await self._hass.async_add_executor_job(path.open, "wb")
        try:
            async for chunk in stream:
                if chunk:
                    await self._hass.async_add_executor_job(handle.write, chunk)
        finally:
            await self._hass.async_add_executor_job(handle.close)

    @override
    async def async_list_backups(self, **kwargs: Any) -> list[AgentBackup]:
        """List encrypted backups in the Git remote."""
        try:
            stored_backups = await self._client.list_backups()
        except GitBackupError as err:
            raise self._handle_error(err) from err

        backups: list[AgentBackup] = []
        for metadata in stored_backups:
            try:
                backups.append(AgentBackup.from_dict(metadata))
            except (KeyError, TypeError, ValueError):
                _LOGGER.warning("Ignoring invalid backup metadata")
        return backups

    @override
    async def async_get_backup(self, backup_id: str, **kwargs: Any) -> AgentBackup:
        """Return one backup's metadata."""
        try:
            metadata = await self._client.get_backup(backup_id)
            return AgentBackup.from_dict(metadata)
        except GitNotFoundError as err:
            raise BackupNotFound(f"Backup {backup_id} not found") from err
        except GitBackupError as err:
            raise self._handle_error(err) from err
        except (KeyError, TypeError, ValueError) as err:
            raise BackupAgentError("Stored backup metadata is invalid") from err

    @override
    async def async_download_backup(
        self, backup_id: str, **kwargs: Any
    ) -> AsyncIterator[bytes]:
        """Download and decrypt a backup archive."""
        try:
            encrypted = await self._client.download_backup(backup_id)
            salt, nonce, buffered = await read_encryption_header(encrypted)
            key = await self._hass.async_add_executor_job(
                derive_key, self._password, salt
            )
        except GitNotFoundError as err:
            raise BackupNotFound(f"Backup {backup_id} not found") from err
        except GitBackupError as err:
            raise self._handle_error(err) from err
        except EncryptionError as err:
            raise BackupAgentError(f"Unable to decrypt backup: {err}") from err

        async def _decrypted() -> AsyncIterator[bytes]:
            try:
                async for chunk in decrypt_stream(
                    buffered, key, salt=salt, nonce=nonce
                ):
                    yield chunk
            except EncryptionError as err:
                raise BackupAgentError(f"Unable to decrypt backup: {err}") from err

        return _decrypted()

    @override
    async def async_delete_backup(self, backup_id: str, **kwargs: Any) -> None:
        """Delete a backup ref and its encrypted metadata."""
        try:
            await self._client.delete_backup(backup_id)
        except GitNotFoundError as err:
            raise BackupNotFound(f"Backup {backup_id} not found") from err
        except GitBackupError as err:
            raise self._handle_error(err) from err


def _unlink_if_exists(path: Path) -> None:
    """Delete a temporary file if it still exists."""
    path.unlink(missing_ok=True)
