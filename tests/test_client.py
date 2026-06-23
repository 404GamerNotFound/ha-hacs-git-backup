"""Tests for Git Backup client helpers."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from custom_components.git_backup.client import (
    GitBackupClient,
    backup_ref,
    decode_metadata_file,
    encode_metadata_file,
    metadata_file_name,
    metadata_salt,
    normalize_remote_url,
    remote_identity,
)
from custom_components.git_backup.crypto import derive_key


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://github.com/owner/repo.git/", "https://github.com/owner/repo.git"),
        (
            "ssh://git@example.org/owner/repo.git",
            "ssh://git@example.org/owner/repo.git",
        ),
        ("git@example.org:owner/repo.git", "git@example.org:owner/repo.git"),
        ("/srv/git/backups.git/", "/srv/git/backups.git"),
    ],
)
def test_normalize_remote_url(value: str, expected: str) -> None:
    assert normalize_remote_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "https://token@example.org/owner/repo.git",
        "ftp://example.org/owner/repo.git",
        "https://example.org/owner/repo.git?token=abc",
        "owner/repo",
    ],
)
def test_normalize_remote_url_rejects_invalid_value(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_remote_url(value)


def test_remote_identity_ignores_protocol_and_ssh_user() -> None:
    assert (
        remote_identity("https://github.com/Owner/Repo.git") == "github.com/Owner/Repo"
    )
    assert remote_identity("git@github.com:Owner/Repo.git") == "github.com/Owner/Repo"
    assert metadata_salt("https://github.com/Owner/Repo.git") == metadata_salt(
        "git@github.com:Owner/Repo.git"
    )


def test_metadata_file_round_trip() -> None:
    metadata = {"backup_id": "abc", "name": "Nightly ä backup", "size": 42}
    key = derive_key("a sufficiently long test password", bytes(range(16)))
    payload = encode_metadata_file(metadata, key)
    assert decode_metadata_file(payload, key) == metadata
    assert b"Nightly" not in payload


def test_git_identifiers_do_not_expose_backup_id() -> None:
    backup_id = "sensitive backup id"
    assert backup_id not in backup_ref(backup_id)
    assert backup_id not in metadata_file_name(backup_id)


@pytest.mark.skipif(shutil.which("git") is None, reason="git executable missing")
@pytest.mark.asyncio
async def test_git_client_round_trip_with_local_remote(tmp_path: Path) -> None:
    remote = tmp_path / "remote.git"
    await asyncio.to_thread(
        subprocess.run, ["git", "init", "--bare", str(remote)], check=True
    )

    key = derive_key("a sufficiently long test password", bytes(range(16)))
    client = GitBackupClient(
        tmp_path / "cache" / "repo.git", str(remote), metadata_key=key
    )
    await client.verify_repository()

    archive = tmp_path / "archive.tar.enc"
    archive.write_bytes(b"encrypted archive payload")
    metadata = {"backup_id": "abc", "name": "Nightly backup", "size": 42}

    await client.upload_backup("abc", archive, metadata)

    assert await client.backup_exists("abc") is True
    assert await client.list_backups() == [metadata]
    assert await client.get_backup("abc") == metadata
    assert await _collect(await client.download_backup("abc")) == archive.read_bytes()

    await client.delete_backup("abc")

    assert await client.backup_exists("abc") is False
    assert await client.list_backups() == []


async def _collect(stream: AsyncIterator[bytes]) -> bytes:
    """Collect an async byte stream."""
    chunks = []
    async for chunk in stream:
        chunks.append(chunk)
    return b"".join(chunks)
