"""Provider-neutral Git client used as encrypted backup storage."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .const import (
    ARCHIVE_FILE_NAME,
    BACKUP_REF_PREFIX,
    DOWNLOAD_CHUNK_SIZE,
    GIT_COMMAND_TIMEOUT,
    INDEX_REF,
    LOCAL_DOWNLOAD_REF_PREFIX,
    LOCAL_INDEX_REF,
    METADATA_FILE_PREFIX,
    METADATA_FILE_SUFFIX,
)
from .crypto import EncryptionError, decrypt_metadata, encrypt_metadata

_LOGGER = logging.getLogger(__name__)

_ALLOWED_URL_SCHEMES = {"file", "git", "https", "ssh"}
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
_SCP_REMOTE_PATTERN = re.compile(
    r"^(?P<user>[A-Za-z0-9_.-]+)@(?P<host>[^:\s]+):(?P<path>[^\s]+)$"
)


class GitBackupError(Exception):
    """Base error for Git operations."""


class GitAuthenticationError(GitBackupError):
    """The supplied Git credentials are invalid."""


class GitPermissionError(GitBackupError):
    """The Git remote rejected a write operation."""


class GitNotFoundError(GitBackupError):
    """A requested Git resource was not found."""


class GitNotInstalledError(GitBackupError):
    """The git executable is unavailable."""


def normalize_remote_url(value: str) -> str:
    """Normalize and validate a Git remote URL."""
    value = value.strip().rstrip("/")
    if not value or any(char in value for char in "\r\n\0"):
        raise ValueError("Remote URL is empty or contains invalid characters")

    if _SCP_REMOTE_PATTERN.fullmatch(value):
        return value

    parsed = urlparse(value)
    if parsed.scheme:
        if parsed.scheme not in _ALLOWED_URL_SCHEMES:
            raise ValueError("Unsupported Git remote URL scheme")
        if parsed.password or (parsed.scheme == "https" and parsed.username):
            raise ValueError("Put credentials in the dedicated fields, not the URL")
        if parsed.query or parsed.fragment:
            raise ValueError("Git remote URLs must not contain query or fragment data")
        if parsed.scheme == "file":
            if not parsed.path:
                raise ValueError("File remotes need a path")
        elif not parsed.hostname or not parsed.path.strip("/"):
            raise ValueError("Remote URL needs a host and repository path")
        return value

    if value.startswith(("/", "./", "../")):
        return value

    raise ValueError("Enter a Git remote URL or local repository path")


def _strip_git_suffix(path: str) -> str:
    """Return a path without trailing separators and .git suffix."""
    path = path.strip().rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    return path.strip("/")


def remote_identity(remote_url: str) -> str:
    """Return a stable, credential-free identity for a remote."""
    remote_url = normalize_remote_url(remote_url)
    scp_match = _SCP_REMOTE_PATTERN.fullmatch(remote_url)
    if scp_match:
        host = scp_match.group("host").lower()
        path = _strip_git_suffix(scp_match.group("path"))
        return f"{host}/{path}"

    parsed = urlparse(remote_url)
    if parsed.scheme:
        if parsed.scheme == "file":
            path = _strip_git_suffix(parsed.path)
            host = f"{parsed.netloc}/" if parsed.netloc else ""
            return f"file://{host}{path}"
        host = parsed.hostname.lower() if parsed.hostname else ""
        port = f":{parsed.port}" if parsed.port else ""
        path = _strip_git_suffix(parsed.path)
        return f"{host}{port}/{path}"

    return f"local:{_strip_git_suffix(remote_url)}"


def metadata_salt(remote_url: str) -> bytes:
    """Return a stable, remote-specific KDF salt for metadata."""
    normalized = remote_identity(remote_url).encode()
    return hashlib.sha256(b"git-backup-metadata-v1:" + normalized).digest()[:16]


def backup_digest(backup_id: str) -> str:
    """Return a stable digest for a Home Assistant backup id."""
    return hashlib.sha256(backup_id.encode()).hexdigest()[:32]


def backup_ref(backup_id: str) -> str:
    """Return the remote ref that stores one encrypted backup archive."""
    return f"{BACKUP_REF_PREFIX}{backup_digest(backup_id)}"


def metadata_file_name(backup_id: str) -> str:
    """Return the encrypted metadata file name for a backup."""
    return f"{METADATA_FILE_PREFIX}{backup_digest(backup_id)}{METADATA_FILE_SUFFIX}"


def encode_metadata_file(metadata: dict[str, Any], key: bytes) -> bytes:
    """Encode backup metadata for the metadata index branch."""
    payload = json.dumps(metadata, separators=(",", ":"), sort_keys=True).encode()
    return encrypt_metadata(payload, key)


def decode_metadata_file(data: bytes, key: bytes) -> dict[str, Any] | None:
    """Decode backup metadata from the metadata index branch."""
    try:
        result = json.loads(decrypt_metadata(data, key).decode())
    except (
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        EncryptionError,
    ):
        return None
    return result if isinstance(result, dict) else None


def _stderr_text(result: subprocess.CompletedProcess[str | bytes]) -> str:
    """Return stderr as text."""
    stderr = result.stderr
    if isinstance(stderr, bytes):
        return stderr.decode("utf-8", "replace")
    return stderr


class GitBackupClient:
    """Small async wrapper around a provider-neutral Git remote."""

    def __init__(
        self,
        local_repository_path: str | Path,
        remote_url: str,
        username: str | None = None,
        access_token: str | None = None,
        metadata_key: bytes | None = None,
    ) -> None:
        """Initialize the client."""
        self._repo_path = Path(local_repository_path)
        self._work_tree_path = self._repo_path.parent / "work-tree"
        self._remote_url = normalize_remote_url(remote_url)
        self._username = (username or "").strip()
        self._access_token = access_token or ""
        self._metadata_key = metadata_key
        self._git_bin = shutil.which("git")
        self.remote_url = self._remote_url
        self.display_name = remote_identity(self._remote_url)

    @property
    def temp_path(self) -> Path:
        """Return the integration temp directory."""
        return self._repo_path.parent / "tmp"

    async def verify_repository(self) -> dict[str, str]:
        """Verify that the remote can be read and initialized for backups."""
        return await asyncio.to_thread(self._verify_repository_sync)

    async def backup_exists(self, backup_id: str) -> bool:
        """Return whether a complete backup is already stored remotely."""
        return await asyncio.to_thread(self._backup_exists_sync, backup_id)

    async def upload_backup(
        self, backup_id: str, archive_path: Path, metadata: dict[str, Any]
    ) -> None:
        """Upload an encrypted backup archive and its encrypted metadata."""
        await asyncio.to_thread(
            self._upload_backup_sync, backup_id, archive_path, metadata
        )

    async def list_backups(self) -> list[dict[str, Any]]:
        """List encrypted backup metadata without fetching archive blobs."""
        return await asyncio.to_thread(self._list_backups_sync)

    async def get_backup(self, backup_id: str) -> dict[str, Any]:
        """Return one backup's encrypted metadata."""
        return await asyncio.to_thread(self._get_backup_sync, backup_id)

    async def download_backup(self, backup_id: str) -> AsyncIterator[bytes]:
        """Fetch and stream one encrypted backup archive."""
        local_ref, blob_oid = await asyncio.to_thread(
            self._prepare_download_sync, backup_id
        )
        return await self._stream_blob(blob_oid, local_ref)

    async def delete_backup(self, backup_id: str) -> None:
        """Delete one encrypted backup archive and metadata record."""
        await asyncio.to_thread(self._delete_backup_sync, backup_id)

    async def reserve_temp_archive_path(self) -> Path:
        """Reserve a temporary archive path for a streaming upload."""
        return await asyncio.to_thread(self._reserve_temp_archive_path_sync)

    def _verify_repository_sync(self) -> dict[str, str]:
        """Synchronously verify remote access."""
        self._ensure_repo_sync()
        self._run_git(
            ["ls-remote", "origin"],
            remote=True,
            operation="read Git remote",
        )
        self._ensure_index_branch_sync()
        return {"remote_url": self._remote_url, "display_name": self.display_name}

    def _backup_exists_sync(self, backup_id: str) -> bool:
        """Synchronously check if a backup is complete remotely."""
        self._ensure_repo_sync()
        if not self._remote_ref_exists_sync(backup_ref(backup_id)):
            return False
        try:
            self._read_metadata_file_sync(backup_id)
        except GitNotFoundError:
            return False
        return True

    def _upload_backup_sync(
        self, backup_id: str, archive_path: Path, metadata: dict[str, Any]
    ) -> None:
        """Synchronously upload a backup archive and metadata."""
        self._ensure_metadata_key()
        self._ensure_repo_sync()
        target_ref = backup_ref(backup_id)
        metadata_path = metadata_file_name(backup_id)

        if self._backup_exists_sync(backup_id):
            return

        blob_oid = self._run_git_text(
            ["hash-object", "-w", str(archive_path)],
            operation="store encrypted backup archive",
        ).strip()
        tree_oid = self._run_git_text(
            ["mktree"],
            input_data=f"100644 blob {blob_oid}\t{ARCHIVE_FILE_NAME}\n",
            operation="create backup tree",
        ).strip()
        commit_oid = self._commit_tree_sync(
            tree_oid, f"Encrypted Home Assistant backup {backup_digest(backup_id)}"
        )

        archive_pushed = False
        try:
            self._push_ref_sync(
                commit_oid,
                target_ref,
                operation="push encrypted backup archive",
            )
            archive_pushed = True
            self._update_index_sync(
                metadata_path,
                encode_metadata_file(metadata, self._metadata_key),
                f"Add encrypted backup metadata {backup_digest(backup_id)}",
            )
        except GitBackupError:
            if archive_pushed:
                try:
                    if self._remote_ref_oid_sync(target_ref) == commit_oid:
                        self._delete_remote_ref_sync(target_ref)
                except GitBackupError as err:
                    _LOGGER.warning("Unable to remove orphaned backup ref: %s", err)
            raise
        finally:
            self._gc_sync()

    def _list_backups_sync(self) -> list[dict[str, Any]]:
        """Synchronously list backup metadata."""
        self._ensure_metadata_key()
        self._ensure_repo_sync()
        index_commit = self._fetch_index_sync()
        if index_commit is None:
            return []

        output = self._run_git_bytes(
            ["ls-tree", "-z", "--name-only", index_commit],
            operation="list backup metadata files",
        )
        backups: list[dict[str, Any]] = []
        for raw_path in output.split(b"\0"):
            if not raw_path:
                continue
            path = raw_path.decode("utf-8", "replace")
            if not (
                path.startswith(METADATA_FILE_PREFIX)
                and path.endswith(METADATA_FILE_SUFFIX)
            ):
                continue
            result = self._run_git(
                ["show", f"{index_commit}:{path}"],
                check=False,
                operation="read backup metadata",
                text=False,
            )
            if result.returncode != 0:
                continue
            metadata = decode_metadata_file(result.stdout, self._metadata_key)
            if metadata is not None:
                backups.append(metadata)
        return backups

    def _get_backup_sync(self, backup_id: str) -> dict[str, Any]:
        """Synchronously get one backup's metadata."""
        self._ensure_metadata_key()
        data = self._read_metadata_file_sync(backup_id)
        metadata = decode_metadata_file(data, self._metadata_key)
        if metadata is None:
            raise GitBackupError(
                "Stored backup metadata is invalid or uses another password"
            )
        return metadata

    def _prepare_download_sync(self, backup_id: str) -> tuple[str, str]:
        """Synchronously fetch the backup ref and return its archive blob."""
        self._ensure_repo_sync()
        target_ref = backup_ref(backup_id)
        if not self._remote_ref_exists_sync(target_ref):
            raise GitNotFoundError(f"Backup {backup_id} not found")

        local_ref = f"{LOCAL_DOWNLOAD_REF_PREFIX}{backup_digest(backup_id)}"
        self._fetch_ref_sync(target_ref, local_ref)
        blob_oid = self._run_git_text(
            ["rev-parse", f"{local_ref}:{ARCHIVE_FILE_NAME}"],
            operation="locate encrypted backup archive",
        ).strip()
        return local_ref, blob_oid

    async def _stream_blob(self, blob_oid: str, local_ref: str) -> AsyncIterator[bytes]:
        """Stream a local Git blob and clean up the temporary ref afterwards."""
        self._ensure_git()
        command = [
            self._git_bin or "git",
            f"--git-dir={self._repo_path}",
            "cat-file",
            "blob",
            blob_oid,
        ]
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._git_env(remote=False),
        )
        if process.stdout is None or process.stderr is None:
            raise GitBackupError("Unable to stream backup archive from Git")

        async def _iterator() -> AsyncIterator[bytes]:
            try:
                while chunk := await process.stdout.read(DOWNLOAD_CHUNK_SIZE):
                    yield chunk
                return_code = await process.wait()
                if return_code != 0:
                    stderr = (await process.stderr.read()).decode("utf-8", "replace")
                    raise GitBackupError(
                        f"Unable to stream backup archive from Git: {stderr.strip()}"
                    )
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
                await asyncio.to_thread(self._delete_local_ref_sync, local_ref)

        return _iterator()

    def _delete_backup_sync(self, backup_id: str) -> None:
        """Synchronously delete a backup."""
        self._ensure_repo_sync()
        target_ref = backup_ref(backup_id)
        metadata_path = metadata_file_name(backup_id)
        ref_exists = self._remote_ref_exists_sync(target_ref)
        metadata_exists = self._metadata_file_exists_sync(backup_id)

        if not ref_exists and not metadata_exists:
            raise GitNotFoundError(f"Backup {backup_id} not found")

        if ref_exists:
            self._delete_remote_ref_sync(target_ref)
        if metadata_exists:
            self._update_index_sync(
                metadata_path,
                None,
                f"Delete encrypted backup metadata {backup_digest(backup_id)}",
            )
        self._gc_sync()

    def _read_metadata_file_sync(self, backup_id: str) -> bytes:
        """Synchronously read an encrypted metadata file."""
        index_commit = self._fetch_index_sync()
        if index_commit is None:
            raise GitNotFoundError(f"Backup {backup_id} not found")
        path = metadata_file_name(backup_id)
        result = self._run_git(
            ["show", f"{index_commit}:{path}"],
            check=False,
            operation="read backup metadata",
            text=False,
        )
        if result.returncode != 0:
            raise GitNotFoundError(f"Backup {backup_id} not found")
        return result.stdout

    def _metadata_file_exists_sync(self, backup_id: str) -> bool:
        """Return whether encrypted metadata exists for a backup."""
        try:
            self._read_metadata_file_sync(backup_id)
        except GitNotFoundError:
            return False
        return True

    def _ensure_index_branch_sync(self) -> str:
        """Ensure that the small encrypted metadata index branch exists."""
        index_commit = self._fetch_index_sync()
        if index_commit is not None:
            return index_commit

        commit_oid = self._commit_tree_sync(
            _EMPTY_TREE, "Initialize Home Assistant backup metadata"
        )
        try:
            self._push_ref_sync(
                commit_oid,
                INDEX_REF,
                operation="initialize backup metadata branch",
            )
        except GitBackupError:
            index_commit = self._fetch_index_sync()
            if index_commit is not None:
                return index_commit
            raise

        self._run_git(
            ["update-ref", LOCAL_INDEX_REF, commit_oid],
            operation="cache backup metadata branch",
        )
        return commit_oid

    def _fetch_index_sync(self) -> str | None:
        """Fetch the metadata index branch if it exists."""
        if not self._remote_ref_exists_sync(INDEX_REF):
            return None
        return self._fetch_ref_sync(INDEX_REF, LOCAL_INDEX_REF)

    def _update_index_sync(self, path: str, data: bytes | None, message: str) -> None:
        """Add or remove one metadata file and push the metadata index."""
        self._work_tree_path.mkdir(parents=True, exist_ok=True)
        for attempt in range(2):
            parent_commit = self._fetch_index_sync()
            index_fd, index_path_text = tempfile.mkstemp(
                dir=self._repo_path, prefix="index-"
            )
            os.close(index_fd)
            index_path = Path(index_path_text)
            env_extra = {
                "GIT_INDEX_FILE": str(index_path),
                "GIT_WORK_TREE": str(self._work_tree_path),
            }
            try:
                if parent_commit is None:
                    self._run_git(
                        ["read-tree", "--empty"],
                        env_extra=env_extra,
                        operation="initialize metadata index",
                    )
                else:
                    self._run_git(
                        ["read-tree", parent_commit],
                        env_extra=env_extra,
                        operation="read metadata index",
                    )

                if data is None:
                    self._run_git(
                        ["update-index", "--force-remove", path],
                        env_extra=env_extra,
                        operation="remove backup metadata",
                    )
                else:
                    blob_oid = (
                        self._run_git_bytes(
                            ["hash-object", "-w", "--stdin"],
                            input_data=data,
                            env_extra=env_extra,
                            operation="store encrypted backup metadata",
                        )
                        .decode("utf-8", "replace")
                        .strip()
                    )
                    self._run_git(
                        [
                            "update-index",
                            "--add",
                            "--cacheinfo",
                            f"100644,{blob_oid},{path}",
                        ],
                        env_extra=env_extra,
                        operation="add backup metadata",
                    )

                tree_oid = self._run_git_text(
                    ["write-tree"],
                    env_extra=env_extra,
                    operation="write metadata tree",
                ).strip()
                commit_oid = self._commit_tree_sync(
                    tree_oid, message, parent=parent_commit
                )
                result = self._run_git(
                    ["push", "origin", f"{commit_oid}:{INDEX_REF}"],
                    check=False,
                    remote=True,
                    operation="push backup metadata index",
                )
                if result.returncode == 0:
                    self._run_git(
                        ["update-ref", LOCAL_INDEX_REF, commit_oid],
                        operation="cache backup metadata index",
                    )
                    return
                if attempt == 0:
                    continue
                raise self._error_from_result(result, "push backup metadata index")
            finally:
                index_path.unlink(missing_ok=True)

    def _fetch_ref_sync(self, remote_ref: str, local_ref: str) -> str:
        """Fetch a remote ref into a local ref and return the commit id."""
        self._run_git(
            [
                "fetch",
                "--depth=1",
                "--force",
                "origin",
                f"{remote_ref}:{local_ref}",
            ],
            remote=True,
            operation=f"fetch {remote_ref}",
        )
        return self._run_git_text(
            ["rev-parse", "--verify", local_ref],
            operation=f"resolve {local_ref}",
        ).strip()

    def _remote_ref_exists_sync(self, remote_ref: str) -> bool:
        """Return whether a remote ref exists."""
        return self._remote_ref_oid_sync(remote_ref) is not None

    def _remote_ref_oid_sync(self, remote_ref: str) -> str | None:
        """Return the object id for a remote ref."""
        result = self._run_git(
            ["ls-remote", "--exit-code", "origin", remote_ref],
            check=False,
            remote=True,
            operation=f"check {remote_ref}",
        )
        if result.returncode == 0:
            line = result.stdout.splitlines()[0] if result.stdout else ""
            return line.split(maxsplit=1)[0] if line else None
        if result.returncode == 2:
            return None
        raise self._error_from_result(result, f"check {remote_ref}")

    def _delete_remote_ref_sync(self, remote_ref: str) -> None:
        """Delete a remote ref."""
        result = self._run_git(
            ["push", "origin", f":{remote_ref}"],
            check=False,
            remote=True,
            operation=f"delete {remote_ref}",
        )
        if result.returncode == 0:
            return
        message = _stderr_text(result).lower()
        if "remote ref does not exist" in message:
            return
        raise self._error_from_result(result, f"delete {remote_ref}")

    def _delete_local_ref_sync(self, local_ref: str) -> None:
        """Delete a temporary local ref."""
        result = self._run_git(
            ["update-ref", "-d", local_ref],
            check=False,
            operation=f"delete local {local_ref}",
        )
        if result.returncode != 0:
            _LOGGER.debug("Unable to delete local ref %s: %s", local_ref, result.stderr)
        self._gc_sync()

    def _push_ref_sync(self, commit_oid: str, remote_ref: str, operation: str) -> None:
        """Push a commit object to a remote ref."""
        self._run_git(
            ["push", "origin", f"{commit_oid}:{remote_ref}"],
            remote=True,
            operation=operation,
        )

    def _commit_tree_sync(
        self, tree_oid: str, message: str, parent: str | None = None
    ) -> str:
        """Create a commit object."""
        command = ["commit-tree", tree_oid, "-m", message]
        if parent is not None:
            command.extend(["-p", parent])
        return self._run_git_text(command, operation="create Git commit").strip()

    def _reserve_temp_archive_path_sync(self) -> Path:
        """Synchronously reserve a temporary archive path."""
        self.temp_path.mkdir(parents=True, exist_ok=True)
        file_descriptor, path = tempfile.mkstemp(
            dir=self.temp_path, prefix="backup-", suffix=".tar.enc"
        )
        os.close(file_descriptor)
        return Path(path)

    def _ensure_repo_sync(self) -> None:
        """Ensure the local bare repository exists and points to the remote."""
        self._ensure_git()
        self._repo_path.parent.mkdir(parents=True, exist_ok=True)
        if not (self._repo_path / "config").exists():
            self._run_process(
                [self._git_bin or "git", "init", "--bare", str(self._repo_path)],
                operation="initialize local Git cache",
            )

        result = self._run_git(
            ["remote", "get-url", "origin"],
            check=False,
            operation="read Git remote URL",
        )
        if result.returncode == 0:
            self._run_git(
                ["remote", "set-url", "origin", self._remote_url],
                operation="set Git remote URL",
            )
        else:
            self._run_git(
                ["remote", "add", "origin", self._remote_url],
                operation="add Git remote URL",
            )

    def _ensure_git(self) -> None:
        """Ensure git is installed."""
        if self._git_bin is None:
            raise GitNotInstalledError(
                "The git executable is not available in this Home Assistant runtime"
            )

    def _ensure_metadata_key(self) -> None:
        """Ensure metadata encryption is configured."""
        if self._metadata_key is None:
            raise GitBackupError("Metadata encryption key is not configured")

    def _git_command(self, args: list[str]) -> list[str]:
        """Return a git command scoped to the local bare repository."""
        self._ensure_git()
        return [self._git_bin or "git", f"--git-dir={self._repo_path}", *args]

    def _git_env(
        self,
        *,
        remote: bool,
        env_extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        """Return an environment for Git subprocesses."""
        env = os.environ.copy()
        env.update(
            {
                "GIT_AUTHOR_EMAIL": "git-backup@home-assistant.local",
                "GIT_AUTHOR_NAME": "Home Assistant Git Backup",
                "GIT_COMMITTER_EMAIL": "git-backup@home-assistant.local",
                "GIT_COMMITTER_NAME": "Home Assistant Git Backup",
                "GIT_TERMINAL_PROMPT": "0",
                "LC_ALL": "C",
            }
        )
        if remote and self._access_token:
            env["GIT_ASKPASS"] = str(self._askpass_script_sync())
            env["GIT_BACKUP_USERNAME"] = self._username or "git"
            env["GIT_BACKUP_PASSWORD"] = self._access_token
        if remote and "GIT_SSH_COMMAND" not in env:
            env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes"
        if env_extra:
            env.update(env_extra)
        return env

    def _askpass_script_sync(self) -> Path:
        """Create the askpass helper used for HTTPS credentials."""
        self._repo_path.mkdir(parents=True, exist_ok=True)
        path = self._repo_path / "git-askpass.sh"
        script = (
            "#!/bin/sh\n"
            'case "$1" in\n'
            '*Username*) printf "%s\\n" "$GIT_BACKUP_USERNAME" ;;\n'
            '*) printf "%s\\n" "$GIT_BACKUP_PASSWORD" ;;\n'
            "esac\n"
        )
        if not path.exists() or path.read_text(encoding="utf-8") != script:
            path.write_text(script, encoding="utf-8")
            path.chmod(0o700)
        return path

    def _run_git_text(
        self,
        args: list[str],
        *,
        input_data: str | None = None,
        remote: bool = False,
        env_extra: dict[str, str] | None = None,
        operation: str,
    ) -> str:
        """Run a Git command and return text stdout."""
        return self._run_git(
            args,
            input_data=input_data,
            remote=remote,
            env_extra=env_extra,
            operation=operation,
        ).stdout

    def _run_git_bytes(
        self,
        args: list[str],
        *,
        input_data: bytes | None = None,
        remote: bool = False,
        env_extra: dict[str, str] | None = None,
        operation: str,
    ) -> bytes:
        """Run a Git command and return binary stdout."""
        return self._run_git(
            args,
            input_data=input_data,
            remote=remote,
            env_extra=env_extra,
            operation=operation,
            text=False,
        ).stdout

    def _run_git(
        self,
        args: list[str],
        *,
        input_data: str | bytes | None = None,
        check: bool = True,
        remote: bool = False,
        env_extra: dict[str, str] | None = None,
        operation: str,
        text: bool = True,
    ) -> subprocess.CompletedProcess[Any]:
        """Run a Git command in the local bare repository."""
        result = self._run_process(
            self._git_command(args),
            input_data=input_data,
            remote=remote,
            env_extra=env_extra,
            operation=operation,
            text=text,
        )
        if check and result.returncode != 0:
            raise self._error_from_result(result, operation)
        return result

    def _run_process(
        self,
        command: list[str],
        *,
        input_data: str | bytes | None = None,
        remote: bool = False,
        env_extra: dict[str, str] | None = None,
        operation: str,
        text: bool = True,
    ) -> subprocess.CompletedProcess[Any]:
        """Run a subprocess and capture output."""
        kwargs: dict[str, Any] = {
            "cwd": str(self._repo_path.parent),
            "env": self._git_env(remote=remote, env_extra=env_extra),
            "input": input_data,
            "stderr": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "timeout": GIT_COMMAND_TIMEOUT,
        }
        if text:
            kwargs.update({"encoding": "utf-8", "errors": "replace", "text": True})
        try:
            return subprocess.run(command, check=False, **kwargs)
        except subprocess.TimeoutExpired as err:
            raise GitBackupError(f"{operation} timed out") from err
        except OSError as err:
            raise GitBackupError(f"{operation} failed: {err}") from err

    def _error_from_result(
        self, result: subprocess.CompletedProcess[str | bytes], operation: str
    ) -> GitBackupError:
        """Classify a failed Git subprocess."""
        message = _stderr_text(result).strip() or f"exit code {result.returncode}"
        lowered = message.lower()
        if (
            "authentication failed" in lowered
            or "could not read password" in lowered
            or "could not read username" in lowered
            or "permission denied (publickey)" in lowered
            or "terminal prompts disabled" in lowered
        ):
            return GitAuthenticationError(f"{operation}: {message}")
        if (
            "repository not found" in lowered
            or "does not appear to be a git repository" in lowered
            or "couldn't find remote ref" in lowered
            or "remote ref does not exist" in lowered
        ):
            return GitNotFoundError(f"{operation}: {message}")
        if (
            "403" in lowered
            or "denied" in lowered
            or "not permitted" in lowered
            or "protected branch" in lowered
            or "pre-receive hook declined" in lowered
        ):
            return GitPermissionError(f"{operation}: {message}")
        return GitBackupError(f"{operation}: {message}")

    def _gc_sync(self) -> None:
        """Best-effort prune of temporary local objects."""
        result = self._run_git(
            ["gc", "--prune=now", "--quiet"],
            check=False,
            operation="prune local Git cache",
        )
        if result.returncode != 0:
            _LOGGER.debug("Unable to prune local Git cache: %s", result.stderr)


async def async_verify_remote(
    remote_url: str, username: str | None = None, access_token: str | None = None
) -> dict[str, str]:
    """Verify a remote using a temporary local cache."""
    with tempfile.TemporaryDirectory(prefix="ha-git-backup-") as temp_dir:
        client = GitBackupClient(
            Path(temp_dir) / "repo.git",
            remote_url,
            username=username,
            access_token=access_token,
        )
        return await client.verify_repository()
