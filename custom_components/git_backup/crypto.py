"""Streaming encryption for Git Backup archives."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"HAGBKP01"
METADATA_MAGIC = b"HAGMETA1"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE
KEY_SIZE = 32


class EncryptionError(Exception):
    """Raised when an encrypted archive cannot be decrypted."""


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive an AES-256 key from the configured password."""
    return Scrypt(salt=salt, length=KEY_SIZE, n=2**15, r=8, p=1).derive(
        password.encode("utf-8")
    )


def encrypted_size(plaintext_size: int) -> int:
    """Return the exact encrypted stream size."""
    return HEADER_SIZE + plaintext_size + TAG_SIZE


def encrypt_metadata(data: bytes, key: bytes) -> bytes:
    """Encrypt a small metadata payload with a random GCM nonce."""
    nonce = os.urandom(NONCE_SIZE)
    return METADATA_MAGIC + nonce + AESGCM(key).encrypt(nonce, data, METADATA_MAGIC)


def decrypt_metadata(data: bytes, key: bytes) -> bytes:
    """Decrypt and authenticate a metadata payload."""
    prefix_size = len(METADATA_MAGIC) + NONCE_SIZE
    if len(data) < prefix_size + TAG_SIZE or not data.startswith(METADATA_MAGIC):
        raise EncryptionError("Unsupported encrypted metadata format")
    nonce = data[len(METADATA_MAGIC) : prefix_size]
    try:
        return AESGCM(key).decrypt(nonce, data[prefix_size:], METADATA_MAGIC)
    except InvalidTag as err:
        raise EncryptionError("Metadata authentication failed") from err


async def encrypt_stream(
    source: AsyncIterator[bytes],
    key: bytes,
    *,
    salt: bytes,
    nonce: bytes | None = None,
) -> AsyncIterator[bytes]:
    """Encrypt an async byte stream using AES-256-GCM."""
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32 byte key")
    if len(salt) != SALT_SIZE:
        raise ValueError("Invalid salt size")

    nonce = nonce or os.urandom(NONCE_SIZE)
    if len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid nonce size")

    header = MAGIC + salt + nonce
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    yield header

    async for chunk in source:
        if chunk:
            yield encryptor.update(chunk)

    final = encryptor.finalize()
    if final:
        yield final
    yield encryptor.tag


@dataclass
class _BufferedStream:
    """Read exact prefixes while retaining remaining source data."""

    source: AsyncIterator[bytes]
    buffer: bytes = b""

    async def read_exactly(self, size: int) -> bytes:
        """Read exactly size bytes or raise EncryptionError."""
        while len(self.buffer) < size:
            try:
                chunk = await anext(self.source)
            except StopAsyncIteration as err:
                raise EncryptionError("Encrypted archive is truncated") from err
            self.buffer += chunk

        result, self.buffer = self.buffer[:size], self.buffer[size:]
        return result

    async def iter_remaining(self) -> AsyncIterator[bytes]:
        """Yield buffered and remaining bytes."""
        if self.buffer:
            yield self.buffer
            self.buffer = b""
        async for chunk in self.source:
            if chunk:
                yield chunk


async def read_encryption_header(
    source: AsyncIterator[bytes],
) -> tuple[bytes, bytes, _BufferedStream]:
    """Read and validate an encrypted archive header."""
    stream = _BufferedStream(source)
    header = await stream.read_exactly(HEADER_SIZE)
    if header[: len(MAGIC)] != MAGIC:
        raise EncryptionError("Unsupported encrypted archive format")
    salt_start = len(MAGIC)
    salt = header[salt_start : salt_start + SALT_SIZE]
    nonce = header[salt_start + SALT_SIZE :]
    return salt, nonce, stream


async def decrypt_stream(
    stream: _BufferedStream,
    key: bytes,
    *,
    salt: bytes,
    nonce: bytes,
) -> AsyncIterator[bytes]:
    """Decrypt an archive after read_encryption_header was called."""
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32 byte key")

    header = MAGIC + salt + nonce
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    decryptor.authenticate_additional_data(header)
    tail = b""

    async for chunk in stream.iter_remaining():
        data = tail + chunk
        if len(data) <= TAG_SIZE:
            tail = data
            continue
        ciphertext, tail = data[:-TAG_SIZE], data[-TAG_SIZE:]
        plaintext = decryptor.update(ciphertext)
        if plaintext:
            yield plaintext

    if len(tail) != TAG_SIZE:
        raise EncryptionError("Encrypted archive is truncated")

    try:
        final = decryptor.finalize_with_tag(tail)
    except InvalidTag as err:
        raise EncryptionError(
            "Archive authentication failed; the password or data is invalid"
        ) from err
    if final:
        yield final
