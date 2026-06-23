"""Tests for streaming backup encryption."""

from collections.abc import AsyncIterator

import pytest

from custom_components.git_backup.crypto import (
    EncryptionError,
    decrypt_metadata,
    decrypt_stream,
    derive_key,
    encrypt_metadata,
    encrypt_stream,
    encrypted_size,
    read_encryption_header,
)


async def chunks(data: bytes, size: int = 7) -> AsyncIterator[bytes]:
    for offset in range(0, len(data), size):
        yield data[offset : offset + size]


async def collect(source: AsyncIterator[bytes]) -> bytes:
    return b"".join([chunk async for chunk in source])


def test_metadata_encryption_round_trip_and_authentication() -> None:
    key = derive_key("a sufficiently long test password", bytes(range(16)))
    encrypted = encrypt_metadata(b'{"name":"private"}', key)
    assert b"private" not in encrypted
    assert decrypt_metadata(encrypted, key) == b'{"name":"private"}'

    tampered = bytearray(encrypted)
    tampered[-1] ^= 1
    with pytest.raises(EncryptionError):
        decrypt_metadata(bytes(tampered), key)


@pytest.mark.asyncio
async def test_encrypt_decrypt_round_trip() -> None:
    plaintext = (b"Home Assistant backup data" * 100) + b"!"
    salt = bytes(range(16))
    key = derive_key("a sufficiently long test password", salt)
    encrypted = await collect(
        encrypt_stream(chunks(plaintext), key, salt=salt, nonce=bytes(range(12)))
    )

    assert len(encrypted) == encrypted_size(len(plaintext))
    assert plaintext not in encrypted

    found_salt, nonce, stream = await read_encryption_header(chunks(encrypted, 5))
    found_key = derive_key("a sufficiently long test password", found_salt)
    decrypted = await collect(
        decrypt_stream(stream, found_key, salt=found_salt, nonce=nonce)
    )
    assert decrypted == plaintext


@pytest.mark.asyncio
async def test_tampered_archive_is_rejected() -> None:
    salt = bytes(range(16))
    key = derive_key("a sufficiently long test password", salt)
    encrypted = bytearray(
        await collect(encrypt_stream(chunks(b"secret"), key, salt=salt))
    )
    encrypted[-1] ^= 1

    found_salt, nonce, stream = await read_encryption_header(chunks(bytes(encrypted)))
    with pytest.raises(EncryptionError):
        await collect(decrypt_stream(stream, key, salt=found_salt, nonce=nonce))


@pytest.mark.asyncio
async def test_wrong_password_is_rejected() -> None:
    salt = bytes(range(16))
    key = derive_key("correct and sufficiently long", salt)
    encrypted = await collect(encrypt_stream(chunks(b"secret"), key, salt=salt))
    found_salt, nonce, stream = await read_encryption_header(chunks(encrypted))
    wrong_key = derive_key("incorrect but sufficiently long", found_salt)

    with pytest.raises(EncryptionError):
        await collect(decrypt_stream(stream, wrong_key, salt=found_salt, nonce=nonce))
