"""Tests for krypher.crypto streaming AES-256-GCM engine."""

from pathlib import Path

import pytest

from krypher.crypto import (
    FORMAT_VERSION,
    AuthenticationError,
    InvalidFormatError,
    decrypt_stream,
    encrypt_stream,
    generate_random_bytes,
    inspect_file,
)


def test_roundtrip_single_file(tmp_path: Path) -> None:
    src = tmp_path / "secret.txt"
    enc = tmp_path / "secret.txt.kry"
    dec = tmp_path / "restored.txt"
    payload = b"Hello Krypher v2! " * 100
    src.write_bytes(payload)

    header = encrypt_stream(src, enc, "strong-pass-123", orig_name="secret.txt")
    assert header.version == FORMAT_VERSION
    assert not header.is_archive
    assert header.orig_name == "secret.txt"

    dec_header = decrypt_stream(enc, dec, "strong-pass-123")
    assert dec_header.orig_name == "secret.txt"
    assert dec.read_bytes() == payload


def test_roundtrip_empty_file(tmp_path: Path) -> None:
    src = tmp_path / "empty.bin"
    enc = tmp_path / "empty.bin.kry"
    dec = tmp_path / "empty_out.bin"
    src.write_bytes(b"")

    encrypt_stream(src, enc, "pw", orig_name="empty.bin")
    decrypt_stream(enc, dec, "pw")
    assert dec.read_bytes() == b""


def test_roundtrip_multi_chunk(tmp_path: Path) -> None:
    src = tmp_path / "multi.bin"
    enc = tmp_path / "multi.kry"
    dec = tmp_path / "multi_out.bin"
    payload = bytes(range(256)) * 3  # 768 bytes
    src.write_bytes(payload)

    # Exact boundary + partial chunk with chunk_size=128 (6 chunks)
    encrypt_stream(src, enc, "pw", orig_name="multi.bin", chunk_size=128)
    decrypt_stream(enc, dec, "pw")
    assert dec.read_bytes() == payload


def test_wrong_password_rejected_and_no_partial_output(tmp_path: Path) -> None:
    src = tmp_path / "data.txt"
    enc = tmp_path / "data.kry"
    dec = tmp_path / "out.txt"
    src.write_bytes(b"sensitive content")

    encrypt_stream(src, enc, "correct-password", orig_name="data.txt")
    with pytest.raises(AuthenticationError):
        decrypt_stream(enc, dec, "wrong-password")

    assert not dec.exists()


def test_tampered_ciphertext_rejected(tmp_path: Path) -> None:
    src = tmp_path / "data.txt"
    enc = tmp_path / "data.kry"
    dec = tmp_path / "out.txt"
    src.write_bytes(b"tamper test payload" * 10)

    encrypt_stream(src, enc, "pw", orig_name="data.txt")
    raw = bytearray(enc.read_bytes())
    raw[-20] ^= 0xFF  # Flip bit inside ciphertext/tag area
    enc.write_bytes(bytes(raw))

    with pytest.raises(AuthenticationError):
        decrypt_stream(enc, dec, "pw")
    assert not dec.exists()


def test_truncated_stream_rejected(tmp_path: Path) -> None:
    src = tmp_path / "data.txt"
    enc = tmp_path / "data.kry"
    dec = tmp_path / "out.txt"
    src.write_bytes(b"A" * 300)

    encrypt_stream(src, enc, "pw", orig_name="data.txt", chunk_size=100)
    raw = enc.read_bytes()
    # Chop off the last 50 bytes
    enc.write_bytes(raw[:-50])

    with pytest.raises((AuthenticationError, InvalidFormatError)):
        decrypt_stream(enc, dec, "pw")
    assert not dec.exists()


def test_inspect_file_without_password(tmp_path: Path) -> None:
    src = tmp_path / "report.pdf"
    enc = tmp_path / "report.kry"
    src.write_bytes(b"%PDF-1.4 dummy")

    encrypt_stream(src, enc, "pw", orig_name="report.pdf", is_archive=False)
    info = inspect_file(enc)
    assert info.version == FORMAT_VERSION
    assert info.orig_name == "report.pdf"
    assert info.is_archive is False


def test_generate_random_bytes() -> None:
    hex_keys = generate_random_bytes(count=2, num_bytes=16, as_hex=True)
    assert len(hex_keys) == 2
    assert all(isinstance(k, str) and len(k) == 32 for k in hex_keys)

    raw_keys = generate_random_bytes(count=1, num_bytes=24, as_hex=False)
    assert isinstance(raw_keys[0], bytes)
    assert len(raw_keys[0]) == 24
