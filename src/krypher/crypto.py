"""Cryptographic primitives and streaming AES-256-GCM file format for Krypher v2."""

from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

MAGIC = b"KRYP"
FORMAT_VERSION = 0x02
FLAG_IS_ARCHIVE = 0x01

SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB

# scrypt parameters fixed for format version 0x02
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LEN = 32

_HEADER_PREFIX_FMT = ">4sBB16s12sIH"
_HEADER_PREFIX_SIZE = struct.calcsize(_HEADER_PREFIX_FMT)

ProgressCallback = Callable[[int, int], None]


class KrypherError(Exception):
    """Base exception for Krypher cryptographic operations."""


class InvalidFormatError(KrypherError):
    """Raised when an encrypted file has an invalid or corrupted header/stream."""


class AuthenticationError(KrypherError):
    """Raised when password verification or GCM tag authentication fails."""


@dataclass(frozen=True, slots=True)
class FileHeader:
    """Self-describing binary header for Krypher v2 files."""

    version: int
    flags: int
    salt: bytes
    base_nonce: bytes
    chunk_size: int
    orig_name: str

    @property
    def is_archive(self) -> bool:
        return bool(self.flags & FLAG_IS_ARCHIVE)

    def encode(self) -> bytes:
        """Serialize the header to bytes."""
        name_bytes = self.orig_name.encode("utf-8")
        if len(name_bytes) > 65535:
            raise InvalidFormatError("Original filename exceeds 65535 UTF-8 bytes.")
        prefix = struct.pack(
            _HEADER_PREFIX_FMT,
            MAGIC,
            self.version,
            self.flags,
            self.salt,
            self.base_nonce,
            self.chunk_size,
            len(name_bytes),
        )
        return prefix + name_bytes

    @classmethod
    def read_from(cls, fp: BinaryIO) -> tuple[FileHeader, bytes]:
        """Read and validate a FileHeader from a binary stream."""
        prefix = fp.read(_HEADER_PREFIX_SIZE)
        if len(prefix) < _HEADER_PREFIX_SIZE:
            raise InvalidFormatError("File is too short to be a valid Krypher file.")

        magic, version, flags, salt, base_nonce, chunk_size, name_len = struct.unpack(
            _HEADER_PREFIX_FMT, prefix
        )
        if magic != MAGIC:
            raise InvalidFormatError("Invalid file signature (not a Krypher file).")
        if version != FORMAT_VERSION:
            raise InvalidFormatError(f"Unsupported Krypher format version: {version}.")
        if chunk_size == 0:
            raise InvalidFormatError("Invalid chunk size (0) in file header.")

        name_bytes = fp.read(name_len)
        if len(name_bytes) < name_len:
            raise InvalidFormatError("Truncated filename in Krypher file header.")
        try:
            orig_name = name_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidFormatError("Corrupted UTF-8 filename in Krypher header.") from exc

        header = cls(
            version=version,
            flags=flags,
            salt=salt,
            base_nonce=base_nonce,
            chunk_size=chunk_size,
            orig_name=orig_name,
        )
        return header, prefix + name_bytes


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from a password and salt using scrypt."""
    if not password:
        raise ValueError("Password must not be empty.")
    return scrypt(
        password.encode("utf-8"),
        salt,
        KEY_LEN,
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
    )


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit nonce per chunk by XORing the tail 8 bytes with chunk_index."""
    prefix = base_nonce[:4]
    tail_int = int.from_bytes(base_nonce[4:], "big") ^ chunk_index
    return prefix + tail_int.to_bytes(8, "big")


def _chunk_aad(header_bytes: bytes, chunk_index: int, is_last: bool) -> bytes:
    """Build Associated Authenticated Data binding header, chunk index, and finality."""
    return header_bytes + chunk_index.to_bytes(8, "big") + (b"\x01" if is_last else b"\x00")


def _read_exact(fp: BinaryIO, size: int) -> bytes:
    """Read exactly `size` bytes or raise InvalidFormatError if EOF is reached early."""
    data = fp.read(size)
    if len(data) < size:
        raise InvalidFormatError("Unexpected end of file while reading encrypted chunk.")
    return data


def _create_temp_output(target_path: Path) -> Path:
    """Create a temporary file in the same directory as target_path for atomic replacement."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=target_path.parent, prefix=f".{target_path.name}.", suffix=".tmp"
    )
    os.close(fd)
    return Path(tmp_name)


def encrypt_stream(
    input_path: Path,
    output_path: Path,
    password: str,
    orig_name: str,
    is_archive: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    progress_callback: ProgressCallback | None = None,
) -> FileHeader:
    """Encrypt `input_path` to `output_path` in authenticated AES-256-GCM chunks."""
    salt = get_random_bytes(SALT_SIZE)
    base_nonce = get_random_bytes(NONCE_SIZE)
    key = derive_key(password, salt)

    flags = FLAG_IS_ARCHIVE if is_archive else 0
    header = FileHeader(
        version=FORMAT_VERSION,
        flags=flags,
        salt=salt,
        base_nonce=base_nonce,
        chunk_size=chunk_size,
        orig_name=orig_name,
    )
    header_bytes = header.encode()
    total_size = input_path.stat().st_size
    bytes_done = 0

    tmp_path = _create_temp_output(output_path)
    try:
        with input_path.open("rb") as fin, tmp_path.open("wb") as fout:
            fout.write(header_bytes)

            current = fin.read(chunk_size)
            if not current:
                # Empty file: emit one authenticated empty final chunk
                cipher = AES.new(key, AES.MODE_GCM, nonce=_derive_chunk_nonce(base_nonce, 0))
                cipher.update(_chunk_aad(header_bytes, 0, True))
                ct, tag = cipher.encrypt_and_digest(b"")
                fout.write(struct.pack(">I", len(ct)))
                fout.write(ct)
                fout.write(tag)
                if progress_callback:
                    progress_callback(0, 0)
            else:
                idx = 0
                while current:
                    nxt = fin.read(chunk_size)
                    is_last = len(nxt) == 0

                    cipher = AES.new(
                        key, AES.MODE_GCM, nonce=_derive_chunk_nonce(base_nonce, idx)
                    )
                    cipher.update(_chunk_aad(header_bytes, idx, is_last))
                    ct, tag = cipher.encrypt_and_digest(current)

                    fout.write(struct.pack(">I", len(ct)))
                    fout.write(ct)
                    fout.write(tag)

                    bytes_done += len(current)
                    if progress_callback:
                        progress_callback(bytes_done, total_size)

                    current = nxt
                    idx += 1

        os.replace(tmp_path, output_path)
        return header
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def decrypt_stream(
    input_path: Path,
    output_path: Path,
    password: str,
    progress_callback: ProgressCallback | None = None,
) -> FileHeader:
    """Decrypt and authenticate `input_path` to `output_path`."""
    file_size = input_path.stat().st_size
    tmp_path = _create_temp_output(output_path)

    try:
        with input_path.open("rb") as fin, tmp_path.open("wb") as fout:
            header, header_bytes = FileHeader.read_from(fin)
            key = derive_key(password, header.salt)

            idx = 0
            saw_last = False
            while True:
                len_bytes = fin.read(4)
                if not len_bytes:
                    break
                if len(len_bytes) < 4:
                    raise InvalidFormatError("Corrupted chunk length in encrypted stream.")

                (ct_len,) = struct.unpack(">I", len_bytes)
                if ct_len > header.chunk_size + 1024:
                    raise InvalidFormatError("Chunk length exceeds declared chunk size.")

                ct = _read_exact(fin, ct_len)
                tag = _read_exact(fin, TAG_SIZE)
                is_last = fin.tell() == file_size

                cipher = AES.new(
                    key, AES.MODE_GCM, nonce=_derive_chunk_nonce(header.base_nonce, idx)
                )
                cipher.update(_chunk_aad(header_bytes, idx, is_last))
                try:
                    pt = cipher.decrypt_and_verify(ct, tag)
                except ValueError as exc:
                    raise AuthenticationError(
                        "Decryption failed: wrong password or corrupted/tampered file."
                    ) from exc

                fout.write(pt)
                if progress_callback:
                    progress_callback(fin.tell(), file_size)

                if is_last:
                    saw_last = True
                    break
                idx += 1

            if not saw_last:
                raise InvalidFormatError("Encrypted file is truncated (missing final chunk).")

        os.replace(tmp_path, output_path)
        return header
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def inspect_file(input_path: Path) -> FileHeader:
    """Read header metadata from an encrypted Krypher file without a password."""
    with input_path.open("rb") as fin:
        header, _ = FileHeader.read_from(fin)
        return header


def generate_random_bytes(
    count: int = 1, num_bytes: int = 16, as_hex: bool = False
) -> list[bytes | str]:
    """Generate cryptographically secure random byte sequences."""
    if count < 1 or num_bytes < 1:
        raise ValueError("count and num_bytes must be positive integers.")
    results: list[bytes | str] = []
    for _ in range(count):
        raw = get_random_bytes(num_bytes)
        results.append(raw.hex() if as_hex else raw)
    return results
