# Krypher v2 Design Document

**Date:** 2026-12-10  
**Status:** Draft (Pending Builder Check & User Approval)  
**Scope:** Full project upgrade (Project-sized)

---

## 1. Intent & Why

Krypher v1 is a small Python CLI prototype that compresses and encrypts files/folders in the current working directory. While functional as a proof-of-concept, it has critical security and usability limitations:
- Hardcoded password, salt, and initialization vector (IV).
- Unauthenticated AES-CBC encryption (cannot detect wrong passwords or tampered files before producing corrupted ZIPs).
- Blindly sweeps and deletes all non-excluded files in the script's own directory.
- Loads entire files into memory at once and contains edge-case bugs (e.g., `os.path.exists(int)` on `file_writer.write(...)`, filename collisions between files and folders sharing a stem).

The goal of **Krypher v2** is to transform Krypher into a secure, reliable, and pleasant-to-use personal file/folder encryption tool—retaining its lightweight terminal identity while upgrading the cryptography, file safety, CLI ergonomics, and test coverage to production quality.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Authenticated Encryption:** Use **AES-256-GCM** with per-file random salt and nonce, plus memory-hard key derivation (**scrypt**), so wrong passwords or modified files are detected immediately.
- **Streaming / Chunked Processing:** Encrypt and decrypt files in fixed-size chunks so large files do not exhaust RAM.
- **Self-Describing File Format:** Store format version (which determines the KDF algorithm/parameters), salt, base nonce, chunk size, and original filename/archive metadata in a binary header.
- **Safe-by-Default File Handling:**
  - Target explicit file(s) or folder(s) instead of sweeping the current directory.
  - Never delete original files/folders unless explicitly requested (`--delete-original` or explicit confirmation in interactive mode).
  - Never silently overwrite existing output files unless `--force` or explicit confirmation is given.
  - Write outputs atomically via temporary files so failed operations never leave corrupted partial outputs.
- **Hybrid CLI + Interactive TUI:**
  - Support direct CLI subcommands (`encrypt`, `decrypt`, `inspect`, `keygen`) for fast/scripted use.
  - Support an interactive TUI mode (when launched without arguments) using `rich` for menus, hidden password prompts, progress bars, and summary tables.
- **Clean Packaging & Tests:** Organize under `src/krypher/` with `pyproject.toml`, `requirements.txt`, and a `pytest` suite.

### Non-Goals
- **Desktop GUI** (e.g., CustomTkinter, PySide6, Electron).
- **Backward compatibility with v1 `.whoishusni` files** (v1 used hardcoded credentials and unauthenticated AES-CBC; v2 targets a clean, secure format).
- **Cloud storage integration, key servers, or asymmetric (PGP/RSA) key exchange.**

### Anti-Goals
- Silent data loss (deleting originals on failure or overwriting existing files without consent).
- Storing plaintext passwords, raw keys, or unauthenticated ciphertext.
- Reading entire multi-gigabyte files into memory.

---

## 3. Constraints

- **Python Version:** Python 3.10+ (consistent with existing `match/case` usage).
- **Platform:** Windows-first compatibility (path handling, permissions, atomic file replacement), while remaining standard cross-platform Python.
- **Dependencies:** Keep external dependencies minimal: `pycryptodome` and `rich` (plus `pytest` for development/testing). `colorama` is replaced by `rich`.

---

## 4. Approaches Considered

1. **Approach A — Pure CLI + Modern Crypto Engine:**
   Upgrade the crypto engine and wrap it in a standard `argparse` CLI. Lightweight and scriptable, but lacks interactive polish and visual progress feedback.
2. **Approach B — Desktop GUI (`CustomTkinter` / `PySide6`):**
   Wrap the engine in a graphical desktop app with drag-and-drop. Friendly for non-technical users, but adds heavy dependencies, GUI threading complexity, and departs from Krypher's fast terminal identity.
3. **Approach C — Hybrid CLI + Interactive TUI (`rich`) + Modern Crypto Engine *(Selected)*:**
   Combines a production-grade streaming AES-256-GCM engine with both direct CLI subcommands and a `rich`-powered interactive terminal UI. Keeps dependencies light while maximizing security, usability, and daily ergonomics.

---

## 5. Architecture & Technical Design (Key Decisions)

### 5.1 Project Layout
- `pyproject.toml` & `requirements.txt`
- `src/krypher/`
  - `__init__.py`
  - `__main__.py` — module entry point (`python -m krypher`)
  - `crypto.py` — scrypt KDF, binary header encode/decode, chunked AES-256-GCM streaming encrypt/decrypt, `inspect` metadata reader, random key/password generator
  - `archive.py` — folder/multi-file ZIP compression and safe extraction (with Zip-Slip path traversal protection)
  - `ui.py` — `rich` console, banner, hidden password prompts (with confirmation on encrypt), progress bars, and result tables
  - `cli.py` — `argparse` subcommand router + interactive TUI loop
- `main.py` — thin root-level launcher delegating to `krypher.cli.main()` so `python main.py` continues to work seamlessly.
- **Legacy Cleanup *(Design Call)*:** Remove the 5 obsolete v1 root scripts (`cipherbuilder.py`, `cipherattributes.py`, `byte_generator.py`, `mybanner.py`, `readmegen.py`) once `src/krypher/` is in place, keeping the repository clean.
- `tests/` — `test_crypto.py`, `test_archive.py`, `test_cli.py`

### 5.2 Cryptographic Specification & Binary Format (`KRYP` v2)
- **KDF:** `Crypto.Protocol.KDF.scrypt(password, salt, key_len=32, N=16384, r=8, p=1)` producing a 256-bit AES key. *(Design Call: KDF parameters `N=16384, r=8, p=1` are fixed for `version = 0x02` rather than stored in extra header fields.)*
- **Cipher:** `AES.MODE_GCM` (256-bit key).
- **Binary Header:**
  1. `magic` (4 bytes): `b"KRYP"`
  2. `version` (1 byte, uint8): `0x02`
  3. `flags` (1 byte, uint8): bit `0` = `is_archive` (`1` if folder/archive, `0` if single file)
  4. `salt` (16 bytes): cryptographically random per file
  5. `base_nonce` (12 bytes): cryptographically random per file
  6. `chunk_size` (4 bytes, big-endian uint32): default `1048576` (1 MiB)
  7. `name_len` (2 bytes, big-endian uint16)
  8. `orig_name` (`name_len` bytes, UTF-8): original file or folder name
- **Chunked Stream & Anti-Tampering:**
  - For chunk `i` (`0, 1, 2, ...`):
    - `chunk_nonce` (12 bytes): `base_nonce` with its last 8 bytes XORed by `i` (big-endian uint64).
    - `aad`: `header_bytes + i.to_bytes(8, "big") + bytes([1 if is_last else 0])`.
      - Binding `header_bytes`, chunk index `i`, and `is_last` into AAD prevents header tampering, chunk reordering, and stream truncation.
  - Each chunk record on disk: `[4-byte big-endian uint32 ciphertext_len][ciphertext][16-byte GCM tag]`.
  - Empty files (0 bytes) produce a single empty final chunk (`ciphertext_len = 0`, `is_last = 1`) so authentication still runs.
  - On decryption failure (wrong password or corrupted/tampered chunk), delete the temporary output file immediately and raise a clean authentication error.

### 5.3 File & Folder Handling
- **Single File:** Streamed directly into `.kry` (or user-specified `--ext` / custom extension). Original filename is stored in the header and restored on decrypt.
- **Folder (or multiple targets):** Compressed into a temporary ZIP inside `tempfile.TemporaryDirectory`, then streamed into `.kry` with `is_archive=1`.
  - *(Design Call — Archive Layout):* Archiving a single folder `foo/` preserves `foo/` as the top-level directory inside the ZIP so decrypting into `dest/` restores `dest/foo/`. Archiving multiple targets stores them inside a top-level folder named after the archive stem (e.g., `bundle/`) so decryption never scatters loose files.
  - On decrypt, decrypted to a temporary ZIP and extracted safely (validating every member path stays within the destination directory to prevent Zip-Slip).
- **Default Output Naming *(Design Call)*:**
  - Encrypt (single target): `<target_name>.kry` (or `<target_name>.<custom_ext>`) in the target's parent directory (or `--output` path).
  - Encrypt (multiple targets): `bundle.kry` in the current working directory (with `orig_name = "bundle"`) unless `--output` specifies a file path.
  - Decrypt: Supports one or more `.kry` inputs in batch. Restores each original file/folder into `--output` directory (default: alongside each `.kry` file, i.e. `input_path.parent`).
  - Collision handling: Refuse to overwrite an existing output file/folder unless `--force` is passed (or user confirms in interactive mode). With `--force`, existing files are overwritten and existing folders are merged/updated in-place without deleting unrelated files.
- **Safe Delete:** Originals are preserved by default. Only deleted if `--delete-original` is passed (or user explicitly confirms in interactive mode) **after** encryption/decryption succeeds and is verified.

### 5.4 CLI & Interactive TUI Behavior
- **CLI Subcommands:**
  - `krypher encrypt <path...> [-o OUTPUT] [--ext EXT] [--password-file PATH] [--delete-original] [--force]`
  - `krypher decrypt <path...> [-o OUTPUT_DIR] [--password-file PATH] [--delete-original] [--force]`
  - `krypher inspect <path>` — displays header metadata (version, archive flag, original name, chunk size) without needing a password.
  - `krypher keygen [--bytes N] [--count C] [--hex]` — generates cryptographically secure random bytes/tokens (replaces `byte_generator.py`).
- **Non-Interactive / Scripted Password Input *(Design Call)*:**
  - CLI subcommands accept `--password-file <path>` (use `-` to read from `stdin`) or the `KRYPHER_PASSWORD` environment variable. When neither is provided, they fall back to a hidden interactive prompt (with double-entry confirmation on `encrypt` only when running interactively).
- **Interactive Mode (`krypher` with no subcommand):**
  - Displays `rich` Krypher banner and menu: `1. Encrypt`, `2. Decrypt`, `3. Inspect File`, `4. Generate Random Key/Bytes`, `0. Exit`.
  - Prompts for path(s), hidden password (`getpass` / `rich.prompt.Prompt(password=True)` with confirmation on encrypt), optional custom extension, and explicit confirmation if user wants to delete original files.
  - Shows `rich` progress bar during compression/encryption/decryption and a summary table on completion.

---

## 6. What Is Left to the Builder

- Exact `rich` color palette, banner styling, and table formatting details.
- Internal helper function decomposition and exact CLI flag aliases (e.g., `-f`/`--force`, `-d`/`--delete-original`).
- Comprehensive `pytest` test cases covering round-trip file/folder encryption, empty files, multi-chunk files, wrong password, tampered bytes/truncation, Zip-Slip protection, and CLI argument handling.
