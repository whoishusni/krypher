# Krypher v2

**Krypher** (*Kry(Cry)ptography and Cipher*) is an authenticated file and folder encryption tool for the terminal, featuring both direct CLI subcommands and an interactive `rich` TUI.

## Features

- **Authenticated Encryption:** AES-256-GCM with per-file random 16-byte salt, 12-byte base nonce, and `scrypt` key derivation (`N=16384, r=8, p=1`).
- **Tamper & Truncation Protection:** Header metadata, chunk index, and finality flags are bound via GCM Associated Authenticated Data (AAD). Wrong passwords or modified files are rejected before writing output.
- **Streaming / Chunked I/O:** Processes files in 1 MiB chunks with atomic temporary-file writes.
- **Safe by Default:** Never deletes original files/folders or overwrites existing destinations unless `--delete-original` / `--force` is explicitly specified.
- **Folder & Multi-Target Support:** Compresses folders/bundles into a ZIP archive with Zip-Slip path traversal protection.
- **Hybrid CLI + TUI:** Run `python main.py` (or `krypher`) for the interactive menu, or use direct subcommands for automation.

## Installation

```bash
pip install -r requirements.txt
# Optional: install as an editable package to use the `krypher` command directly
pip install -e .
```

## Usage

### Interactive Mode
```bash
python main.py
```

### CLI Subcommands
```bash
# Encrypt a single file (creates secret.txt.kry, preserves original)
python main.py encrypt secret.txt

# Encrypt a folder with a custom extension and delete original after verification
python main.py encrypt my_folder --ext enc --delete-original

# Encrypt multiple targets into a bundle
python main.py encrypt file1.txt file2.txt -o backup.kry

# Decrypt file(s)
python main.py decrypt secret.txt.kry -o restored/

# Inspect header metadata without a password
python main.py inspect secret.txt.kry

# Generate cryptographically secure random hex keys
python main.py keygen --bytes 32 --count 2
```

For non-interactive/scripted usage, pass `--password-file <path>` (or `-` for `stdin`) or set the `KRYPHER_PASSWORD` environment variable.

## Running Tests

```bash
pytest -v
```
