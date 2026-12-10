"""CLI subcommands and interactive TUI for Krypher v2."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

from rich.prompt import Prompt

from krypher import __version__, ui
from krypher.archive import create_archive, extract_archive
from krypher.crypto import (
    KrypherError,
    decrypt_stream,
    encrypt_stream,
    generate_random_bytes,
    inspect_file,
)


def resolve_password(password_file: str | None, confirm: bool) -> str:
    """Resolve password from --password-file, KRYPHER_PASSWORD env var, or prompt."""
    if password_file is not None:
        if password_file == "-":
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            pw_path = Path(password_file)
            if not pw_path.is_file():
                raise KrypherError(f"Password file not found: {pw_path}")
            pw = pw_path.read_text(encoding="utf-8").splitlines()[0].rstrip("\r\n")
        if not pw:
            raise KrypherError("Password provided via file/stdin is empty.")
        return pw

    env_pw = os.environ.get("KRYPHER_PASSWORD")
    if env_pw:
        return env_pw

    return ui.prompt_password(confirm=confirm)


def _delete_paths(paths: list[Path]) -> None:
    """Remove original files or directories after verified success."""
    for p in paths:
        if p.is_file() or p.is_symlink():
            p.unlink()
        elif p.is_dir():
            shutil.rmtree(p)


def run_encrypt(
    paths: list[Path],
    output: Path | None,
    ext: str,
    password: str,
    delete_original: bool = False,
    force: bool = False,
    show_progress: bool = True,
) -> Path:
    """Encrypt one or more files/folders into a single Krypher file."""
    if not paths:
        raise KrypherError("No input paths provided.")

    resolved_paths: list[Path] = []
    for p in paths:
        if not p.exists():
            raise FileNotFoundError(f"Input path does not exist: {p}")
        resolved_paths.append(p)

    clean_ext = ext.lstrip(".") or "kry"
    is_archive = len(resolved_paths) > 1 or resolved_paths[0].is_dir()

    if output is not None:
        output_path = output
    elif len(resolved_paths) == 1:
        output_path = resolved_paths[0].parent / f"{resolved_paths[0].name}.{clean_ext}"
    else:
        output_path = Path.cwd() / f"bundle.{clean_ext}"

    if output_path.exists() and not force:
        raise FileExistsError(
            f"Output file already exists (use --force to overwrite): {output_path}"
        )

    orig_name = resolved_paths[0].name if len(resolved_paths) == 1 else output_path.stem

    if is_archive:
        with tempfile.TemporaryDirectory(prefix="krypher_enc_") as tmp_dir:
            zip_path = Path(tmp_dir) / "payload.zip"
            create_archive(resolved_paths, zip_path, bundle_name=output_path.stem)
            _encrypt_with_optional_progress(
                zip_path, output_path, password, orig_name, True, show_progress
            )
    else:
        _encrypt_with_optional_progress(
            resolved_paths[0], output_path, password, orig_name, False, show_progress
        )

    if delete_original:
        _delete_paths(resolved_paths)

    return output_path


def _encrypt_with_optional_progress(
    input_path: Path,
    output_path: Path,
    password: str,
    orig_name: str,
    is_archive: bool,
    show_progress: bool,
) -> None:
    if not show_progress:
        encrypt_stream(input_path, output_path, password, orig_name=orig_name, is_archive=is_archive)
        return

    total = input_path.stat().st_size
    with ui.make_progress() as progress:
        task_id = progress.add_task(f"Encrypting {orig_name}", total=max(total, 1))

        def on_progress(done: int, tot: int) -> None:
            progress.update(task_id, completed=done if tot > 0 else 1)

        encrypt_stream(
            input_path,
            output_path,
            password,
            orig_name=orig_name,
            is_archive=is_archive,
            progress_callback=on_progress,
        )


def run_decrypt(
    enc_path: Path,
    output_dir: Path | None,
    password: str,
    delete_original: bool = False,
    force: bool = False,
    show_progress: bool = True,
) -> list[Path]:
    """Decrypt a single Krypher file to `output_dir` (or alongside `enc_path`)."""
    if not enc_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {enc_path}")

    dest_dir = output_dir if output_dir is not None else enc_path.parent
    header = inspect_file(enc_path)

    if header.is_archive:
        with tempfile.TemporaryDirectory(prefix="krypher_dec_") as tmp_dir:
            zip_path = Path(tmp_dir) / "decrypted.zip"
            _decrypt_with_optional_progress(enc_path, zip_path, password, show_progress)
            restored = extract_archive(zip_path, dest_dir, force=force)
    else:
        safe_name = Path(header.orig_name).name
        if not safe_name:
            raise KrypherError("Encrypted file header contains an invalid empty filename.")
        target_file = dest_dir / safe_name
        if target_file.exists() and not force:
            raise FileExistsError(
                f"Destination file already exists (use --force to overwrite): {target_file}"
            )
        dest_dir.mkdir(parents=True, exist_ok=True)
        _decrypt_with_optional_progress(enc_path, target_file, password, show_progress)
        restored = [target_file]

    if delete_original:
        enc_path.unlink()

    return restored


def _decrypt_with_optional_progress(
    enc_path: Path, output_path: Path, password: str, show_progress: bool
) -> None:
    if not show_progress:
        decrypt_stream(enc_path, output_path, password)
        return

    total = enc_path.stat().st_size
    with ui.make_progress() as progress:
        task_id = progress.add_task(f"Decrypting {enc_path.name}", total=max(total, 1))

        def on_progress(done: int, tot: int) -> None:
            progress.update(task_id, completed=done if tot > 0 else 1)

        decrypt_stream(enc_path, output_path, password, progress_callback=on_progress)


def _parse_interactive_paths(raw: str) -> list[Path]:
    """Parse comma-separated paths, stripping surrounding quotes and whitespace."""
    parts = [p.strip().strip('"').strip("'") for p in raw.split(",")]
    return [Path(p) for p in parts if p]


def interactive_menu() -> int:
    """Run the interactive Rich TUI menu."""
    ui.show_banner()

    while True:
        ui.console.print("\n[bold cyan]=== Menu ===[/bold cyan]")
        ui.console.print("  [bold]1.[/bold] Encrypt File / Folder")
        ui.console.print("  [bold]2.[/bold] Decrypt File")
        ui.console.print("  [bold]3.[/bold] Inspect Encrypted File")
        ui.console.print("  [bold]4.[/bold] Generate Random Key / Bytes")
        ui.console.print("  [bold]0.[/bold] Exit")

        choice = Prompt.ask(
            "[bold yellow]Choose menu[/bold yellow]",
            choices=["0", "1", "2", "3", "4"],
            default="0",
            console=ui.console,
        )

        try:
            if choice == "0":
                ui.console.print("[dim]Goodbye.[/dim]")
                return 0

            if choice == "1":
                raw_paths = Prompt.ask(
                    "Path(s) to encrypt (comma-separated for multiple)",
                    console=ui.console,
                )
                paths = _parse_interactive_paths(raw_paths)
                if not paths:
                    ui.console.print("[red]No paths entered.[/red]")
                    continue

                ext = Prompt.ask("Output extension", default="kry", console=ui.console)
                password = ui.prompt_password(confirm=True)
                force = ui.prompt_confirm("Overwrite output if it already exists?", default=False)
                delete_orig = ui.prompt_confirm(
                    "[bold red]Delete original file(s) after encryption?[/bold red]",
                    default=False,
                )
                out = run_encrypt(
                    paths,
                    output=None,
                    ext=ext,
                    password=password,
                    delete_original=delete_orig,
                    force=force,
                )
                ui.show_summary_table(
                    "Encryption Complete",
                    [(", ".join(str(p) for p in paths), str(out), "Encrypted")],
                )

            elif choice == "2":
                raw_paths = Prompt.ask(
                    "Encrypted file path(s) (comma-separated for batch)",
                    console=ui.console,
                )
                paths = _parse_interactive_paths(raw_paths)
                if not paths:
                    ui.console.print("[red]No paths entered.[/red]")
                    continue

                raw_out = Prompt.ask(
                    "Output directory (leave blank for same folder as encrypted file)",
                    default="",
                    console=ui.console,
                ).strip().strip('"').strip("'")
                out_dir = Path(raw_out) if raw_out else None
                password = ui.prompt_password(confirm=False)
                force = ui.prompt_confirm("Overwrite existing destination files?", default=False)
                delete_orig = ui.prompt_confirm(
                    "[bold red]Delete encrypted file(s) after decryption?[/bold red]",
                    default=False,
                )

                rows: list[tuple[str, str, str]] = []
                for enc_p in paths:
                    restored = run_decrypt(
                        enc_p,
                        output_dir=out_dir,
                        password=password,
                        delete_original=delete_orig,
                        force=force,
                    )
                    rows.append((str(enc_p), ", ".join(str(r) for r in restored), "Decrypted"))
                ui.show_summary_table("Decryption Complete", rows)

            elif choice == "3":
                raw_path = Prompt.ask("Encrypted file path", console=ui.console).strip().strip('"')
                p = Path(raw_path)
                header = inspect_file(p)
                ui.show_inspect_table(p, header)

            elif choice == "4":
                num_bytes = int(Prompt.ask("Bytes per key", default="32", console=ui.console))
                count = int(Prompt.ask("Count", default="1", console=ui.console))
                tokens = generate_random_bytes(count=count, num_bytes=num_bytes, as_hex=True)
                for idx, tok in enumerate(tokens, start=1):
                    ui.console.print(f"[green]{idx}.[/green] {tok}")

        except (KrypherError, OSError, ValueError) as exc:
            ui.console.print(f"[bold red]Error:[/bold red] {exc}")


def build_parser() -> argparse.ArgumentParser:
    """Build the Krypher CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="krypher",
        description="Krypher v2 - Authenticated AES-256-GCM file and folder encryption",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    # encrypt
    enc_p = subparsers.add_parser("encrypt", help="Encrypt file(s) or folder(s)")
    enc_p.add_argument("paths", nargs="+", type=Path, help="File(s) or folder(s) to encrypt")
    enc_p.add_argument("-o", "--output", type=Path, default=None, help="Output file path")
    enc_p.add_argument("--ext", default="kry", help="Custom output extension (default: kry)")
    enc_p.add_argument(
        "--password-file",
        default=None,
        help="Read password from file (use '-' for stdin)",
    )
    enc_p.add_argument(
        "-d",
        "--delete-original",
        action="store_true",
        help="Delete original file(s)/folder(s) after verified encryption",
    )
    enc_p.add_argument("-f", "--force", action="store_true", help="Overwrite existing output file")

    # decrypt
    dec_p = subparsers.add_parser("decrypt", help="Decrypt Krypher file(s)")
    dec_p.add_argument("paths", nargs="+", type=Path, help="Encrypted file(s) to decrypt")
    dec_p.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Destination directory (default: alongside each encrypted file)",
    )
    dec_p.add_argument(
        "--password-file",
        default=None,
        help="Read password from file (use '-' for stdin)",
    )
    dec_p.add_argument(
        "-d",
        "--delete-original",
        action="store_true",
        help="Delete encrypted file(s) after verified decryption",
    )
    dec_p.add_argument(
        "-f", "--force", action="store_true", help="Overwrite existing destination files"
    )

    # inspect
    ins_p = subparsers.add_parser("inspect", help="Inspect header metadata of an encrypted file")
    ins_p.add_argument("path", type=Path, help="Encrypted file to inspect")

    # keygen
    key_p = subparsers.add_parser("keygen", help="Generate cryptographically secure random bytes")
    key_p.add_argument("--bytes", type=int, default=32, help="Number of bytes (default: 32)")
    key_p.add_argument("--count", type=int, default=1, help="Number of keys to generate")
    key_p.add_argument(
        "--raw",
        action="store_true",
        help="Print Python bytes repr instead of hex",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        return interactive_menu()

    try:
        if args.command == "encrypt":
            pw = resolve_password(args.password_file, confirm=(args.password_file is None and not os.environ.get("KRYPHER_PASSWORD")))
            out = run_encrypt(
                args.paths,
                output=args.output,
                ext=args.ext,
                password=pw,
                delete_original=args.delete_original,
                force=args.force,
            )
            ui.show_summary_table(
                "Encryption Complete",
                [(", ".join(str(p) for p in args.paths), str(out), "Encrypted")],
            )
            return 0

        if args.command == "decrypt":
            pw = resolve_password(args.password_file, confirm=False)
            rows: list[tuple[str, str, str]] = []
            for enc_p in args.paths:
                restored = run_decrypt(
                    enc_p,
                    output_dir=args.output,
                    password=pw,
                    delete_original=args.delete_original,
                    force=args.force,
                )
                rows.append((str(enc_p), ", ".join(str(r) for r in restored), "Decrypted"))
            ui.show_summary_table("Decryption Complete", rows)
            return 0

        if args.command == "inspect":
            header = inspect_file(args.path)
            ui.show_inspect_table(args.path, header)
            return 0

        if args.command == "keygen":
            tokens = generate_random_bytes(
                count=args.count, num_bytes=args.bytes, as_hex=not args.raw
            )
            for tok in tokens:
                print(tok)
            return 0

    except (KrypherError, OSError, ValueError) as exc:
        ui.console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1

    return 0
