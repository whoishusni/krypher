"""Rich-powered terminal UI helpers for Krypher v2."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)
from rich.prompt import Confirm, Prompt
from rich.table import Table

from krypher import __version__
from krypher.crypto import FileHeader

console = Console()

BANNER_ART = r"""
 /$$   /$$                               /$$
| $$  /$$/                              | $$
| $$ /$$/   /$$$$$$  /$$   /$$  /$$$$$$ | $$$$$$$   /$$$$$$   /$$$$$$
| $$$$$/   /$$__  $$| $$  | $$ /$$__  $$| $$__  $$ /$$__  $$ /$$__  $$
| $$  $$  | $$  \__/| $$  | $$| $$  \ $$| $$  \ $$| $$$$$$$$| $$  \__/
| $$\  $$ | $$      | $$  | $$| $$  | $$| $$  | $$| $$_____/| $$
| $$ \  $$| $$      |  $$$$$$$| $$$$$$$/| $$  | $$|  $$$$$$$| $$
|__/  \__/|__/       \____  $$| $$____/ |__/  |__/ \_______/|__/
                     /$$  | $$| $$
                    |  $$$$$$/| $$
                     \______/ |__/
""".strip("\n")


def show_banner() -> None:
    """Display the Krypher ASCII banner."""
    panel = Panel(
        f"[bold cyan]{BANNER_ART}[/bold cyan]\n\n"
        f"[bold white]Krypher v{__version__}[/bold white]  "
        "[dim]|  AES-256-GCM + scrypt  |  Authenticated File & Folder Encryption[/dim]",
        border_style="bright_blue",
        padding=(1, 2),
    )
    console.print(panel)


def prompt_password(confirm: bool = False) -> str:
    """Prompt the user for a non-empty password without echoing."""
    while True:
        password = Prompt.ask("[bold yellow]Password[/bold yellow]", password=True, console=console)
        if not password:
            console.print("[red]Password cannot be empty.[/red]")
            continue
        if not confirm:
            return password
        confirm_pw = Prompt.ask(
            "[bold yellow]Confirm Password[/bold yellow]", password=True, console=console
        )
        if password != confirm_pw:
            console.print("[red]Passwords do not match. Please try again.[/red]")
            continue
        return password


def prompt_confirm(message: str, default: bool = False) -> bool:
    """Ask a yes/no confirmation question."""
    return Confirm.ask(message, default=default, console=console)


def make_progress() -> Progress:
    """Create a configured Rich progress bar for file operations."""
    return Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(),
        DownloadColumn(),
        TransferSpeedColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    )


def show_inspect_table(path: Path, header: FileHeader) -> None:
    """Display header metadata for an encrypted Krypher file."""
    table = Table(title=f"Inspect: {path.name}", border_style="cyan")
    table.add_column("Property", style="bold cyan")
    table.add_column("Value", style="white")

    table.add_row("Format Version", f"v{header.version}")
    table.add_row("Type", "Archive (ZIP)" if header.is_archive else "Single File")
    table.add_row("Original Name", header.orig_name)
    table.add_row("Chunk Size", f"{header.chunk_size:,} bytes")
    table.add_row("Salt (hex)", header.salt.hex())
    table.add_row("Base Nonce (hex)", header.base_nonce.hex())

    console.print(table)


def show_summary_table(title: str, rows: list[tuple[str, str, str]]) -> None:
    """Display a summary table of completed operations."""
    table = Table(title=title, border_style="green")
    table.add_column("Source", style="cyan")
    table.add_column("Output", style="white")
    table.add_column("Status", style="bold green")

    for src, out, status in rows:
        table.add_row(src, out, status)

    console.print(table)
