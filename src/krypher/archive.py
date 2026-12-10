"""Safe ZIP archiving and extraction helpers for Krypher v2."""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Callable

from krypher.crypto import KrypherError

ProgressCallback = Callable[[int, int], None]


class ArchiveError(KrypherError):
    """Raised when archiving or extracting fails or violates safety checks."""


def _collect_entries(sources: list[Path], bundle_name: str | None) -> list[tuple[Path | None, str]]:
    """Collect (disk_path_or_None_for_dir, archive_arcname) pairs for ZIP creation."""
    entries: list[tuple[Path | None, str]] = []
    single_dir = len(sources) == 1 and sources[0].is_dir()

    for src in sources:
        if single_dir:
            root_prefix = Path(src.name)
        else:
            prefix_name = bundle_name or "bundle"
            root_prefix = Path(prefix_name) / src.name

        if src.is_file():
            entries.append((src, root_prefix.as_posix()))
        elif src.is_dir():
            # Ensure empty directories are preserved
            has_children = False
            for item in sorted(src.rglob("*")):
                has_children = True
                rel = item.relative_to(src)
                arcname = (root_prefix / rel).as_posix()
                if item.is_dir():
                    if not any(item.iterdir()):
                        entries.append((None, arcname.rstrip("/") + "/"))
                else:
                    entries.append((item, arcname))
            if not has_children:
                entries.append((None, root_prefix.as_posix().rstrip("/") + "/"))
        else:
            raise ArchiveError(f"Unsupported source path: {src}")

    return entries


def create_archive(
    sources: list[Path],
    zip_path: Path,
    bundle_name: str | None = None,
    progress_callback: ProgressCallback | None = None,
) -> None:
    """Compress one or more files/folders into a ZIP archive."""
    if not sources:
        raise ArchiveError("No source paths provided to archive.")

    entries = _collect_entries(sources, bundle_name)
    total = len(entries)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx, (disk_path, arcname) in enumerate(entries, start=1):
            if disk_path is None:
                zf.writestr(arcname, b"")
            else:
                zf.write(disk_path, arcname)
            if progress_callback:
                progress_callback(idx, total)


def extract_archive(
    zip_path: Path,
    dest_dir: Path,
    force: bool = False,
    progress_callback: ProgressCallback | None = None,
) -> list[Path]:
    """Safely extract a ZIP archive into `dest_dir` with Zip-Slip and collision checks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.infolist()
        targets: list[tuple[zipfile.ZipInfo, Path]] = []

        for info in members:
            member_path = Path(info.filename)
            if member_path.is_absolute():
                raise ArchiveError(f"Unsafe absolute path in archive: {info.filename}")

            target_path = (dest_resolved / member_path).resolve()
            if not target_path.is_relative_to(dest_resolved):
                raise ArchiveError(f"Unsafe path traversal in archive (Zip-Slip): {info.filename}")

            if not info.is_dir() and target_path.exists() and not force:
                raise FileExistsError(
                    f"Destination file already exists (use --force to overwrite): {target_path}"
                )
            targets.append((info, target_path))

        total = len(targets)
        top_levels: list[Path] = []
        seen_top: set[Path] = set()

        for idx, (info, target_path) in enumerate(targets, start=1):
            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
            else:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src_fp, target_path.open("wb") as dst_fp:
                    while chunk := src_fp.read(65536):
                        dst_fp.write(chunk)

            rel_parts = Path(info.filename).parts
            if rel_parts:
                top = dest_dir / rel_parts[0]
                if top not in seen_top:
                    seen_top.add(top)
                    top_levels.append(top)

            if progress_callback:
                progress_callback(idx, total)

        return top_levels
