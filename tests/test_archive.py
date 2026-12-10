"""Tests for krypher.archive safe ZIP packing and extraction."""

import zipfile
from pathlib import Path

import pytest

from krypher.archive import ArchiveError, create_archive, extract_archive


def test_single_folder_roundtrip_preserves_structure_and_empty_dir(tmp_path: Path) -> None:
    src_dir = tmp_path / "project"
    (src_dir / "sub").mkdir(parents=True)
    (src_dir / "empty_dir").mkdir()
    (src_dir / "a.txt").write_text("alpha", encoding="utf-8")
    (src_dir / "sub" / "b.txt").write_text("beta", encoding="utf-8")

    zip_path = tmp_path / "out.zip"
    create_archive([src_dir], zip_path)

    dest = tmp_path / "extracted"
    top = extract_archive(zip_path, dest)
    assert top == [dest / "project"]
    assert (dest / "project" / "a.txt").read_text(encoding="utf-8") == "alpha"
    assert (dest / "project" / "sub" / "b.txt").read_text(encoding="utf-8") == "beta"
    assert (dest / "project" / "empty_dir").is_dir()


def test_multi_source_bundle_uses_bundle_folder(tmp_path: Path) -> None:
    f1 = tmp_path / "one.txt"
    f2 = tmp_path / "two.txt"
    f1.write_text("1", encoding="utf-8")
    f2.write_text("2", encoding="utf-8")

    zip_path = tmp_path / "bundle.zip"
    create_archive([f1, f2], zip_path, bundle_name="mybundle")

    dest = tmp_path / "out"
    extract_archive(zip_path, dest)
    assert (dest / "mybundle" / "one.txt").read_text(encoding="utf-8") == "1"
    assert (dest / "mybundle" / "two.txt").read_text(encoding="utf-8") == "2"


def test_zip_slip_is_blocked(tmp_path: Path) -> None:
    malicious_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(malicious_zip, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")

    dest = tmp_path / "safe_dest"
    with pytest.raises(ArchiveError, match="Zip-Slip"):
        extract_archive(malicious_zip, dest)
    assert not (tmp_path / "escaped.txt").exists()


def test_extract_collision_requires_force(tmp_path: Path) -> None:
    src = tmp_path / "doc.txt"
    src.write_text("new", encoding="utf-8")
    zip_path = tmp_path / "doc.zip"
    create_archive([src], zip_path, bundle_name="box")

    dest = tmp_path / "dest"
    (dest / "box").mkdir(parents=True)
    (dest / "box" / "doc.txt").write_text("old", encoding="utf-8")

    with pytest.raises(FileExistsError):
        extract_archive(zip_path, dest, force=False)
    assert (dest / "box" / "doc.txt").read_text(encoding="utf-8") == "old"

    extract_archive(zip_path, dest, force=True)
    assert (dest / "box" / "doc.txt").read_text(encoding="utf-8") == "new"
