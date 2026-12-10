"""Tests for krypher.cli subcommands and file safety defaults."""

from pathlib import Path

import pytest

from krypher.cli import main


def test_cli_encrypt_decrypt_preserves_original_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KRYPHER_PASSWORD", "cli-secret-pw")
    target = tmp_path / "notes.txt"
    target.write_text("top secret", encoding="utf-8")

    assert main(["encrypt", str(target)]) == 0
    enc_file = tmp_path / "notes.txt.kry"
    assert enc_file.is_file()
    assert target.is_file()  # Safe-by-default: original preserved

    out_dir = tmp_path / "restored"
    assert main(["decrypt", str(enc_file), "-o", str(out_dir)]) == 0
    assert (out_dir / "notes.txt").read_text(encoding="utf-8") == "top secret"
    assert enc_file.is_file()  # Encrypted file also preserved by default


def test_cli_delete_original_and_password_file(tmp_path: Path) -> None:
    pw_file = tmp_path / "pw.txt"
    pw_file.write_text("file-pass\n", encoding="utf-8")

    target = tmp_path / "temp.txt"
    target.write_text("burn after encrypt", encoding="utf-8")

    assert (
        main(["encrypt", str(target), "--password-file", str(pw_file), "--delete-original"])
        == 0
    )
    enc_file = tmp_path / "temp.txt.kry"
    assert enc_file.is_file()
    assert not target.exists()

    assert (
        main(["decrypt", str(enc_file), "--password-file", str(pw_file), "--delete-original"])
        == 0
    )
    assert target.read_text(encoding="utf-8") == "burn after encrypt"
    assert not enc_file.exists()


def test_cli_refuses_overwrite_without_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KRYPHER_PASSWORD", "pw123")
    target = tmp_path / "item.txt"
    target.write_text("v1", encoding="utf-8")

    assert main(["encrypt", str(target)]) == 0
    # Second encrypt without --force should fail cleanly (exit code 1)
    assert main(["encrypt", str(target)]) == 1
    # With --force it succeeds
    assert main(["encrypt", str(target), "--force"]) == 0


def test_cli_multi_target_encrypt_and_inspect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KRYPHER_PASSWORD", "multi-pw")
    monkeypatch.chdir(tmp_path)

    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("A", encoding="utf-8")
    f2.write_text("B", encoding="utf-8")

    assert main(["encrypt", str(f1), str(f2)]) == 0
    bundle = tmp_path / "bundle.kry"
    assert bundle.is_file()
    assert main(["inspect", str(bundle)]) == 0

    dest = tmp_path / "unpacked"
    assert main(["decrypt", str(bundle), "-o", str(dest)]) == 0
    assert (dest / "bundle" / "a.txt").read_text(encoding="utf-8") == "A"
    assert (dest / "bundle" / "b.txt").read_text(encoding="utf-8") == "B"


def test_cli_keygen() -> None:
    assert main(["keygen", "--bytes", "16", "--count", "2"]) == 0
