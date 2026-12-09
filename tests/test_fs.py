"""Safe writes (FORMAT.md section 7.5) and the commit point they promise."""

from __future__ import annotations

import errno
import os
import shutil
import stat
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

import pytest

from secure_string_cipher import fs


def _failing_dir_sync(code: int) -> Callable[[int], None]:
    real = os.fsync

    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(code, os.strerror(code))
        real(fd)

    return fsync


@pytest.mark.parametrize("replace", [True, False])
def test_a_failed_folder_sync_is_reported_after_the_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace: bool
) -> None:
    if os.name != "posix":
        pytest.skip("folders are synced on POSIX only")
    path = tmp_path / "out"
    monkeypatch.setattr(os, "fsync", _failing_dir_sync(errno.EIO))
    with pytest.raises(fs.NotDurable):
        fs.write_atomic(path, lambda out: out.write(b"new"), replace=replace)
    assert path.read_bytes() == b"new"  # the write did happen
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_a_folder_that_cannot_be_synced_is_not_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "out"
    monkeypatch.setattr(os, "fsync", _failing_dir_sync(errno.EINVAL))
    fs.write_atomic(path, lambda out: out.write(b"new"), replace=False)
    assert path.read_bytes() == b"new"


def test_replace_swaps_the_whole_file(tmp_path: Path) -> None:
    path = tmp_path / "out"
    path.write_bytes(b"old and longer")
    fs.write_atomic(path, lambda out: out.write(b"new"), replace=True)
    assert path.read_bytes() == b"new"
    with pytest.raises(FileExistsError):
        fs.write_atomic(path, lambda out: out.write(b"x"), replace=False)
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_an_error_while_writing_leaves_the_old_file(tmp_path: Path) -> None:
    path = tmp_path / "out"
    path.write_bytes(b"old")

    def broken(out: BinaryIO) -> None:
        raise RuntimeError

    with pytest.raises(RuntimeError):
        fs.write_atomic(path, broken, replace=True)
    assert path.read_bytes() == b"old"
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_a_drive_without_hard_links_still_publishes_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Audit finding 3: FAT and exFAT refuse os.link. Codex on #195: the
    fallback is an atomic rename that never replaces, not a reservation."""
    if os.name != "posix":
        pytest.skip("Windows publishes with a rename")

    def no_link(src: object, dst: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    path = tmp_path / "out"
    fs.write_atomic(path, lambda out: out.write(b"new"), replace=False)
    assert path.read_bytes() == b"new"
    with pytest.raises(FileExistsError):
        fs.write_atomic(path, lambda out: out.write(b"x"), replace=False)
    assert path.read_bytes() == b"new"
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_a_drive_without_a_no_replace_rename_copies_into_a_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FAT and exFAT on macOS refuse both os.link and renamex_np(RENAME_EXCL)
    with ENOTSUP, so SSC could not write a new file to a USB stick."""
    if os.name != "posix":
        pytest.skip("Windows publishes with a rename")

    def unsupported(*_: object) -> None:
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(os, "link", unsupported)
    monkeypatch.setattr(fs, "_rename_no_replace", unsupported)
    path = tmp_path / "out"
    fs.write_atomic(path, lambda out: out.write(b"new"), replace=False)
    assert path.read_bytes() == b"new"
    assert stat.S_IMODE(path.stat().st_mode) == fs.FILE_MODE
    with pytest.raises(FileExistsError):
        fs.write_atomic(path, lambda out: out.write(b"x"), replace=False)
    assert path.read_bytes() == b"new"
    assert [p.name for p in tmp_path.iterdir()] == ["out"]

    def full_drive(source: BinaryIO, out: BinaryIO) -> None:
        out.write(b"part")
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(shutil, "copyfileobj", full_drive)
    with pytest.raises(OSError, match="No space"):
        fs.write_atomic(tmp_path / "two", lambda out: out.write(b"x"), replace=False)
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_a_long_name_is_not_made_longer(tmp_path: Path) -> None:
    """Audit finding 17: the temporary name used to add 22 characters."""
    path = tmp_path / ("a" * 250)  # under the 255 limit, but not with 22 more
    fs.write_atomic(path, lambda out: out.write(b"new"), replace=False)
    assert path.read_bytes() == b"new"
