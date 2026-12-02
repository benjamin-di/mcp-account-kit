from __future__ import annotations

import multiprocessing
import os
import stat
import time
from pathlib import Path

import pytest

from mcp_account_kit.fsio import atomic_write_bytes, atomic_write_json, file_key, locked, read_private


def test_atomic_write_bytes_mode_0600(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "secret.bin"
    atomic_write_bytes(target, b"hello-world")
    assert target.read_bytes() == b"hello-world"
    mode = stat.S_IMODE(os.stat(target).st_mode)
    assert mode == 0o600


def test_atomic_write_json_deterministic(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    atomic_write_json(target, {"b": 2, "a": 1})
    assert target.read_text(encoding="utf-8") == '{\n  "a": 1,\n  "b": 2\n}\n'


def test_read_private_refuses_symlinks_and_caps_size(tmp_path: Path) -> None:
    real = tmp_path / "real.bin"
    atomic_write_bytes(real, b"0123456789")
    link = tmp_path / "link.bin"
    link.symlink_to(real)

    assert read_private(real, 5) == b"012345"
    with pytest.raises(OSError):
        read_private(link, 100)


def test_file_key_changes_on_replace(tmp_path: Path) -> None:
    target = tmp_path / "file.bin"
    assert file_key(target) is None
    atomic_write_bytes(target, b"v1")
    k1 = file_key(target)
    assert k1 is not None
    atomic_write_bytes(target, b"v2-longer")
    k2 = file_key(target)
    assert k2 is not None
    assert k2 != k1


def _lock_worker(lock_path_str: str, out_path_str: str, delay: float) -> None:
    lock_path = Path(lock_path_str)
    out_path = Path(out_path_str)
    with locked(lock_path):
        start = time.monotonic()
        time.sleep(delay)
        end = time.monotonic()
        with out_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{start:.6f},{end:.6f}\n")


def test_locked_serializes_across_processes(tmp_path: Path) -> None:
    lock_path = tmp_path / ".test.lock"
    out_path = tmp_path / "intervals.txt"
    ctx = multiprocessing.get_context("spawn")
    p1 = ctx.Process(target=_lock_worker, args=(str(lock_path), str(out_path), 0.15))
    p2 = ctx.Process(target=_lock_worker, args=(str(lock_path), str(out_path), 0.15))
    p1.start()
    p2.start()
    p1.join(timeout=10)
    p2.join(timeout=10)
    assert p1.exitcode == 0
    assert p2.exitcode == 0

    rows = [
        tuple(float(v) for v in line.split(",")) for line in out_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    assert len(rows) == 2
    rows.sort()
    assert rows[1][0] >= rows[0][1] - 0.01
