"""
Cross-process execution lock preventing concurrent destructive Disk Investigator runs
on the same plan_id or overlapping target paths (D05), with kernel-backed stale cleanup.
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, Iterator, Optional, Sequence

from ..path_policy import canonicalize_path

if sys.platform == "win32":
    import msvcrt
else:
    msvcrt = None  # pragma: no cover


class ExecutionConcurrencyError(RuntimeError):
    """Raised when another active Disk Investigator execution conflicts with plan/targets."""


def _paths_overlap(path_a: str, path_b: str) -> bool:
    a = canonicalize_path(path_a).lower().rstrip("\\/")
    b = canonicalize_path(path_b).lower().rstrip("\\/")
    if not a or not b:
        return False
    return a == b or a.startswith(b + "\\") or b.startswith(a + "\\")


def _try_lock_byte0(fd: int) -> bool:
    if msvcrt is None:
        return True
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _lock_blocking(fd: int, timeout_sec: float = 3.0) -> None:
    if msvcrt is None:
        return
    deadline = time.monotonic() + timeout_sec
    while True:
        if _try_lock_byte0(fd):
            return
        if time.monotonic() >= deadline:
            raise ExecutionConcurrencyError("Timed out acquiring execution coordinator index lock.")
        time.sleep(0.05)


def _unlock_byte0(fd: int) -> None:
    if msvcrt is None:
        return
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


@contextmanager
def acquire_execution_lock(
    cache_dir: Path,
    plan_id: str,
    target_paths: Sequence[str],
) -> Iterator[Path]:
    """
    Acquires an OS-locked lease for (plan_id, target_paths).
    - Byte-range locks a companion '.lck' file while storing readable metadata in '.json'.
    - Automatically cleans up stale lease pairs when kernel releases locks after PID exit/termination.
    - Fails closed if another live execution targets the same plan_id, overlapping paths,
      or holds an active lock whose metadata cannot be read.
    """
    locks_dir = Path(cache_dir) / "locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    index_lock_path = locks_dir / ".coordinator.lock"

    idx_fd = os.open(str(index_lock_path), os.O_CREAT | os.O_RDWR)
    lease_lck_fd: Optional[int] = None
    lease_lck_path: Optional[Path] = None
    lease_meta_path: Optional[Path] = None

    try:
        if os.fstat(idx_fd).st_size == 0:
            os.write(idx_fd, b"0")
        _lock_blocking(idx_fd)

        try:
            canon_targets = [canonicalize_path(p) for p in target_paths]
            for lck_candidate in locks_dir.glob("exec_*.lck"):
                meta_candidate = lck_candidate.with_suffix(".json")
                probe_fd = None
                stale = False
                try:
                    probe_fd = os.open(str(lck_candidate), os.O_RDWR)
                    if _try_lock_byte0(probe_fd):
                        # Lock succeeded -> previous owner exited or was killed; OS released byte 0
                        stale = True
                except FileNotFoundError:
                    continue
                except OSError:
                    stale = False
                finally:
                    if probe_fd is not None:
                        if stale:
                            _unlock_byte0(probe_fd)
                        try:
                            os.close(probe_fd)
                        except OSError:
                            pass

                if stale:
                    for stale_p in (lck_candidate, meta_candidate):
                        try:
                            stale_p.unlink()
                        except OSError:
                            pass
                    continue

                # Active lock held by another live invocation -> inspect metadata
                try:
                    raw = meta_candidate.read_text(encoding="utf-8")
                    meta: Dict = json.loads(raw)
                except (OSError, ValueError) as exc:
                    raise ExecutionConcurrencyError(
                        f"CONCURRENT_EXECUTION_CONFLICT: Active lock '{lck_candidate.name}' "
                        f"is held with unreadable metadata ({exc}). Refusing overlapping execution."
                    ) from exc

                other_plan = meta.get("plan_id")
                other_pid = meta.get("pid")
                other_paths = meta.get("target_paths") or []
                if other_plan == plan_id:
                    raise ExecutionConcurrencyError(
                        f"CONCURRENT_EXECUTION_CONFLICT: Plan '{plan_id}' is already executing in PID {other_pid}."
                    )
                for tp in canon_targets:
                    for op in other_paths:
                        if _paths_overlap(tp, op):
                            raise ExecutionConcurrencyError(
                                f"CONCURRENT_EXECUTION_CONFLICT: Target '{tp}' overlaps active cleanup "
                                f"target '{op}' in plan '{other_plan}' (PID {other_pid})."
                            )

            stem = f"exec_{os.getpid()}_{uuid.uuid4().hex[:8]}"
            lease_lck_path = locks_dir / f"{stem}.lck"
            lease_meta_path = locks_dir / f"{stem}.json"

            payload = json.dumps({
                "pid": os.getpid(),
                "plan_id": plan_id,
                "target_paths": canon_targets,
                "created_at_epoch": time.time(),
            }).encode("utf-8")
            lease_meta_path.write_bytes(payload)

            lease_lck_fd = os.open(str(lease_lck_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(lease_lck_fd, b"1")
            os.fsync(lease_lck_fd)
            _lock_blocking(lease_lck_fd)
        finally:
            _unlock_byte0(idx_fd)
            os.close(idx_fd)

        yield lease_meta_path
    finally:
        if lease_lck_fd is not None:
            _unlock_byte0(lease_lck_fd)
            try:
                os.close(lease_lck_fd)
            except OSError:
                pass
        for p_clean in (lease_lck_path, lease_meta_path):
            if p_clean is not None:
                try:
                    p_clean.unlink()
                except OSError:
                    pass
