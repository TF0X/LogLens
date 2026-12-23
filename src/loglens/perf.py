"""Cross-platform performance utilities (memory & CPU sampling, zero extra deps)."""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence


def _read_proc_status_kb(pid: int, field: str) -> int:
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith(field):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1])
    except OSError:
        return 0
    return 0


def sample_process_tree_rss_mib(child_pids: Sequence[int] = ()) -> float:
    """Best-effort aggregate RSS across coordinator and worker processes (in MiB).

    Uses `/proc/<pid>/status` on Linux, `resource.getrusage` on macOS, and optional
    `psutil` on Windows when installed (otherwise returns 0.0 without failing).
    """
    pids = [os.getpid(), *child_pids]
    if sys.platform.startswith("linux"):
        total_kb = sum(_read_proc_status_kb(pid, "VmRSS:") for pid in pids)
        return round(total_kb / 1024.0, 2)

    try:
        import psutil  # type: ignore[import-not-found]

        total = 0
        for pid in pids:
            try:
                total += psutil.Process(pid).memory_info().rss
            except Exception:
                continue
        return round(total / (1024.0 * 1024.0), 2)
    except ImportError:
        pass

    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        # On macOS ru_maxrss is bytes; on Linux it's KiB.
        if sys.platform == "darwin":
            return round(usage.ru_maxrss / (1024.0 * 1024.0), 2)
        return round(usage.ru_maxrss / 1024.0, 2)
    except Exception:
        return 0.0


def sample_process_tree_hwm_mib(child_pids: Sequence[int] = ()) -> float:
    """Best-effort aggregate high-water RSS across coordinator + known children."""
    pids = [os.getpid(), *child_pids]
    if sys.platform.startswith("linux"):
        total_kb = sum(_read_proc_status_kb(pid, "VmHWM:") for pid in pids)
        return round(total_kb / 1024.0, 2)
    return sample_process_tree_rss_mib(child_pids)
