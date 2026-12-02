"""Atomic report file writes."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path


def atomic_write_text(path: str, text: str) -> None:
    """Write *text* to *path* via a temp file + replace.

    A path that already exists as a directory is refused, so a typo like
    ``-o reports/`` cannot replace or fill a folder. The parent directory
    must already exist. A crash mid-write cannot leave a truncated report.
    """
    dest = Path(path)
    if dest.exists() and dest.is_dir():
        raise OSError(f"Is a directory: {path}")
    parent = dest.parent
    if not parent.exists() or not parent.is_dir():
        raise OSError(f"No such directory: {parent}")
    fd, tmp = tempfile.mkstemp(prefix=".netrecon-", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
