"""Write files that hold scan results, evidence or incidents so only the owner can read them.

Scan history carries target URLs, payloads, response snippets and sometimes
session tokens caught in evidence. The default umask (usually 022) left those
files world-readable on shared machines.
"""

import contextlib
import os
import tempfile
from pathlib import Path

PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700


def ensure_private_dir(path: str | Path) -> Path:
    """Create ``path`` (and parents) if missing; a directory this call creates gets mode 0700."""
    directory = Path(path)
    if not directory.exists():
        directory.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    return directory


def write_private_bytes(path: str | Path, data: bytes) -> None:
    """Atomically replace ``path`` with ``data``, readable and writable by the owner only."""
    target = Path(path)
    ensure_private_dir(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        # mkstemp already creates the file 0600; chmod keeps it so on odd platforms.
        os.chmod(tmp_name, PRIVATE_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)
        raise


def write_private_text(path: str | Path, text: str, encoding: str = "utf-8") -> None:
    """Text variant of :func:`write_private_bytes`."""
    write_private_bytes(path, text.encode(encoding))
