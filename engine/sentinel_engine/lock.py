"""One engine run at a time.

Two runs that write at the same moment could both append ledger entry N, which breaks the hash chain,
or both act on the same approval. Every command that writes takes this lock first, so a second run
waits for the first one to finish.

It is a lock file created with O_EXCL, which behaves the same on macOS, Linux and Windows and needs
nothing outside the standard library. A run that dies without releasing it is noticed in two ways:
on macOS and Linux the process id inside the file is checked, and everywhere a lock older than
STALE_SECONDS is treated as abandoned.
"""
from __future__ import annotations

import contextlib
import os
import time

WAIT_SECONDS = 30     # how long a second run waits for the first before giving up
STALE_SECONDS = 600   # a lock older than this was left behind by a run that died
NAME = ".engine.lock"


class Busy(RuntimeError):
    """Another engine run holds the lock and did not finish in time."""


def _abandoned(path, stale, clock):
    """True when the run that wrote this lock is gone. False when the file vanished or the run is alive."""
    try:
        age = clock() - path.stat().st_mtime
        owner = path.read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return False  # released (or half written) between two looks; the caller simply tries again
    if age > stale:
        return True
    if os.name == "posix" and owner.isdigit() and age > 1:
        try:
            os.kill(int(owner), 0)  # signal 0 sends nothing; it only asks whether the process exists
        except ProcessLookupError:
            return True
        except OSError:
            return False  # it exists and belongs to someone else
    return False


@contextlib.contextmanager
def engine_lock(ws, wait=None, stale=None, sleep=time.sleep, clock=time.time):
    wait = WAIT_SECONDS if wait is None else wait
    stale = STALE_SECONDS if stale is None else stale
    ws.sentinel.mkdir(parents=True, exist_ok=True)
    path = ws.sentinel / NAME
    deadline = clock() + wait
    while True:
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            if _abandoned(path, stale, clock):
                with contextlib.suppress(OSError):
                    path.unlink()
                continue
            if clock() >= deadline:
                raise Busy("Another engine run is in progress (lock file %s). Try again in a moment. "
                           "If you are sure nothing is running, delete that file." % path)
            sleep(0.05)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("%d\n" % os.getpid())
        yield path
    finally:
        with contextlib.suppress(OSError):
            path.unlink()
