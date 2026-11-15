"""Shared helpers: canonical JSON, hashing, dates, atomic file writes.

Everything in the engine is plain Python standard library so it runs
unchanged on macOS, Linux and Windows with no install step.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile
from pathlib import Path

CLASS_ORDER = ["Public", "Internal", "Confidential", "Restricted"]
CLASS_RANK = {name: i for i, name in enumerate(CLASS_ORDER)}
PERM_ORDER = ["Read", "Modify", "FullControl"]
PERM_RANK = {name: i for i, name in enumerate(PERM_ORDER)}
SEVERITY_ORDER = ["Low", "Medium", "High", "Critical"]
USE_ACTIONS = {"read", "download", "modify", "copy", "delete"}


def canonical(obj) -> str:
    """Stable JSON text: sorted keys, no whitespace. Used for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def short_id(prefix: str, obj, length: int = 6) -> str:
    """Deterministic short id, for example EV-3fa9c1."""
    return "%s-%s" % (prefix, sha256_hex(canonical(obj))[:length])


class DataError(ValueError):
    """A file the engine was asked to read exists but cannot be used. The message names the file."""


def read_json(path, default=None):
    """The parsed file, or `default` when it does not exist. A file that is not JSON raises DataError."""
    path = Path(path)
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except ValueError as exc:  # covers a JSON syntax error and bytes that are not UTF-8
        raise DataError("%s is not valid JSON (%s)" % (path, exc)) from exc


def require_json(path):
    """Like read_json, for files the engine cannot work without. A missing file raises FileNotFoundError."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(str(path))
    return read_json(path)


def read_text(path) -> str:
    """Text written outside the engine (agent reports). Bytes that are not UTF-8 never raise; they become U+FFFD."""
    return Path(path).read_bytes().decode("utf-8", errors="replace")


def write_json(path, obj) -> None:
    """Atomic, pretty, key-sorted write so Git diffs stay small and readable."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(obj, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        os.replace(tmp, str(path))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def parse_date(text: str) -> dt.date:
    return dt.date.fromisoformat(str(text)[:10])


def days_between(earlier: dt.date, later: dt.date) -> int:
    return (later - earlier).days


def utc_now() -> dt.datetime:
    env = os.environ.get("SENTINEL_NOW")
    if env:
        return parse_timestamp(env)
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def parse_timestamp(text: str) -> dt.datetime:
    text = str(text).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).replace(microsecond=0)


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def max_class(names):
    """Highest classification in an iterable, or None when empty."""
    best = None
    for name in names:
        if best is None or CLASS_RANK[name] > CLASS_RANK[best]:
            best = name
    return best


def max_perm(names):
    best = None
    for name in names:
        if best is None or PERM_RANK[name] > PERM_RANK[best]:
            best = name
    return best
