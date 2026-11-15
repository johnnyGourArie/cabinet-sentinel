"""Tamper-evident audit ledger.

An append-only JSON Lines file. Every entry stores the SHA-256 of the previous
entry, so editing or deleting any past line breaks the chain from that point
on and `verify_chain` reports exactly where. This is the same idea as a
blockchain without any of the machinery: a hash chain, plus Git history on top.

It detects tampering; it does not prevent it. Pair it with file permissions
(or a protected Git branch) that stop agents from writing here directly.
"""
from __future__ import annotations

import json

from .common import canonical, iso, sha256_hex

GENESIS = "0" * 64
UNREADABLE = "ledger.unreadable"
# What every entry carries. A line without these (edited by hand, or cut short by a crash) is kept as a
# placeholder so the rest of the engine can still run and the chain check can say which line it was.
_SHAPE = {"seq": int, "ts": str, "actor": str, "event": str, "subject": str, "data": dict, "prev_hash": str, "hash": str}


def _hash(entry):
    return sha256_hex(canonical({k: v for k, v in entry.items() if k != "hash"}))


def read_all(ws):
    path = ws.ledger_path
    if not path.exists():
        return []
    entries = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                entry = None
            if not (isinstance(entry, dict) and all(type(entry.get(k)) is t for k, t in _SHAPE.items())) or entry["event"] == UNREADABLE:
                entry = {"seq": len(entries) + 1, "ts": "", "actor": "unknown", "event": UNREADABLE, "subject": "ledger",
                         "data": {"line": number}, "prev_hash": "", "hash": ""}
            entries.append(entry)
    return entries


def append(ws, now, actor, event, subject, data=None):
    ws.audit.mkdir(parents=True, exist_ok=True)
    entries = read_all(ws)
    prev = entries[-1]["hash"] if entries else GENESIS
    entry = {"seq": len(entries) + 1, "ts": iso(now), "actor": actor, "event": event,
             "subject": subject, "data": data or {}, "prev_hash": prev}
    entry["hash"] = _hash(entry)
    with ws.ledger_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def verify_chain(ws):
    """Return (ok, problems). A problem names the first broken entry."""
    problems = []
    prev = GENESIS
    for index, entry in enumerate(read_all(ws), start=1):
        if entry["event"] == UNREADABLE:
            problems.append("Entry %d: line %d is not a ledger entry (it was edited, or a write was cut short)"
                            % (index, entry["data"]["line"]))
            break
        if entry.get("seq") != index:
            problems.append("Entry %d: sequence number is %s (an entry was removed or reordered)" % (index, entry.get("seq")))
            break
        if entry.get("prev_hash") != prev:
            problems.append("Entry %d: previous-hash link is broken (an earlier entry changed)" % index)
            break
        if entry.get("hash") != _hash(entry):
            problems.append("Entry %d: content does not match its hash (this entry was edited)" % index)
            break
        prev = entry["hash"]
    return (not problems), problems


def open_finding_ids(ws):
    """Replay the ledger to learn which findings are currently open."""
    open_ids = set()
    for entry in read_all(ws):
        if entry["event"] == "finding.opened":
            open_ids.add(entry["subject"])
        elif entry["event"] == "finding.closed":
            open_ids.discard(entry["subject"])
    return open_ids
