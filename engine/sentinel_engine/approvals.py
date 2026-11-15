"""Approval checks. The engine trusts nothing in an approval file except what it can re-verify.

An approval is a small JSON file written by a human (through the dashboard).
Before any change is applied the engine re-checks that:
  * it names this finding and this exact plan hash,
  * the proposal on disk still hashes to that value (nobody edited it),
  * the plan the engine would build *today* still has that hash (reality has not drifted),
  * the approver is on the approvers list, is eligible for this change, and
    is not involved in the finding,
  * the approval is recent enough (default 7 days),
  * the same decision was not already used for an earlier change (one approval, one change).

The file is written outside the engine, so its shape is not trusted either. A file that is not a
JSON object, or that holds the wrong kind of value in a field, is refused. It never stops the engine.
"""
from __future__ import annotations

import datetime as dt
import re

from .common import DataError, canonical, parse_timestamp, read_json, sha256_hex
from .remediation import plan_hash

UNREADABLE = "unreadable"
# The one timestamp shape the dashboard writes, with an optional fraction and offset. Python versions disagree
# about looser shapes (3.11 reads "20261107" as a date, 3.9 does not), and the answer must not depend on that.
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3}|\.\d{6})?(Z|[+-]\d{2}:\d{2})$")


def path_for(ws, finding_id):
    return ws.approvals / (finding_id + ".json")


def load(ws, finding_id):
    """The decision on file for a finding, or None when there is none.

    A file that cannot be used comes back as {"unreadable": reason}, which `validate` refuses.
    """
    try:
        data = read_json(path_for(ws, finding_id))
    except DataError:
        return {UNREADABLE: "it is not valid JSON"}
    if data is not None and not isinstance(data, dict):
        return {UNREADABLE: "it is not a JSON object"}
    return data


def fingerprint(approval):
    return sha256_hex(canonical(approval))


def spent(approval, history):
    """The ledger entry of the change this exact decision was already used for, or None.

    An approval is used once. When a finding is fixed and later comes back with the same plan, the old
    decision file is still on disk and still names the right plan hash. It must not apply the change a
    second time, and it must not make the new finding look decided.
    """
    sha, observed = fingerprint(approval), False
    for entry in history:
        if entry["event"] == "approval.observed" and entry["data"].get("approval_sha256") == sha:
            observed = True
        elif entry["event"] == "change.applied" and observed:
            return entry
    return None


def validate(approval, proposal, fresh_plan, cfg, now):
    """Return a list of problems. An empty list means the approval is valid."""
    if approval is None:
        return ["No approval on file"]
    if approval.get(UNREADABLE):
        return ["The approval file cannot be used: %s" % approval[UNREADABLE]]
    problems = []
    if approval.get("finding_id") != proposal["finding_id"]:
        problems.append("Approval is for a different finding")
    if approval.get("decision") != "approve":
        problems.append("Decision is '%s', not 'approve'" % approval.get("decision"))
    if approval.get("plan_hash") != proposal["plan_hash"]:
        problems.append("Approval was given for a different plan than the one on file")
    if plan_hash(proposal) != proposal["plan_hash"]:
        problems.append("The proposal file was modified after it was generated")
    if fresh_plan is None:
        problems.append("The finding is no longer present, so there is nothing to apply")
    elif fresh_plan["plan_hash"] != approval.get("plan_hash"):
        problems.append("The situation changed since approval; a new plan needs a new approval")
    people = {p["id"]: p for p in cfg["people"]}
    named = approval.get("approver")
    approver = people.get(named) if isinstance(named, str) else None
    if approver is None:
        problems.append("Approver '%s' is not on the approvers list" % (named,))
    elif fresh_plan is not None and approver["id"] not in fresh_plan["eligible_approvers"]:
        reason = next((e["reason"] for e in fresh_plan["excluded_approvers"] if e["id"] == approver["id"]), "not eligible")
        problems.append("Approver %s is not eligible for this change: %s" % (approver["name"], reason))
    try:
        stamp = approval["decided_at"]
        if not (isinstance(stamp, str) and _TIMESTAMP.match(stamp)):
            raise ValueError("not a timestamp")
        decided = parse_timestamp(stamp)
        if now - decided > dt.timedelta(days=cfg["approval_ttl_days"]):
            problems.append("Approval is older than %d days" % cfg["approval_ttl_days"])
        if decided - now > dt.timedelta(days=1):
            problems.append("Approval is dated in the future")
    except (KeyError, ValueError, OverflowError):
        problems.append("Approval has no valid decided_at timestamp")
    return problems
