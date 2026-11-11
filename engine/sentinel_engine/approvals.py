"""Approval checks. The engine trusts nothing in an approval file except what it can re-verify.

An approval is a small JSON file written by a human (through the dashboard).
Before any change is applied the engine re-checks that:
  * it names this finding and this exact plan hash,
  * the proposal on disk still hashes to that value (nobody edited it),
  * the plan the engine would build *today* still has that hash (reality has not drifted),
  * the approver is on the approvers list, is eligible for this change, and
    is not involved in the finding,
  * the approval is recent enough (default 7 days).
"""
from __future__ import annotations

import datetime as dt

from .common import parse_timestamp, read_json
from .remediation import plan_hash


def path_for(ws, finding_id):
    return ws.approvals / (finding_id + ".json")


def load(ws, finding_id):
    return read_json(path_for(ws, finding_id))


def validate(approval, proposal, fresh_plan, cfg, now):
    """Return a list of problems. An empty list means the approval is valid."""
    if approval is None:
        return ["No approval on file"]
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
    approver = people.get(approval.get("approver"))
    if approver is None:
        problems.append("Approver '%s' is not on the approvers list" % approval.get("approver"))
    elif fresh_plan is not None and approver["id"] not in fresh_plan["eligible_approvers"]:
        reason = next((e["reason"] for e in fresh_plan["excluded_approvers"] if e["id"] == approver["id"]), "not eligible")
        problems.append("Approver %s is not eligible for this change: %s" % (approver["name"], reason))
    try:
        decided = parse_timestamp(approval["decided_at"])
        if now - decided > dt.timedelta(days=cfg["approval_ttl_days"]):
            problems.append("Approval is older than %d days" % cfg["approval_ttl_days"])
        if decided - now > dt.timedelta(days=1):
            problems.append("Approval is dated in the future")
    except (KeyError, ValueError):
        problems.append("Approval has no valid decided_at timestamp")
    return problems
