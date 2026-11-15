"""Regression checks, written independently from the policy engine on purpose.

The policy engine finds problems with a breadth-first walk of the group graph.
These checks answer the same questions with a different, deliberately naive
method (repeat until no new group is found). If the two ever disagree, one of
them has a bug, which is exactly what a regression suite is for.

Two families:
  posture  - "is the estate clean?"  Expected to fail before remediation.
  safety   - "did we break anything?"  Must pass at all times: business
             continuity assertions and audit-trail integrity.
"""
from __future__ import annotations

from . import ledger
from .common import CLASS_RANK, PERM_RANK, days_between, iso, parse_date, require_json


def groups_of(snap, principal):
    """Every group the principal belongs to, directly or through nesting."""
    found, changed = set(), True
    while changed:
        changed = False
        for name, group in snap.groups.items():
            if name in found:
                continue
            members = set(group["members"])
            if principal in members or (found & members):
                found.add(name)
                changed = True
    return found


def level(snap, principal, resource_id):
    held = groups_of(snap, principal) | {principal}
    best = None
    for entry in snap.resources[resource_id]["acl"]:
        if entry["principal"] in held and (best is None or PERM_RANK[entry["permission"]] > PERM_RANK[best]):
            best = entry["permission"]
    return best


def _active_exception(snap, principal, resource_id, held, policy):
    for exc in snap.exceptions:
        if exc["principal"] != principal or policy not in exc["policies"]:
            continue
        scope = exc.get("scope", {})
        if (scope.get("resource") == resource_id or scope.get("group") in held) and parse_date(exc["expires"]) >= snap.date:
            return True
    return False


def posture_violations(snap):
    out = {"P1": [], "P2": [], "P3": [], "P4": [], "P5": []}
    grace_move = snap.policies["POL-AC-001"]["params"]["grace_days"]
    for uid, user in sorted(snap.users.items()):
        if user["status"] != "active":
            continue
        moved_recently = bool(user.get("department_changed")) and days_between(parse_date(user["department_changed"]), snap.date) <= grace_move
        held = groups_of(snap, uid) | {uid}
        for rid, res in sorted(snap.resources.items()):
            if res["classification"] != "Restricted" or level(snap, uid, rid) is None:
                continue
            if user["department"] in (res.get("allowed_departments") or [res["owner_department"]]) or moved_recently:
                continue
            if _active_exception(snap, uid, rid, held, "POL-AC-002") or _active_exception(snap, uid, rid, held, "POL-AC-001"):
                continue
            out["P1"].append("%s:%s" % (uid, rid))
    p3 = snap.policies["POL-AC-003"]["params"]
    for uid, user in sorted(snap.users.items()):
        if user["status"] != "active" and user.get("disabled_date") and days_between(parse_date(user["disabled_date"]), snap.date) > p3["grace_days"]:
            for name, group in snap.groups.items():
                if uid in group["members"] and name not in p3["baseline_groups"]:
                    out["P2"].append("%s:%s" % (uid, name))
    p2 = snap.policies["POL-AI-002"]["params"]
    for aid, agent in sorted(snap.agents.items()):
        if agent["status"] != "active":
            continue
        held = groups_of(snap, aid) | {aid}
        for rid, res in sorted(snap.resources.items()):
            lvl = level(snap, aid, rid)
            if lvl is None or _active_exception(snap, aid, rid, held, "POL-AI-002"):
                continue
            bad_read = res["classification"] in p2["forbidden_read_classes"]
            bad_write = res["classification"] in p2["forbidden_write_classes"] and PERM_RANK[lvl] >= PERM_RANK["Modify"]
            if bad_read or bad_write:
                out["P3"].append("%s:%s" % (aid, rid))
        owner = snap.users.get(agent.get("owner"))
        if owner is None or owner["status"] != "active":
            out["P4"].append(aid)
    flags = snap.policies["POL-DP-001"]["params"]["flag_to_class"]
    for did, doc in sorted(snap.documents.items()):
        if not doc["flags"]:
            continue
        needed = max((flags[f] for f in doc["flags"]), key=lambda c: CLASS_RANK[c])
        if CLASS_RANK[doc["label"]] < CLASS_RANK[needed] or CLASS_RANK[snap.resources[doc["resource"]]["classification"]] < CLASS_RANK[needed]:
            out["P5"].append(did)
    return out


POSTURE_NAMES = {
    "P1": "Nobody outside the allowed departments holds Restricted access (outside grace period or exception)",
    "P2": "No departed person is still in a group beyond the baseline",
    "P3": "No AI agent reads Restricted data or writes to Confidential data without an exception",
    "P4": "Every active AI agent has an active human owner",
    "P5": "Every document carries a label and location at least as protective as its content requires",
}


def safety_checks(ws, snap, expected):
    results = []
    failures = []
    for item in expected["assertions"]:
        lvl = level(snap, item["principal"], item["resource"])
        if lvl is None or PERM_RANK[lvl] < PERM_RANK[item["at_least"]]:
            failures.append("%s lost %s on %s (%s)" % (item["principal"], item["at_least"], item["resource"], item["reason"]))
    results.append({"id": "S1", "name": "Business continuity: access people still need is intact", "passed": not failures, "violations": failures})

    ok, problems = ledger.verify_chain(ws)
    results.append({"id": "S2", "name": "Audit ledger hash chain is intact", "passed": ok, "violations": problems})

    # One approval covers one change. An approval that was already used for an earlier change does not count again.
    unused = {}
    missing = []
    for entry in ledger.read_all(ws):
        key = (entry["subject"], str(entry["data"].get("plan_hash")))
        if entry["event"] == "approval.observed":
            unused[key] = unused.get(key, 0) + 1
        elif entry["event"] == "change.applied":
            if unused.get(key, 0) > 0:
                unused[key] -= 1
            else:
                missing.append("Change to %s (entry %d) has no matching approval in the ledger" % (entry["subject"], entry["seq"]))
    results.append({"id": "S3", "name": "Every applied change was preceded by a matching approval", "passed": not missing, "violations": missing})
    return results


def run(ws, snap, now):
    expected = require_json(ws.config / "expected-access.json")
    violations = posture_violations(snap)
    posture = [{"id": key, "name": POSTURE_NAMES[key], "passed": not items, "violations": items}
               for key, items in sorted(violations.items())]
    safety = safety_checks(ws, snap, expected)
    return {"ran_at": iso(now), "posture": posture, "safety": safety,
            "safety_ok": all(s["passed"] for s in safety), "posture_ok": all(p["passed"] for p in posture)}


def flat_posture(result):
    return {"%s:%s" % (p["id"], v) for p in result["posture"] for v in p["violations"]}
