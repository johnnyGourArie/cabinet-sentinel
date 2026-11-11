"""Remediation plans: built by deterministic code, never written by a model.

A plan lists the exact directory changes (a small allowlist of action types),
the manual follow-ups that cannot be automated, and the expected outcome:
which access disappears and which access must survive. The plan is hashed.
A human approves that exact hash, so an approval cannot be reused for a
different change.
"""
from __future__ import annotations

from .common import CLASS_RANK, PERM_RANK, canonical, max_class, sha256_hex

ACTION_TYPES = ("remove_group_member", "set_agent_owner", "set_classification", "move_document")


def _remove(group, member, why):
    return {"type": "remove_group_member", "group": group, "member": member, "why": why,
            "inverse": {"type": "add_group_member", "group": group, "member": member}}


# --------------------------------------------------------------- simulation
def grants_after_removals(snap, principal, removals):
    """Effective access for `principal` if the (group, member) pairs were removed.
    Works on the live snapshot, then restores it, so planning never changes data."""
    saved = {}
    try:
        for group, member in removals:
            if group in snap.groups and member in snap.groups[group]["members"]:
                saved.setdefault(group, list(snap.groups[group]["members"]))
                snap.groups[group]["members"] = [m for m in snap.groups[group]["members"] if m != member]
        snap.invalidate()
        return {rid: g["permission"] for rid, g in snap.grants(principal).items()}
    finally:
        for group, members in saved.items():
            snap.groups[group]["members"] = members
        snap.invalidate()


# --------------------------------------------------------------------- plans
def build_plan(snap, finding, cfg):
    policy, inp = finding["policy"], finding["plan_inputs"]
    actions, manual = [], []
    expected = {"removes_access": [], "retains_access": [], "collateral": []}
    principal = None
    resolves = []  # issue codes this plan fully fixes; lets verification accept "partly manual" findings

    if policy in ("POL-AC-001", "POL-AC-003"):
        principal = inp["user"]
        why = ("Group is bound to a department the person has left (POL-AC-001)." if policy == "POL-AC-001"
               else "Account belongs to someone who has left (POL-AC-003).")
        actions = [_remove(g, principal, why) for g in inp["groups"]]
        if policy == "POL-AC-001" and inp.get("downloads"):
            manual.append("Security to ask the person and their manager whether the file(s) downloaded after the deadline "
                          "(see the download evidence) are needed, and have them deleted or justified. Record the outcome.")
            manual.append("Tell the data owner that Restricted or Confidential data was opened after the policy deadline.")
        for aid in inp.get("owned_agents", []):
            manual.append("Reassign ownership of AI agent %s (see FND-AI001-%s) before the owner's access is fully removed." % (aid, aid))
    elif policy in ("POL-AC-002", "POL-AI-002"):
        principal = inp.get("user") or inp.get("agent")
        for group in sorted(inp["removals"]):
            actions.append(_remove(group, principal, "Provides access that policy does not allow for this principal."))
        manual.append("If the access is genuinely needed, request a time-limited exception through the access approval process "
                      "with a named approver and an expiry date.")
        if policy == "POL-AI-002":
            manual.append("The agent's owner documents why the agent needs this data before any exception is requested.")
    elif policy == "POL-AI-001":
        agent = snap.agents[inp["agent"]]
        issues = inp["issues"]
        if ("owner_inactive" in issues or "no_owner" in issues):
            if inp.get("interim_owner"):
                resolves = [c for c in ("owner_inactive", "no_owner") if c in issues]
                actions.append({"type": "set_agent_owner", "agent": agent["id"], "from": agent.get("owner"), "to": inp["interim_owner"],
                                "why": "Interim owner is the departed owner's manager.",
                                "inverse": {"type": "set_agent_owner", "agent": agent["id"], "from": inp["interim_owner"], "to": agent.get("owner")}})
                manual.append("%s confirms they accept ownership of %s and completes an access review within 5 business days."
                              % (snap.name(inp["interim_owner"]), agent["name"]))
            else:
                manual.append("Assign an accountable human owner to %s." % agent["name"])
        if "review_overdue" in issues or "no_review" in issues:
            manual.append("The agent's owner completes the access review and records it in the agent registry.")
        if "no_purpose" in issues:
            manual.append("Document the purpose of %s in the agent registry." % agent["name"])
    elif policy == "POL-DP-001":
        doc = snap.documents[inp["document"]]
        if "label_too_low" in inp["issues"]:
            actions.append({"type": "set_classification", "document": doc["id"], "from": doc["label"], "to": inp["needed"],
                            "why": "The content requires at least %s." % inp["needed"],
                            "inverse": {"type": "set_classification", "document": doc["id"], "from": inp["needed"], "to": doc["label"]}})
        if "location_too_open" in inp["issues"]:
            if inp.get("move_to"):
                actions.append({"type": "move_document", "document": doc["id"], "from": doc["resource"], "to": inp["move_to"],
                                "why": "Move to the lowest-classified location owned by %s that meets %s." % (doc["owner_department"], inp["needed"]),
                                "inverse": {"type": "move_document", "document": doc["id"], "from": inp["move_to"], "to": doc["resource"]}})
            else:
                manual.append("No suitable protected location exists for %s. Create one, then move the file." % doc["name"])
        manual.append("Check who outside %s opened the file (see usage evidence) and tell the data owner." % doc["owner_department"])

    if principal and actions:
        removals = [(a["group"], a["member"]) for a in actions if a["type"] == "remove_group_member"]
        before = {rid: g["permission"] for rid, g in snap.grants(principal).items()}
        after = grants_after_removals(snap, principal, removals)
        intended = set(inp.get("resources", []))
        for rid in sorted(set(before) - set(after)):
            expected["removes_access"].append({"principal": principal, "resource": rid})
            if intended and rid not in intended:
                expected["collateral"].append({"principal": principal, "resource": rid,
                                               "note": "Also lost because it came through the same group"})
        for rid in sorted(after):
            expected["retains_access"].append({"principal": principal, "resource": rid, "at_least": after[rid]})
        if expected["collateral"]:
            manual.append("Review collateral access loss listed in the plan before approving.")

    affected = finding["affected_resources"]
    needed = inp.get("needed")
    classes = [a["classification"] for a in affected] + ([needed] if needed else [])
    owner_departments = sorted({snap.resources[a["id"]]["owner_department"] for a in affected}
                               | ({snap.documents[inp["document"]]["owner_department"]} if "document" in inp else set()))
    roles = ["security-admin"] if any(a["type"] == "set_agent_owner" for a in actions) else ["security-admin", "data-owner", "it-admin"]
    requirement = {"roles_any_of": roles, "max_classification": max_class(classes) or "Public", "owner_departments": owner_departments}

    plan = {"finding_id": finding["id"], "policy": policy, "title": finding["title"], "actions": actions,
            "manual_steps": manual, "expected": expected, "approval_requirement": requirement, "resolves": resolves}
    plan["plan_hash"] = plan_hash(plan)
    plan["status"] = "executable" if actions else "manual_only"
    eligible, excluded = eligible_approvers(finding, plan, snap, cfg)
    plan["eligible_approvers"], plan["excluded_approvers"] = eligible, excluded
    return plan


def plan_hash(plan):
    core = {k: plan[k] for k in ("finding_id", "policy", "title", "actions", "manual_steps", "expected",
                                 "approval_requirement", "resolves")}
    return sha256_hex(canonical(core))


def eligible_approvers(finding, plan, snap, cfg):
    """Who may approve this plan, and why everyone else may not (separation of duties)."""
    req = plan["approval_requirement"]
    conflicted = {e.split(":", 1)[1] for e in finding["entities"] if e.startswith("user:")}
    conflicted |= {a["to"] for a in plan["actions"] if a["type"] == "set_agent_owner" and a.get("to")}
    eligible, excluded = [], []
    for person in cfg["people"]:
        role = cfg["roles"][person["role"]]
        if person["id"] in conflicted:
            excluded.append({"id": person["id"], "reason": "Separation of duties: involved in this finding"})
        elif person["role"] not in req["roles_any_of"]:
            excluded.append({"id": person["id"], "reason": "Role %s cannot approve this kind of change" % person["role"]})
        elif CLASS_RANK[role["max_classification"]] < CLASS_RANK[req["max_classification"]]:
            excluded.append({"id": person["id"], "reason": "%s approvals are limited to %s data and below" % (person["role"], role["max_classification"])})
        elif role.get("requires_ownership") and not (set(person.get("owns", [])) & set(req["owner_departments"])):
            excluded.append({"id": person["id"], "reason": "Does not own the affected department's data"})
        else:
            eligible.append(person["id"])
    return eligible, excluded


# ------------------------------------------------------------------- applying
def check_preconditions(snap, actions):
    problems = []
    for a in actions:
        t = a["type"]
        if t not in ACTION_TYPES:
            problems.append("Action type %s is not on the allowlist" % t)
        elif t == "remove_group_member":
            if a["group"] not in snap.groups:
                problems.append("Group %s does not exist" % a["group"])
        elif t == "set_agent_owner":
            if a["agent"] not in snap.agents:
                problems.append("Agent %s does not exist" % a["agent"])
            elif snap.agents[a["agent"]].get("owner") != a["from"]:
                problems.append("Owner of %s changed since the plan was made" % a["agent"])
            elif a["to"] not in snap.users or snap.users[a["to"]]["status"] != "active":
                problems.append("New owner %s is not an active user" % a["to"])
        elif t in ("set_classification", "move_document"):
            doc = snap.documents.get(a["document"])
            if not doc:
                problems.append("Document %s does not exist" % a["document"])
            elif t == "set_classification" and doc["label"] != a["from"]:
                problems.append("Label of %s changed since the plan was made" % a["document"])
            elif t == "move_document" and (doc["resource"] != a["from"] or a["to"] not in snap.resources):
                problems.append("Location of %s changed since the plan was made" % a["document"])
    return problems


def apply_actions(snap, actions):
    """Mutate the snapshot, return a change record per action, then persist."""
    changes = []
    for a in actions:
        t = a["type"]
        result = "applied"
        if t == "remove_group_member":
            members = snap.groups[a["group"]]["members"]
            if a["member"] in members:
                snap.groups[a["group"]]["members"] = [m for m in members if m != a["member"]]
            else:
                result = "already_satisfied"
        elif t == "set_agent_owner":
            snap.agents[a["agent"]]["owner"] = a["to"]
        elif t == "set_classification":
            snap.documents[a["document"]]["label"] = a["to"]
        elif t == "move_document":
            snap.documents[a["document"]]["resource"] = a["to"]
        changes.append({"action": a, "result": result, "inverse": a.get("inverse")})
    snap.invalidate()
    snap.save()
    return changes
