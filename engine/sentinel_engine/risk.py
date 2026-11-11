"""Transparent risk scoring.

The score is a sum of named factors, each with points taken from
config/risk-model.json. No factor is hidden and nothing is learned: given the
same facts and the same model file, the score is always the same. The
dashboard shows every factor so a reviewer can argue with the number.
"""
from __future__ import annotations

from .common import SEVERITY_ORDER


def factor(name, points, detail):
    return {"name": name, "points": int(points), "detail": detail}


def _round_half_up(value):
    return int(value + 0.5)


def sensitivity(classification, model, weight=1.0, label="Data sensitivity"):
    if classification is None:
        return factor(label, 0, "No sensitive data reachable")
    pts = _round_half_up(model["classification_points"][classification] * weight)
    suffix = "" if weight == 1.0 else " (weighted x%s for governance findings)" % weight
    return factor(label, pts, "Most sensitive data reachable: %s%s" % (classification, suffix))


def privilege(permission, model):
    if permission is None:
        return factor("Privilege level", 0, "No access path")
    return factor("Privilege level", model["permission_points"][permission], "Highest permission: %s" % permission)


def age(days_over, model, what="Time out of policy"):
    pts = 0
    for threshold, points in model["age_points"]:
        if days_over >= threshold:
            pts = points
    return factor(what, pts, "%d day(s) beyond the policy deadline" % max(days_over, 0))


def observed_use(events, model, when="after the policy deadline"):
    """Two factors: whether the access was used at all, and whether data left (download or copy)."""
    out = []
    if events:
        out.append(factor("Access actually used", model["usage_points"]["accessed"],
                          "%d access event(s) %s" % (len(events), when)))
        leaving = [e for e in events if e["action"] in ("download", "copy")]
        if leaving:
            out.append(factor("Data left the share", model["usage_points"]["downloaded_or_copied"],
                              "%d download or copy event(s)" % len(leaving)))
    else:
        out.append(factor("Access actually used", 0, "No access events %s" % when))
    return out


def autonomous_actor(model):
    return factor("Autonomous actor", model["subject_points"]["agent"], "AI agent acts without a person watching each step")


def breadth(count, model):
    pts = 0
    for threshold, points in model["breadth_points"]:
        if count >= threshold:
            pts = points
    return factor("Exposure breadth", pts, "%d active principal(s) can reach the data" % count)


def mitigation_disabled(model):
    return factor("Mitigation: account disabled", model["mitigation_points"]["account_disabled"],
                  "The account cannot sign in, which lowers (but does not remove) the risk")


def governance(issues, model):
    items = []
    for code, detail in issues:
        items.append(factor("Governance gap: " + code.replace("_", " "), model["governance_points"][code], detail))
    return items


def total(factors):
    return max(0, min(100, sum(f["points"] for f in factors)))


def severity(score, model):
    bands = model["severity_bands"]
    for name in reversed(SEVERITY_ORDER):
        if score >= bands[name]:
            return name
    return SEVERITY_ORDER[0]
