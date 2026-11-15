"""Policy checks. Pure functions of the snapshot: same data in, same findings out.

Each check walks the directory facts, decides whether a policy is broken, and
if so produces:
  * a finding (what is wrong, how risky, why),
  * evidence records (each fact a human can verify, with a stable id like EV-3fa9c1),
  * plan inputs (machine-readable facts the remediation planner needs).

Checks also record what they looked at and cleared on purpose (grace period,
approved exception, compliant agent). Showing the cleared items is how a
reviewer learns the engine is not just flagging everything.
"""
from __future__ import annotations

import datetime as dt

from . import risk
from .common import (CLASS_RANK, PERM_RANK, USE_ACTIONS, days_between, max_class,
                     max_perm, parse_date, short_id)


class Ctx:
    def __init__(self, snap, model):
        self.snap = snap
        self.model = model
        self.findings = []
        self.evidence = {}
        self.cleared = []
        self.covered = {}  # (principal, resource) -> finding id or reason; stops double reporting
        self.stats = {"principals": 0, "grants": 0, "documents": 0, "agents": 0}

    def ev(self, fid, kind, summary, source, data=None, date=None):
        base = {"f": fid, "k": kind, "s": summary}
        length = 6
        eid = short_id("EV", base, length)
        while eid in self.evidence and (self.evidence[eid]["finding"], self.evidence[eid]["summary"]) != (fid, summary):
            length += 2
            eid = short_id("EV", base, length)
        self.evidence[eid] = {"id": eid, "finding": fid, "kind": kind, "summary": summary,
                              "source": source, "data": data or {}, "date": date}
        return eid

    def add(self, fid, policy, title, subject, summary, factors, evidence, affected, entities,
            violation_since, plan_inputs):
        score = risk.total(factors)
        self.findings.append({
            "id": fid, "policy": policy, "policy_title": self.snap.policies[policy]["title"],
            "title": title, "subject": subject, "summary": summary, "status": "open",
            "risk_score": score, "severity": risk.severity(score, self.model),
            "risk_factors": factors, "evidence": evidence, "affected_resources": affected,
            "entities": sorted(entities), "violation_since": violation_since,
            "plan_inputs": plan_inputs, "related": [],
        })

    def clear(self, policy, subject, reason, detail, exception=None):
        self.cleared.append({"policy": policy, "subject": subject, "reason": reason,
                             "detail": detail, "exception": exception})


# ------------------------------------------------------------------- helpers
def _subject(snap, pid):
    return {"type": snap.kind(pid), "id": pid, "name": snap.name(pid)}


def _resource_view(snap, rid, permission):
    res = snap.resources[rid]
    return {"id": rid, "name": res["name"], "path": res["path"],
            "classification": res["classification"], "permission": permission}


def _path_text(snap, entry, rid):
    return "%s -> %s (%s)" % (" -> ".join(entry["path"]), snap.resources[rid]["path"], entry["permission"])


def _grants_via(grants, groups):
    """Grants that exist only because of the given direct memberships."""
    groups = set(groups)
    return [g for g in grants.values() if all(set(e["first_hops"]) <= groups for e in g["entries"])]


def _usage_summary(events):
    counts = {}
    for event in events:
        counts[event["action"]] = counts.get(event["action"], 0) + 1
    return ", ".join("%d %s" % (n, action) for action, n in sorted(counts.items())) or "none"


def _usage_evidence(ctx, fid, who, events, source_note, since_text):
    """One summary record plus one record per download or copy (data leaving the share)."""
    snap = ctx.snap
    ids = []
    if not events:
        ids.append(ctx.ev(fid, "usage", "No access events by %s %s." % (who, since_text),
                          "company/logs/access-events.json", {"event_ids": []}))
        return ids
    first, last = events[0]["ts"], events[-1]["ts"]
    ids.append(ctx.ev(
        fid, "usage",
        "%d access event(s) %s (%s). First %s, most recent %s." % (len(events), since_text, _usage_summary(events), first, last),
        "company/logs/access-events.json",
        {"event_ids": [e["id"] for e in events][:20], "count": len(events)}, date=first[:10]))
    for event in [e for e in events if e["action"] in ("download", "copy")][:5]:
        doc = snap.documents.get(event.get("document")) if event.get("document") else None
        label = doc["name"] if doc else snap.resources[event["resource"]]["name"]
        ids.append(ctx.ev(
            fid, "usage_download",
            "%s of '%s' by %s on %s at %s UTC." % (event["action"].capitalize(), label, who, event["ts"][:10], event["ts"][11:16]),
            "company/logs/access-events.json#" + event["id"], {"event_id": event["id"]}, date=event["ts"][:10]))
    return ids


# ------------------------------------------------------------------ POL-AC-001
def check_mover(ctx):
    snap, model = ctx.snap, ctx.model
    grace = snap.policies["POL-AC-001"]["params"]["grace_days"]
    for uid in sorted(snap.users):
        user = snap.users[uid]
        prev, cur, changed_text = user.get("prev_department"), user["department"], user.get("department_changed")
        if user["status"] != "active" or not prev or not changed_text or prev == cur:
            continue
        stale = [g for g in snap.direct_groups(uid) if snap.groups[g].get("department") == prev]
        if not stale:
            continue
        changed = parse_date(changed_text)
        days = days_between(changed, snap.date)
        grants = snap.grants(uid)

        if days <= grace:
            for grant in _grants_via(grants, stale):
                ctx.covered[(uid, grant["resource"])] = "within_grace"
            ctx.clear("POL-AC-001", _subject(snap, uid), "within_grace_period",
                      "%s moved from %s to %s %d day(s) ago. Still in %d %s group(s), which is allowed for %d days."
                      % (user["name"], prev, cur, days, len(stale), prev, grace))
            continue

        remaining = []
        for group in stale:
            found = snap.find_exception(uid, "POL-AC-001", groups=[group])
            if found and found[1] == "active":
                for grant in _grants_via(grants, [group]):
                    ctx.covered[(uid, grant["resource"])] = found[0]["id"]
                ctx.clear("POL-AC-001", _subject(snap, uid), "active_exception",
                          "%s keeps %s under %s (approved by %s, expires %s): %s"
                          % (user["name"], group, found[0]["id"], snap.name(found[0]["approved_by"]),
                             found[0]["expires"], found[0]["reason"]), found[0]["id"])
            else:
                remaining.append(group)
        if not remaining:
            continue

        fid = "FND-AC001-" + uid
        stale_grants = _grants_via(grants, remaining)
        since = changed + dt.timedelta(days=grace)
        days_over = days_between(since, snap.date)
        rids = [g["resource"] for g in stale_grants]
        events = snap.usage(uid, resource_ids=rids, after=since)

        evidence = [
            ctx.ev(fid, "user_attribute",
                   "%s moved from %s to %s on %s, %d days before the snapshot." % (user["name"], prev, cur, changed_text, days),
                   "company/directory/users.json#" + uid, {"from": prev, "to": cur, "date": changed_text}, date=changed_text),
            ctx.ev(fid, "policy_deadline",
                   "POL-AC-001 required %s group memberships to be removed by %s (%d-day grace period)." % (prev, since.isoformat(), grace),
                   "company/policies/policies.json#POL-AC-001", {"deadline": since.isoformat()}, date=since.isoformat()),
        ]
        for group in remaining:
            evidence.append(ctx.ev(fid, "membership",
                                   "%s is still a direct member of %s, a group bound to %s." % (uid, group, prev),
                                   "company/directory/groups.json#" + group, {"group": group, "member": uid}))
        for grant in stale_grants:
            for entry in grant["entries"]:
                evidence.append(ctx.ev(fid, "access_path",
                                       "Access path: " + _path_text(snap, entry, grant["resource"]) + ", %s data." % snap.resources[grant["resource"]]["classification"],
                                       "company/resources/resources.json#" + grant["resource"], {"path": entry["path"]}))
        evidence += _usage_evidence(ctx, fid, uid, events, "", "after the deadline (%s)" % since.isoformat())

        factors = [risk.sensitivity(max_class(snap.resources[r]["classification"] for r in rids), model),
                   risk.privilege(max_perm(g["permission"] for g in stale_grants), model),
                   risk.age(days_over, model)] + risk.observed_use(events, model)
        affected = [_resource_view(snap, g["resource"], g["permission"]) for g in stale_grants]
        classes = max_class(a["classification"] for a in affected)
        summary = ("%s moved from %s to %s on %s but is still in %d %s group(s). Those groups still grant access to %d resource(s)%s. "
                   "The %d-day grace period ended %d day(s) ago, and the access was used %d time(s) since."
                   % (user["name"], prev, cur, changed_text, len(remaining), prev, len(stale_grants),
                      " (highest classification: %s)" % classes if classes else "", grace, days_over, len(events)))
        for grant in stale_grants:
            ctx.covered[(uid, grant["resource"])] = fid
        ctx.add(fid, "POL-AC-001", "Stale %s access after move to %s" % (prev, cur), _subject(snap, uid), summary, factors,
                evidence, affected, {"user:" + uid}, since.isoformat(),
                {"user": uid, "groups": remaining, "resources": rids,
                 "downloads": [e["id"] for e in events if e["action"] in ("download", "copy")]})


# ------------------------------------------------------------------ POL-AC-003
def check_leaver(ctx):
    snap, model = ctx.snap, ctx.model
    params = snap.policies["POL-AC-003"]["params"]
    baseline = set(params["baseline_groups"])
    for uid in sorted(snap.users):
        user = snap.users[uid]
        if user["status"] == "active" or not user.get("disabled_date"):
            continue
        direct = [g for g in snap.direct_groups(uid) if g not in baseline]
        if not direct:
            continue
        gone = parse_date(user["disabled_date"])
        days = days_between(gone, snap.date)
        if days <= params["grace_days"]:
            ctx.clear("POL-AC-003", _subject(snap, uid), "within_grace_period",
                      "%s left %d day(s) ago; group clean-up is still inside the allowed window." % (user["name"], days))
            continue
        fid = "FND-AC003-" + uid
        grants = snap.grants(uid)
        relevant = [g for g in grants.values() if set(g["first_hops"]) & set(direct)]
        rids = [g["resource"] for g in relevant]
        since = gone + dt.timedelta(days=params["grace_days"])
        days_over = days_between(since, snap.date)
        events = snap.usage(uid, resource_ids=rids, after=gone)
        owned = sorted(a["id"] for a in snap.agents.values() if a.get("owner") == uid)

        evidence = [
            ctx.ev(fid, "user_attribute", "%s's account was disabled on %s (%d days before the snapshot)." % (user["name"], user["disabled_date"], days),
                   "company/directory/users.json#" + uid, {"status": user["status"], "date": user["disabled_date"]}, date=user["disabled_date"]),
            ctx.ev(fid, "policy_deadline", "POL-AC-003 required group removal within %d day(s), by %s." % (params["grace_days"], since.isoformat()),
                   "company/policies/policies.json#POL-AC-003", {"deadline": since.isoformat()}, date=since.isoformat()),
        ]
        for group in direct:
            evidence.append(ctx.ev(fid, "membership", "%s (disabled) is still a direct member of %s." % (uid, group),
                                   "company/directory/groups.json#" + group, {"group": group, "member": uid}))
        for grant in relevant:
            entry = grant["entries"][0]
            evidence.append(ctx.ev(fid, "access_path", "Access path: " + _path_text(snap, entry, grant["resource"]) + ", %s data." % snap.resources[grant["resource"]]["classification"],
                                   "company/resources/resources.json#" + grant["resource"], {"path": entry["path"]}))
        for aid in owned:
            evidence.append(ctx.ev(fid, "owned_agent", "%s is the registered owner of AI agent %s (%s), which is still active." % (uid, aid, snap.agents[aid]["name"]),
                                   "company/directory/agents.json#" + aid, {"agent": aid}))
        evidence += _usage_evidence(ctx, fid, uid, events, "", "since the account was disabled")

        factors = [risk.sensitivity(max_class(snap.resources[r]["classification"] for r in rids), model),
                   risk.privilege(max_perm(g["permission"] for g in relevant), model),
                   risk.age(days_over, model)] + risk.observed_use(events, model, "since the account was disabled")
        if user["status"] == "disabled":
            factors.append(risk.mitigation_disabled(model))
        affected = [_resource_view(snap, g["resource"], g["permission"]) for g in relevant]
        summary = ("%s left on %s. The account is disabled but still belongs to %d group(s) beyond the baseline, reaching %d resource(s)%s."
                   % (user["name"], user["disabled_date"], len(direct), len(relevant),
                      ", and is the owner of %d active AI agent(s)" % len(owned) if owned else ""))
        entities = {"user:" + uid} | {"agent:" + a for a in owned}
        ctx.add(fid, "POL-AC-003", "Leaver still in %d group(s)" % len(direct), _subject(snap, uid), summary, factors, evidence,
                affected, entities, since.isoformat(), {"user": uid, "groups": direct, "owned_agents": owned})


# ------------------------------------------------------------------ POL-AC-002
def check_restricted(ctx):
    snap, model = ctx.snap, ctx.model
    classes = set(snap.policies["POL-AC-002"]["params"]["classifications"])
    for uid in sorted(snap.users):
        user = snap.users[uid]
        if user["status"] != "active":
            continue
        grants = snap.grants(uid)
        ctx.stats["grants"] += len(grants)
        bad = []
        for rid, grant in grants.items():
            res = snap.resources[rid]
            if res["classification"] not in classes:
                continue
            allowed = res.get("allowed_departments") or [res["owner_department"]]
            if user["department"] in allowed or (uid, rid) in ctx.covered:
                continue
            found = snap.find_exception(uid, "POL-AC-002", resource=rid, groups=grant["first_hops"])
            if found and found[1] == "active":
                ctx.clear("POL-AC-002", _subject(snap, uid), "active_exception",
                          "%s may reach %s under %s (expires %s)." % (user["name"], res["name"], found[0]["id"], found[0]["expires"]), found[0]["id"])
                continue
            bad.append((grant, res, found))
        if not bad:
            continue

        fid = "FND-AC002-" + uid
        expired = [b for b in bad if b[2] and b[2][1] == "expired"]
        if expired:
            since = max(parse_date(b[2][0]["expires"]) for b in expired)
            since_text = "since the exception expired (%s)" % since.isoformat()
        else:
            since = snap.date - dt.timedelta(days=30)
            since_text = "in the 30 days before the snapshot"
        days_over = days_between(since, snap.date) if expired else 0
        rids = [b[1]["id"] for b in bad]
        events = snap.usage(uid, resource_ids=rids, after=since)

        evidence = [ctx.ev(fid, "user_attribute", "%s works in %s." % (user["name"], user["department"]),
                           "company/directory/users.json#" + uid, {"department": user["department"]})]
        for grant, res, found in bad:
            for entry in grant["entries"]:
                evidence.append(ctx.ev(fid, "access_path",
                                       "Access path: " + _path_text(snap, entry, res["id"]) + ", %s data owned by %s (allowed: %s)." % (
                                           res["classification"], res["owner_department"], ", ".join(res.get("allowed_departments") or [res["owner_department"]])),
                                       "company/resources/resources.json#" + res["id"], {"path": entry["path"]}))
            if found and found[1] == "expired":
                exc = found[0]
                evidence.append(ctx.ev(fid, "exception_expired",
                                       "Exception %s for %s expired on %s (approved by %s: %s)." % (exc["id"], uid, exc["expires"], snap.name(exc["approved_by"]), exc["reason"]),
                                       "company/directory/exceptions.json#" + exc["id"], {"exception": exc["id"]}, date=exc["expires"]))
        evidence += _usage_evidence(ctx, fid, uid, events, "", since_text)

        factors = [risk.sensitivity(max_class(b[1]["classification"] for b in bad), model),
                   risk.privilege(max_perm(b[0]["permission"] for b in bad), model),
                   risk.age(days_over, model)] + risk.observed_use(events, model, since_text)
        affected = [_resource_view(snap, b[1]["id"], b[0]["permission"]) for b in bad]
        why = "an exception that has expired" if expired else "no approved exception"
        summary = ("%s (%s) can reach %d protected resource(s) outside the allowed departments, with %s. The access was used %d time(s) %s."
                   % (user["name"], user["department"], len(bad), why, len(events), since_text))
        removals = {}
        for grant, res, _ in bad:
            for hop in grant["first_hops"]:
                removals.setdefault(hop, []).append(res["id"])
        for grant, res, _ in bad:
            ctx.covered[(uid, res["id"])] = fid
        ctx.add(fid, "POL-AC-002", "Out-of-department access to %s data" % max_class(b[1]["classification"] for b in bad),
                _subject(snap, uid), summary, factors, evidence, affected, {"user:" + uid},
                since.isoformat() if expired else None,
                {"user": uid, "removals": removals, "resources": rids})


# ----------------------------------------------------------- POL-AI-001 / 002
def check_agents(ctx):
    snap, model = ctx.snap, ctx.model
    review_days = snap.policies["POL-AI-001"]["params"]["review_days"]
    p2 = snap.policies["POL-AI-002"]["params"]
    for aid in sorted(snap.agents):
        agent = snap.agents[aid]
        if agent["status"] != "active":
            continue
        ctx.stats["agents"] += 1
        grants = snap.grants(aid)
        ctx.stats["grants"] += len(grants)
        owner = snap.users.get(agent.get("owner"))
        reach = max_class(snap.resources[r]["classification"] for r in grants) if grants else None
        found_any = False

        # --- governance (POL-AI-001)
        issues = []
        if not owner:
            issues.append(("no_owner", "No registered owner."))
        elif owner["status"] != "active":
            issues.append(("owner_inactive", "Owner %s left; account disabled on %s." % (owner["name"], owner.get("disabled_date", "unknown date"))))
        if not agent.get("purpose"):
            issues.append(("no_purpose", "No documented purpose."))
        if not agent.get("last_review"):
            issues.append(("no_review", "No access review on record."))
        else:
            age = days_between(parse_date(agent["last_review"]), snap.date)
            if age > review_days:
                issues.append(("review_overdue", "Last access review %d days ago (policy: every %d days)." % (age, review_days)))
        if issues:
            found_any = True
            fid = "FND-AI001-" + aid
            evidence = [ctx.ev(fid, "agent_attribute", "%s (%s) is an active %s agent registered on %s. Owner: %s. Purpose: %s." % (
                agent["name"], aid, agent["platform"], agent["created"], agent.get("owner") or "none", agent.get("purpose") or "none"),
                "company/directory/agents.json#" + aid, {"owner": agent.get("owner")})]
            for code, detail in issues:
                evidence.append(ctx.ev(fid, "governance_gap", "%s: %s" % (code.replace("_", " ").capitalize(), detail),
                                       "company/directory/agents.json#" + aid, {"issue": code}))
            if grants:
                top = max(grants.values(), key=lambda g: (CLASS_RANK[snap.resources[g["resource"]]["classification"]], PERM_RANK[g["permission"]]))
                evidence.append(ctx.ev(fid, "access_path", "Most sensitive access: " + _path_text(snap, top["entries"][0], top["resource"]) + ", %s data." % reach,
                                       "company/resources/resources.json#" + top["resource"], {"path": top["entries"][0]["path"]}))
            factors = [risk.sensitivity(reach, model, model["governance_sensitivity_weight"], "Data reachable by the agent")]
            factors += risk.governance(issues, model)
            factors.append(risk.autonomous_actor(model))
            affected = [_resource_view(snap, r, g["permission"]) for r, g in grants.items()]
            entities = {"agent:" + aid}
            if owner:
                entities.add("user:" + owner["id"])
            interim = None
            if owner and owner["status"] != "active" and owner.get("manager") and snap.is_active(owner["manager"]):
                interim = owner["manager"]
            summary = "%s has %d governance gap(s): %s" % (agent["name"], len(issues), " ".join(d for _, d in issues))
            ctx.add(fid, "POL-AI-001", "AI agent without accountable owner or current review" if any(c in ("no_owner", "owner_inactive") for c, _ in issues) else "AI agent review overdue",
                    _subject(snap, aid), summary, factors, evidence, affected, entities, None,
                    {"agent": aid, "issues": [c for c, _ in issues], "owner": agent.get("owner"), "interim_owner": interim})

        # --- least privilege (POL-AI-002)
        bad = []
        for rid, grant in grants.items():
            res = snap.resources[rid]
            cls = res["classification"]
            too_much_read = cls in p2["forbidden_read_classes"]
            too_much_write = cls in p2["forbidden_write_classes"] and PERM_RANK[grant["permission"]] >= PERM_RANK["Modify"]
            if not (too_much_read or too_much_write):
                continue
            found = snap.find_exception(aid, "POL-AI-002", resource=rid, groups=grant["first_hops"])
            if found and found[1] == "active":
                ctx.clear("POL-AI-002", _subject(snap, aid), "active_exception", "%s may reach %s under %s." % (agent["name"], res["name"], found[0]["id"]), found[0]["id"])
                continue
            bad.append((grant, res))
        if bad:
            found_any = True
            fid = "FND-AI002-" + aid
            since = parse_date(agent["last_permission_change"])
            days_over = days_between(since, snap.date)
            rids = [b[1]["id"] for b in bad]
            events = snap.usage(aid, resource_ids=rids, after=since)
            evidence = [ctx.ev(fid, "agent_attribute", "%s (%s) last had its permissions changed on %s." % (agent["name"], aid, agent["last_permission_change"]),
                               "company/directory/agents.json#" + aid, {"date": agent["last_permission_change"]}, date=agent["last_permission_change"]),
                        ctx.ev(fid, "policy", "POL-AI-002: AI agents may not read Restricted data or write to Confidential data without an approved exception.",
                               "company/policies/policies.json#POL-AI-002", {})]
            for grant, res in bad:
                for entry in grant["entries"]:
                    evidence.append(ctx.ev(fid, "access_path", "Access path: " + _path_text(snap, entry, res["id"]) + ", %s data." % res["classification"],
                                           "company/resources/resources.json#" + res["id"], {"path": entry["path"]}))
            evidence += _usage_evidence(ctx, fid, aid, events, "", "since its last permission change (%s)" % since.isoformat())
            factors = [risk.sensitivity(max_class(b[1]["classification"] for b in bad), model),
                       risk.privilege(max_perm(b[0]["permission"] for b in bad), model),
                       risk.autonomous_actor(model), risk.age(days_over, model)] + risk.observed_use(events, model, "since the last permission change")
            removals = {}
            for grant, res in bad:
                for hop in grant["first_hops"]:
                    removals.setdefault(hop, []).append(res["id"])
                ctx.covered[(aid, res["id"])] = fid
            affected = [_resource_view(snap, b[1]["id"], b[0]["permission"]) for b in bad]
            entities = {"agent:" + aid}
            if owner:
                entities.add("user:" + owner["id"])
            summary = ("%s can reach %d resource(s) that policy forbids for AI agents (highest: %s). It used that access %d time(s) since its permissions last changed on %s."
                       % (agent["name"], len(bad), max_class(b[1]["classification"] for b in bad), len(events), agent["last_permission_change"]))
            ctx.add(fid, "POL-AI-002", "AI agent can read %s data" % max_class(b[1]["classification"] for b in bad), _subject(snap, aid), summary,
                    factors, evidence, affected, entities, since.isoformat(), {"agent": aid, "removals": removals, "resources": rids})

        if not found_any:
            ctx.clear("POL-AI-001", _subject(snap, aid), "compliant",
                      "%s: owner %s is active, purpose documented, reviewed %d days ago, highest access %s, no policy violations."
                      % (agent["name"], snap.name(agent["owner"]), days_between(parse_date(agent["last_review"]), snap.date), reach or "none"))


# ------------------------------------------------------------------ POL-DP-001
def check_documents(ctx):
    snap, model = ctx.snap, ctx.model
    params = snap.policies["POL-DP-001"]["params"]
    for did in sorted(snap.documents):
        doc = snap.documents[did]
        ctx.stats["documents"] += 1
        needed = max_class(params["flag_to_class"][f] for f in doc["flags"]) if doc["flags"] else None
        if needed is None:
            continue
        res = snap.resources[doc["resource"]]
        label_low = CLASS_RANK[doc["label"]] < CLASS_RANK[needed]
        place_low = CLASS_RANK[res["classification"]] < CLASS_RANK[needed]
        if not (label_low or place_low):
            continue

        fid = "FND-DP001-" + did
        exposed = snap.principals_with_access(res["id"])
        humans = {p: perm for p, perm in exposed.items() if snap.kind(p) == "user"}
        broad = [e["principal"] for e in res["acl"] if e["principal"] in params["broad_groups"]]
        outsiders = [e for e in snap.events if e.get("document") == did and e["action"] in USE_ACTIONS
                     and snap.kind(e["principal"]) == "user" and snap.users[e["principal"]]["department"] != doc["owner_department"]]
        dept_counts = {}
        for pid in humans:
            dept = snap.users[pid]["department"]
            dept_counts[dept] = dept_counts.get(dept, 0) + 1

        evidence = [
            ctx.ev(fid, "document_scan", "DLP scan on %s found: %s. Required protection: %s or higher." % (doc["name"], ", ".join(doc["flags"]), needed),
                   "company/resources/documents.json#" + did, {"flags": doc["flags"], "needed": needed}),
            ctx.ev(fid, "document_label", "%s is labelled %s and stored in '%s' (%s)." % (doc["name"], doc["label"], res["name"], res["classification"]),
                   "company/resources/documents.json#" + did, {"label": doc["label"], "resource": res["id"]}),
            ctx.ev(fid, "exposure", "%d active people can reach '%s'%s. By department: %s." % (
                len(humans), res["name"], " because the ACL grants %s access" % ", ".join(broad) if broad else "",
                ", ".join("%s %d" % (d, n) for d, n in sorted(dept_counts.items()))),
                "company/resources/resources.json#" + res["id"], {"broad_groups": broad, "count": len(humans)}),
        ]
        if outsiders:
            who = sorted({e["principal"] for e in outsiders})
            evidence.append(ctx.ev(fid, "usage", "%d access event(s) to %s by people outside %s: %s. First %s, most recent %s." % (
                len(outsiders), doc["name"], doc["owner_department"], ", ".join(who), outsiders[0]["ts"], outsiders[-1]["ts"]),
                "company/logs/access-events.json", {"event_ids": [e["id"] for e in outsiders]}, date=outsiders[0]["ts"][:10]))

        factors = [risk.sensitivity(needed, model), risk.privilege(max_perm(humans.values()) if humans else None, model),
                   risk.breadth(len(humans), model)] + risk.observed_use(outsiders, model, "by people outside the owning department")
        target = None
        candidates = sorted((r for r in snap.resources.values() if r["owner_department"] == doc["owner_department"]
                             and CLASS_RANK[r["classification"]] >= CLASS_RANK[needed] and r["id"] != res["id"]),
                            key=lambda r: (CLASS_RANK[r["classification"]], r["id"]))
        if candidates:
            target = candidates[0]["id"]
        issues = (["label_too_low"] if label_low else []) + (["location_too_open"] if place_low else [])
        summary = ("%s contains %s but is labelled %s and sits in '%s' (%s), where %d people can reach it%s. "
                   "People outside %s opened it %d time(s)."
                   % (doc["name"], ", ".join(doc["flags"]).replace("_", " "), doc["label"], res["name"], res["classification"], len(humans),
                      " (everyone in " + ", ".join(broad) + ")" if broad else "", doc["owner_department"], len(outsiders)))
        ctx.add(fid, "POL-DP-001", "Sensitive document under-classified and over-shared",
                {"type": "document", "id": did, "name": doc["name"]}, summary, factors, evidence,
                [_resource_view(snap, res["id"], max_perm(humans.values()) if humans else "Read")], {"document:" + did}, None,
                {"document": did, "needed": needed, "label": doc["label"], "resource": res["id"], "issues": issues, "move_to": target})


# --------------------------------------------------------------- orchestrator
CHECKS = (check_mover, check_leaver, check_restricted, check_agents, check_documents)


def run_all(snap, model):
    ctx = Ctx(snap, model)
    ctx.stats["principals"] = sum(1 for p in list(snap.users) + list(snap.agents) if snap.is_active(p))
    for check in CHECKS:
        check(ctx)
    ctx.findings.sort(key=lambda f: (-f["risk_score"], f["id"]))
    _relate(ctx)
    return ctx


def _relate(ctx):
    """Link findings that share a person or an AI agent, and group them into incidents."""
    findings = ctx.findings
    shared = lambda f: {e for e in f["entities"] if not e.startswith("document:")}
    for a in findings:
        for b in findings:
            if a["id"] != b["id"] and shared(a) & shared(b):
                a["related"].append(b["id"])
        a["related"].sort()


def incidents(findings):
    """Connected groups of related findings (two or more) become one incident."""
    by_id = {f["id"]: f for f in findings}
    seen, out = set(), []
    for f in findings:
        if f["id"] in seen or not f["related"]:
            continue
        stack, group = [f["id"]], []
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            group.append(current)
            stack.extend(r for r in by_id[current]["related"] if r in by_id)
        group.sort()
        members = [by_id[g] for g in group]
        top = max(members, key=lambda m: (m["risk_score"], m["id"]))
        out.append({"id": short_id("INC", group), "findings": group,
                    "severity": top["severity"], "risk_score": top["risk_score"],
                    "subjects": sorted({m["subject"]["name"] for m in members}),
                    "headline": "%d linked findings around %s" % (len(group), ", ".join(sorted({m["subject"]["name"] for m in members})))})
    out.sort(key=lambda i: (-i["risk_score"], i["id"]))
    return out
