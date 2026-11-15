"""Orchestration: scan, propose, apply approved changes, verify, and build the dashboard view.

Division of labour (this is the point of the design):
  * deterministic code finds problems, builds plans, checks approvals, applies changes;
  * language-model agents explain, investigate and communicate, citing evidence ids;
  * a human approves the exact plan hash before anything changes.
"""
from __future__ import annotations

from . import approvals, ledger, policies, regression, remediation, reports
from .common import (PERM_RANK, DataError, canonical, iso, max_class, parse_date, read_json,
                     read_text, require_json, sha256_hex, write_json)
from .snapshot import Snapshot

REPORT_CHARS = 8000  # how much of an agent-written report the dashboard is given
_PROPOSAL_KEYS = ("finding_id", "policy", "title", "actions", "manual_steps", "expected",
                  "approval_requirement", "resolves", "plan_hash", "status")


def load_config(ws):
    return (require_json(ws.config / "risk-model.json"),
            require_json(ws.config / "approvers.json"),
            require_json(ws.config / "expected-access.json"))


def _read_proposal(path):
    """(proposal, problem). The proposal is None when there is no file, or when the file cannot be used.

    Proposals are written by the engine, but they sit on disk where anything can edit them. A file that
    is no longer a complete proposal is never acted on. The next scan rebuilds it.
    """
    try:
        data = read_json(path)
    except DataError:
        return None, "The proposal file is not valid JSON. Run a scan to rebuild it."
    if data is None:
        return None, None
    if not isinstance(data, dict) or any(key not in data for key in _PROPOSAL_KEYS):
        return None, "The proposal file is damaged. Run a scan to rebuild it."
    return data, None


# ---------------------------------------------------------------------- audit
def audit(ws, now, actor="engine"):
    """Scan the directory, write findings and evidence, create proposals, update the ledger."""
    ws.ensure()
    model, cfg, _ = load_config(ws)
    snap = Snapshot(ws)
    ctx = policies.run_all(snap, model)
    findings = ctx.findings
    incs = policies.incidents(findings)
    plans = {f["id"]: remediation.build_plan(snap, f, cfg) for f in findings}

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("Critical", "High", "Medium", "Low")}
    summary = {"scanned_at": iso(now), "snapshot_date": snap.date.isoformat(), "company": snap.meta["company"],
               "findings": len(findings), "by_severity": counts, "cleared": len(ctx.cleared),
               "incidents": len(incs), "stats": ctx.stats,
               "posture_index": posture_index(findings, model)}
    write_json(ws.state / "findings.json", findings)
    write_json(ws.state / "evidence.json", ctx.evidence)
    write_json(ws.state / "cleared.json", ctx.cleared)
    write_json(ws.state / "incidents.json", incs)
    write_json(ws.state / "summary.json", summary)

    archive = read_json(ws.state / "archive.json", {"evidence": {}, "findings": {}})
    for eid, record in ctx.evidence.items():
        archive["evidence"].setdefault(eid, dict(record, first_seen=iso(now)))
    for f in findings:
        old = archive["findings"].get(f["id"], {})
        archive["findings"][f["id"]] = {
            "title": f["title"], "policy": f["policy"], "severity": f["severity"], "risk_score": f["risk_score"],
            "subject": f["subject"], "related": f["related"], "first_seen": old.get("first_seen", iso(now)), "last_seen": iso(now)}
    archive.setdefault("incidents", {})
    for inc in incs:
        old = archive["incidents"].get(inc["id"], {})
        archive["incidents"][inc["id"]] = {
            "findings": inc["findings"], "severity": inc["severity"],
            "first_seen": old.get("first_seen", iso(now)), "last_seen": iso(now)}
    write_json(ws.state / "archive.json", archive)

    open_before = ledger.open_finding_ids(ws)
    now_ids = {f["id"] for f in findings}
    for f in findings:
        plan = plans[f["id"]]
        if f["id"] not in open_before:
            ledger.append(ws, now, actor, "finding.opened", f["id"],
                          {"severity": f["severity"], "risk_score": f["risk_score"], "policy": f["policy"], "title": f["title"]})
        path = ws.proposals / (f["id"] + ".json")
        existing, damaged = _read_proposal(path)
        proposal = dict(plan, finding_snapshot=f)
        if existing is None:
            proposal["created_at"] = iso(now)
            write_json(path, proposal)
            if damaged:
                ledger.append(ws, now, actor, "proposal.updated", f["id"],
                              {"old_plan_hash": None, "plan_hash": plan["plan_hash"],
                               "note": "The proposal file on disk could not be used and was rebuilt"})
            else:
                ledger.append(ws, now, actor, "proposal.created", f["id"],
                              {"plan_hash": plan["plan_hash"], "actions": len(plan["actions"]), "manual_steps": len(plan["manual_steps"])})
        elif existing["plan_hash"] != plan["plan_hash"]:
            proposal["created_at"], proposal["updated_at"] = existing.get("created_at", iso(now)), iso(now)
            write_json(path, proposal)
            ledger.append(ws, now, actor, "proposal.updated", f["id"],
                          {"old_plan_hash": existing["plan_hash"], "plan_hash": plan["plan_hash"]})
        else:
            refreshed = dict(existing, status=plan["status"], eligible_approvers=plan["eligible_approvers"],
                             excluded_approvers=plan["excluded_approvers"], finding_snapshot=f)
            if refreshed != existing:
                write_json(path, refreshed)
    applied = {e["subject"] for e in ledger.read_all(ws) if e["event"] == "change.applied"}
    for fid in sorted(open_before - now_ids):
        ledger.append(ws, now, actor, "finding.closed", fid,
                      {"reason": "remediated" if fid in applied else "no longer detected"})
    ledger.append(ws, now, actor, "scan.completed", "scan",
                  {"snapshot_date": snap.date.isoformat(), "findings": len(findings), "by_severity": counts,
                   "findings_hash": sha256_hex(canonical([f["id"] + str(f["risk_score"]) for f in findings]))})
    build_board(ws, now)
    return ctx, plans


def posture_index(findings, model):
    weights = model["posture_weights"]
    return max(0, 100 - sum(weights[f["severity"]] for f in findings))


# ------------------------------------------------------------------ apply
def _history(entries, fid):
    return [e for e in entries if e["subject"] == fid]


def _current_cycle(history):
    """One finding's ledger entries since it was last opened.

    A finding that was fixed and later comes back starts again from "opened". What happened the first
    time (a change applied, a verification failed) belongs to that earlier round, not to this one.
    """
    start = 0
    for index, entry in enumerate(history):
        if entry["event"] == "finding.opened":
            start = index
    return history[start:]


def _refuse(ws, now, actor, fid, history, problems, plan_hash):
    """Record a refusal once (not on every run while nothing changed) and return the result row."""
    last = history[-1] if history else None
    if not (last and last["event"] == "apply.refused" and last["data"].get("problems") == problems):
        ledger.append(ws, now, actor, "apply.refused", fid, {"problems": problems, "plan_hash": plan_hash})
    return {"finding": fid, "status": "refused", "problems": problems}


def apply_approved(ws, now, only=None, actor="engine"):
    """Apply every approved plan that passes all checks, then verify each one."""
    ws.ensure()
    model, cfg, _ = load_config(ws)
    results = []
    for path in sorted(ws.proposals.glob("FND-*.json")):
        fid = path.stem
        if only and fid != only:
            continue
        entries = ledger.read_all(ws)
        history = _history(entries, fid)
        is_open = fid in ledger.open_finding_ids(ws)
        proposal, damaged = _read_proposal(path)
        if proposal is None:
            # A leftover file for a finding that is closed needs nobody's attention. For an open one, say so.
            results.append(_refuse(ws, now, actor, fid, history, [damaged], None) if is_open
                           else {"finding": fid, "status": "closed"})
            continue
        if any(e["event"] == "change.applied" and e["data"].get("plan_hash") == proposal["plan_hash"]
               for e in _current_cycle(history)):
            results.append({"finding": fid, "status": "already_applied"})
            continue
        if not is_open:
            results.append({"finding": fid, "status": "closed"})
            continue
        if not proposal["actions"]:
            results.append({"finding": fid, "status": "manual_only"})
            continue
        approval = approvals.load(ws, fid)
        if approval is None or approvals.spent(approval, history):
            # No decision, or only the decision that was already used the last time this finding was fixed.
            results.append({"finding": fid, "status": "awaiting_approval"})
            continue

        if approval.get("decision") == "reject":
            sha = approvals.fingerprint(approval)
            last = history[-1] if history else None
            if not (last and last["event"] == "approval.rejected" and last["data"].get("approval_sha256") == sha):
                ledger.append(ws, now, "human:" + str(approval.get("approver")), "approval.rejected", fid,
                              {"approval": approval, "approval_sha256": sha})
            results.append({"finding": fid, "status": "rejected"})
            continue

        snap = Snapshot(ws)
        ctx = policies.run_all(snap, model)
        finding = next((f for f in ctx.findings if f["id"] == fid), None)
        fresh = remediation.build_plan(snap, finding, cfg) if finding else None
        problems = approvals.validate(approval, proposal, fresh, cfg, now)
        chain_ok, chain_problems = ledger.verify_chain(ws)
        if not chain_ok:
            # The ledger is the proof that the process was followed. Nothing is changed on top of a broken one.
            problems.append("The audit ledger does not verify, so nothing is applied until that is resolved. " + chain_problems[0])
        if not problems:
            problems = remediation.check_preconditions(snap, proposal["actions"])
        if problems:
            results.append(_refuse(ws, now, actor, fid, history, problems, proposal["plan_hash"]))
            continue

        before_ids = {f["id"] for f in ctx.findings}
        before_posture = regression.flat_posture(regression.run(ws, snap, now))
        approval_sha = approvals.fingerprint(approval)
        ledger.append(ws, now, "human:" + approval["approver"], "approval.observed", fid,
                      {"approval": approval, "approval_sha256": approval_sha, "plan_hash": proposal["plan_hash"]})
        changes = remediation.apply_actions(snap, proposal["actions"])
        ledger.append(ws, now, actor, "change.applied", fid,
                      {"plan_hash": proposal["plan_hash"], "approved_by": approval["approver"], "changes": changes})
        verdict = verify(ws, now, fid, proposal, before_ids, before_posture, cfg, model)
        ledger.append(ws, now, actor, "verification.passed" if verdict["passed"] else "verification.failed", fid, verdict)
        audit(ws, now, actor)
        results.append({"finding": fid, "status": "applied_verified" if verdict["passed"] else "applied_verification_failed",
                        "changes": changes, "verification": verdict})
    build_board(ws, now)
    return results


def verify(ws, now, fid, proposal, before_ids, before_posture, cfg, model):
    snap = Snapshot(ws)
    ctx = policies.run_all(snap, model)
    after_ids = {f["id"] for f in ctx.findings}
    checks = []

    def add(cid, name, passed, detail):
        checks.append({"id": cid, "name": name, "passed": bool(passed), "detail": detail})

    still = next((f for f in ctx.findings if f["id"] == fid), None)
    if still is None:
        add("V1", "The finding no longer appears in a fresh scan", True, "Cleared")
    elif proposal.get("resolves"):
        left = sorted(set(still["plan_inputs"].get("issues", [])) & set(proposal["resolves"]))
        add("V1", "The issues this plan targets are gone from a fresh scan", not left,
            "Still present: " + ", ".join(left) if left else
            "Targeted issues cleared. Manual follow-up remains: " + ", ".join(still["plan_inputs"].get("issues", [])))
    else:
        add("V1", "The finding no longer appears in a fresh scan", False, "Still present")
    new = sorted(after_ids - before_ids)
    add("V2", "The change introduced no new findings", not new, ", ".join(new) if new else "None")
    removed_bad = [r for r in proposal["expected"]["removes_access"] if r["resource"] in snap.grants(r["principal"])]
    add("V3", "Access that should be gone is gone", not removed_bad,
        "; ".join("%s still reaches %s" % (r["principal"], r["resource"]) for r in removed_bad) or "As planned")
    lost = []
    for r in proposal["expected"]["retains_access"]:
        grant = snap.grants(r["principal"]).get(r["resource"])
        if grant is None or PERM_RANK[grant["permission"]] < PERM_RANK[r["at_least"]]:
            lost.append("%s lost %s on %s" % (r["principal"], r["at_least"], r["resource"]))
    add("V4", "Access the person still needs is intact", not lost, "; ".join(lost) or "All retained")
    result = regression.run(ws, snap, now)
    write_json(ws.state / "regression.json", result)
    failed_safety = [s["id"] for s in result["safety"] if not s["passed"]]
    add("V5", "Safety regression suite passes (continuity and audit integrity)", not failed_safety,
        ", ".join(failed_safety) if failed_safety else "S1, S2, S3 pass")
    new_posture = sorted(regression.flat_posture(result) - before_posture)
    add("V6", "No new posture violations from the independent checks", not new_posture, ", ".join(new_posture) or "None")
    return {"passed": all(c["passed"] for c in checks), "checks": checks}


# ------------------------------------------------------------------- board
def _stage(plan, proposal, approval, cfg, now, history):
    outcomes = [e["event"] for e in _current_cycle(history)
                if e["event"] in ("change.applied", "verification.passed", "verification.failed")]
    if outcomes and outcomes[-1] == "verification.failed":
        return "verification_failed", ["The last change did not pass verification. See the audit ledger."]
    if plan["status"] == "manual_only":
        return "manual_follow_up", []
    if approval is None:
        return "awaiting_approval", []
    used = approvals.spent(approval, history)
    if used:
        return "awaiting_approval", ["This finding was fixed on %s and has come back. The earlier approval was used for that fix, "
                                     "so a new decision is needed." % used["ts"][:10]]
    if approval.get("decision") == "reject":
        return "rejected", ["Rejected by %s: %s" % (approval.get("approver"), approval.get("comment", ""))]
    problems = approvals.validate(approval, proposal or plan, plan, cfg, now)
    return ("approval_invalid", problems) if problems else ("approved", [])



def _report_check(ws, path):
    """Run the citation guard on one agent-written report. None when there is no report."""
    if not path.exists():
        return None
    problems = reports.check_report(ws, path)
    meta, body = reports.parse_frontmatter(read_text(path))
    return {"ok": not problems, "problems": problems, "cited": len(set(reports.EV_RE.findall(body))),
            "generated_by": meta.get("generated_by"), "type": meta.get("type")}


def _posture_history(entries, model, keep=30):
    """The posture index after each scan, oldest first. A scan entry that was edited by hand is left out."""
    weights, out = model["posture_weights"], []
    for entry in entries:
        if entry["event"] != "scan.completed":
            continue
        try:
            index = max(0, 100 - sum(weights[sev] * n for sev, n in entry["data"]["by_severity"].items()))
            out.append({"ts": entry["ts"], "open": int(entry["data"]["findings"]), "index": index})
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return out[-keep:]


def build_board(ws, now):
    """One JSON file with everything the dashboard needs."""
    model, cfg, _ = load_config(ws)
    snap = Snapshot(ws)
    ctx = policies.run_all(snap, model)
    findings = ctx.findings
    plans = {f["id"]: remediation.build_plan(snap, f, cfg) for f in findings}
    entries = ledger.read_all(ws)
    chain_ok, chain_problems = ledger.verify_chain(ws)
    people = {p["id"]: p for p in cfg["people"]}

    def text_of(path):
        if not path.exists():
            return None
        text = read_text(path)
        if len(text) > REPORT_CHARS:
            text = text[:REPORT_CHARS].rstrip() + "\n\n(Shortened here. The full report is in %s.)" % ws.rel(path)
        return text

    rows = []
    for f in findings:
        fid = f["id"]
        plan = plans[fid]
        proposal, _ = _read_proposal(ws.proposals / (fid + ".json"))
        approval = approvals.load(ws, fid)
        history = _history(entries, fid)
        stage, notes = _stage(plan, proposal, approval, cfg, now, history)
        used = approvals.spent(approval, history) if approval else None
        row = {k: v for k, v in f.items() if k != "plan_inputs"}
        row.update({
            "stage": stage, "stage_notes": notes,
            "plan": {k: plan[k] for k in ("actions", "manual_steps", "expected", "approval_requirement", "plan_hash", "status")},
            "eligible_approvers": [{"id": i, "name": people[i]["name"], "title": people[i]["title"], "role": people[i]["role"]} for i in plan["eligible_approvers"]],
            "excluded_approvers": [{"id": e["id"], "name": people[e["id"]]["name"], "reason": e["reason"]} for e in plan["excluded_approvers"]],
            "approval": None if used else approval,
            # The decision file from the last time this finding was fixed, so the dashboard does not show it as pending.
            "spent_approval": ({"approver": approval.get("approver"), "decided_at": approval.get("decided_at"), "used_at": used["ts"]}
                               if used else None),
            "analysis": text_of(ws.analysis / (fid + ".md")), "investigation": text_of(ws.incidents / (fid + ".md")),
            "analysis_check": _report_check(ws, ws.analysis / (fid + ".md")),
            "investigation_check": _report_check(ws, ws.incidents / (fid + ".md")),
            "history": [{"seq": e["seq"], "ts": e["ts"], "event": e["event"], "actor": e["actor"]} for e in history],
        })
        rows.append(row)

    incs = []
    for inc in policies.incidents(findings):
        inc = dict(inc)
        inc["note"] = text_of(ws.incidents / (inc["id"] + ".md"))
        inc["note_check"] = _report_check(ws, ws.incidents / (inc["id"] + ".md"))
        incs.append(inc)

    resolved = []
    now_ids = {f["id"] for f in findings}
    for path in sorted(ws.proposals.glob("FND-*.json")):
        fid = path.stem
        if fid in now_ids:
            continue
        history = _history(entries, fid)
        verified = [e for e in history if e["event"] == "verification.passed"]
        applied = [e for e in history if e["event"] == "change.applied"]
        if verified and applied:
            try:
                snapshot = read_json(path)["finding_snapshot"]
                resolved.append({"id": fid, "title": snapshot["title"], "severity": snapshot["severity"], "risk_score": snapshot["risk_score"],
                                 "subject": snapshot["subject"], "approved_by": applied[-1]["data"]["approved_by"],
                                 "applied_at": applied[-1]["ts"], "verified_at": verified[-1]["ts"],
                                 "changes": [c["action"] for c in applied[-1]["data"]["changes"]],
                                 "verification": verified[-1]["data"]["checks"]})
            except (DataError, KeyError, TypeError):
                continue  # a proposal or ledger entry that was edited by hand; the chain check reports it

    agent_rows = []
    for aid, agent in sorted(snap.agents.items()):
        owner = snap.users.get(agent.get("owner"))
        grants = snap.grants(aid)
        fids = [f["id"] for f in findings if f["subject"]["id"] == aid]
        agent_rows.append({
            "id": aid, "name": agent["name"], "platform": agent["platform"], "status": agent["status"], "purpose": agent.get("purpose"),
            "owner": {"id": agent.get("owner"), "name": owner["name"] if owner else None, "status": owner["status"] if owner else None},
            "last_review": agent.get("last_review"),
            "review_age_days": (snap.date - parse_date(agent["last_review"])).days if agent.get("last_review") else None,
            "reach": max_class(snap.resources[r]["classification"] for r in grants) if grants else None,
            "resources": len(grants), "findings": fids, "compliant": not fids})

    reg = read_json(ws.state / "regression.json")
    board = {
        "generated_at": iso(now), "snapshot_date": snap.date.isoformat(), "company": snap.meta["company"],
        "synthetic": True,
        "summary": {
            "open": len(findings),
            "by_severity": {s: sum(1 for f in findings if f["severity"] == s) for s in ("Critical", "High", "Medium", "Low")},
            "awaiting_approval": sum(1 for r in rows if r["stage"] == "awaiting_approval"),
            "ready_to_apply": sum(1 for r in rows if r["stage"] == "approved"),
            "manual_follow_up": sum(1 for r in rows if r["stage"] == "manual_follow_up"),
            "remediated": len(resolved), "cleared": len(ctx.cleared),
            "posture_index": posture_index(findings, model),
            "agents_total": len(agent_rows), "agents_compliant": sum(1 for a in agent_rows if a["compliant"]),
            "principals": ctx.stats["principals"], "grants_evaluated": ctx.stats["grants"],
        },
        "findings": rows, "resolved": resolved, "incidents": incs, "cleared": ctx.cleared, "agents": agent_rows,
        "ledger": {"ok": chain_ok, "problems": chain_problems, "length": len(entries), "tail": list(reversed(entries[-40:]))},
        "regression": reg,
        "policies": [{"id": p["id"], "title": p["title"], "statement": p["statement"], "category": p["category"], "params": p.get("params", {})}
                     for p in snap.policies.values()],
        "names": {**{uid: u["name"] for uid, u in snap.users.items()}, **{aid: a["name"] for aid, a in snap.agents.items()}},
        "resources": {rid: {"name": r["name"], "classification": r["classification"], "path": r["path"], "owner_department": r["owner_department"]}
                      for rid, r in snap.resources.items()},
        "documents": {did: {"name": d["name"], "label": d["label"], "resource": d["resource"]} for did, d in snap.documents.items()},
        "model": {"posture_weights": model["posture_weights"], "severity_bands": model["severity_bands"]},
        "approval_ttl_days": cfg["approval_ttl_days"],
        "posture_history": _posture_history(entries, model),
        "approvers": cfg["people"],
        "evidence": {eid: rec for eid, rec in ctx.evidence.items()},
    }
    write_json(ws.state / "board.json", board)
    return board
