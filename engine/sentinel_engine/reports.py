"""Reports, the hallucination guard for agent-written reports, and timelines.

Agents write explanations in Markdown. `check_report` rejects any report that
cites evidence, findings or policies that do not exist, that cites evidence
from an unrelated finding, or that cites too little to be an explanation.
It cannot prove an agent is right; it can prove the agent is not inventing
the facts it points to.
"""
from __future__ import annotations

import re

from .common import read_json, require_json

EV_RE = re.compile(r"\bEV-[0-9a-f]{6,}\b")
FND_RE = re.compile(r"\bFND-[A-Z]{2}\d{3}-[A-Za-z0-9-]*[A-Za-z0-9]")
POL_RE = re.compile(r"\bPOL-[A-Z]{2}-\d{3}\b")
INC_RE = re.compile(r"\bINC-[0-9a-f]{6}\b")
REPORT_TYPES = {"analysis", "investigation", "posture", "incident"}


def parse_frontmatter(text):
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    meta = {}
    for line in text[3:end].strip().splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            meta[key.strip()] = value.strip().strip('"').strip("'")
    return meta, text[end + 4:]


def check_report(ws, path):
    """Return a list of problems. Empty means the report passes."""
    raw = path.read_bytes()
    try:
        text, readable = raw.decode("utf-8"), True
    except UnicodeDecodeError:
        text, readable = raw.decode("utf-8", errors="replace"), False
    meta, body = parse_frontmatter(text)
    archive = read_json(ws.state / "archive.json", {"evidence": {}, "findings": {}})
    # Every incident any scan has ever produced, so an old note stays valid after its incident is resolved.
    incidents = {iid: {"findings": rec["findings"]} for iid, rec in archive.get("incidents", {}).items()}
    for inc in read_json(ws.state / "incidents.json", []):
        incidents.setdefault(inc["id"], {"findings": inc["findings"]})
    policies = {p["id"] for p in require_json(ws.company / "policies" / "policies.json")["policies"]}
    problems = [] if readable else ["The file is not valid UTF-8 text. Save it again as plain text"]

    for key in ("type", "generated_by"):
        if not meta.get(key):
            problems.append("Front matter is missing '%s'" % key)
    rtype = meta.get("type")
    if rtype and rtype not in REPORT_TYPES:
        problems.append("Unknown report type '%s' (expected one of %s)" % (rtype, ", ".join(sorted(REPORT_TYPES))))

    finding = meta.get("finding")
    if rtype in ("analysis", "investigation"):
        if not finding:
            problems.append("An %s report must name its finding in the front matter" % rtype)
        elif finding not in archive["findings"]:
            problems.append("Front matter names finding %s, which does not exist" % finding)

    incident = meta.get("incident")
    if rtype == "incident":
        if not incident:
            problems.append("An incident report must name its incident in the front matter")
        elif incident not in incidents:
            problems.append("Front matter names incident %s, which does not exist" % incident)

    cited = sorted(set(EV_RE.findall(body)))
    for eid in cited:
        if eid not in archive["evidence"]:
            problems.append("Cites %s, which is not in the evidence store (invented or mistyped)" % eid)
    if rtype in ("analysis", "investigation", "incident") and len(cited) < 2:
        problems.append("Cites %d evidence id(s); an %s needs at least 2" % (len(cited), rtype))
    if finding in archive["findings"]:
        allowed = {finding} | set(archive["findings"][finding].get("related", []))
        for eid in cited:
            record = archive["evidence"].get(eid)
            if record and record["finding"] not in allowed:
                problems.append("Cites %s, which belongs to unrelated finding %s" % (eid, record["finding"]))
    if rtype == "incident" and incident in incidents:
        members = set(incidents[incident]["findings"])
        for eid in cited:
            record = archive["evidence"].get(eid)
            if record and record["finding"] not in members:
                problems.append("Cites %s, which belongs to finding %s, not part of incident %s"
                                % (eid, record["finding"], incident))

    for fid in sorted(set(FND_RE.findall(body))):
        if fid not in archive["findings"]:
            problems.append("Mentions finding %s, which does not exist" % fid)
    for pid in sorted(set(POL_RE.findall(body))):
        if pid not in policies:
            problems.append("Mentions policy %s, which does not exist" % pid)
    for iid in sorted(set(INC_RE.findall(body))):
        if iid not in incidents:
            problems.append("Mentions incident %s, which no scan has produced" % iid)
    return problems


def timeline(ws, finding_id):
    """Dated facts about a finding in order, each with its evidence id."""
    archive = read_json(ws.state / "archive.json", {"evidence": {}, "findings": {}})
    rows = [(r["date"], r["summary"], r["id"]) for r in archive["evidence"].values()
            if r["finding"] == finding_id and r.get("date")]
    rows.sort()
    return [{"date": d, "text": t, "evidence": e} for d, t, e in rows]


def posture_report(ws, now):
    board = require_json(ws.state / "board.json")
    s = board["summary"]
    lines = ["---", "type: posture", "generated_by: engine", "date: %s" % board["snapshot_date"], "---", "",
             "# Access posture, %s" % board["snapshot_date"], "",
             "Machine-generated from the latest scan of %s (synthetic data). Every statement below is a fact computed by the engine. "
             "An agent adds interpretation in its own report." % board["company"], "",
             "| Measure | Value |", "|---|---|",
             "| Posture index (illustrative, 100 is clean) | %d |" % s["posture_index"],
             "| Open findings | %d (Critical %d, High %d, Medium %d, Low %d) |" % (
                 s["open"], s["by_severity"]["Critical"], s["by_severity"]["High"], s["by_severity"]["Medium"], s["by_severity"]["Low"]),
             "| Waiting for a human decision | %d |" % s["awaiting_approval"],
             "| Approved and ready to apply | %d |" % s["ready_to_apply"],
             "| Fixed and verified | %d |" % s["remediated"],
             "| Checked and cleared on purpose | %d |" % s["cleared"],
             "| AI agents compliant | %d of %d |" % (s["agents_compliant"], s["agents_total"]), "",
             "## Open findings", ""]
    for f in board["findings"]:
        refs = " ".join("[%s]" % e for e in f["evidence"][:3])
        lines.append("- **%s** %s (risk %d): %s %s  \n  Stage: %s. Finding `%s`." % (
            f["severity"], f["title"], f["risk_score"], f["summary"], refs, f["stage"].replace("_", " "), f["id"]))
    if board["resolved"]:
        lines += ["", "## Fixed and verified", ""]
        for r in board["resolved"]:
            lines.append("- %s `%s`: applied %s, verified %s, approved by %s." % (r["title"], r["id"], r["applied_at"], r["verified_at"], r["approved_by"]))
    lines += ["", "## Checked and cleared on purpose", ""]
    for c in board["cleared"]:
        lines.append("- %s (%s): %s" % (c["subject"]["name"], c["reason"].replace("_", " "), c["detail"]))
    lines += ["", "## Audit trail", "",
              "Ledger entries: %d. Hash chain intact: %s." % (board["ledger"]["length"], "yes" if board["ledger"]["ok"] else "NO"), ""]
    out = ws.reports / ("posture-%s.md" % board["snapshot_date"])
    ws.reports.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    return out
