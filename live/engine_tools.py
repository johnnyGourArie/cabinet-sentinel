"""The only things a live agent can do: call the Sentinel engine through a short list of tools.

Standard library only, so it can be tested without the Anthropic SDK.

Every tool here either reads engine output or writes one report file whose path the runner
chooses, never the model. There is no shell, no apply, no approval and no way to touch
engine/, config/, company/ or the state the engine owns. The engine stays the control.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Who may write about what. The lead picks; this table decides whether the pick is allowed.
ROUTES = (
    ("FND-AC", "identity-analyst"),
    ("FND-AI", "identity-analyst"),
    ("FND-DP", "data-protection-analyst"),
    ("INC-", "incident-investigator"),
)
ANALYSTS = ("identity-analyst", "data-protection-analyst", "incident-investigator")
ID_PATTERN = re.compile(r"^(FND-[A-Z]{2}\d{3}-[a-z0-9-]+|INC-[0-9a-f]{6})$")
MAX_REPORT_CHARS = 20000


class ToolError(Exception):
    """A tool call the model got wrong. Sent back as an error result so the model can correct it."""


def route_for(item_id: str):
    for prefix, agent in ROUTES:
        if item_id.startswith(prefix):
            return agent
    return None


def _check_id(item_id) -> str:
    if not isinstance(item_id, str) or not ID_PATTERN.match(item_id):
        raise ToolError("Not a finding or incident id: %r. Ids look like FND-AC001-dlevi or INC-ec9f62." % (item_id,))
    return item_id


def parse_frontmatter(text: str) -> dict:
    """The few `key: value` lines between the first two `---` lines."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    meta = {}
    for line in lines[1:]:
        if line.strip() == "---":
            return meta
        if ":" in line:
            key, value = line.split(":", 1)
            meta[key.strip()] = value.strip()
    return {}


class EngineTools:
    """Runs the Sentinel engine on one cabinet folder."""

    def __init__(self, root=ROOT, python=None):
        self.root = Path(root).resolve()
        self.python = python or sys.executable

    # ---- the engine itself -------------------------------------------------------------
    def engine(self, *args, check=False) -> str:
        cmd = [self.python, "-I", str(ROOT / "engine" / "sentinel.py"), "--root", str(self.root)] + list(args)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(self.root), timeout=120)
        out = (proc.stdout + proc.stderr).strip()
        if check and proc.returncode != 0:
            raise RuntimeError("sentinel %s failed (exit %d):\n%s" % (" ".join(args), proc.returncode, out))
        return out

    def _board(self) -> dict:
        path = self.root / "sentinel" / "state" / "board.json"
        if not path.exists():
            raise ToolError("No scan yet. The runner runs init-demo and audit before any agent starts.")
        return json.loads(path.read_text(encoding="utf-8"))

    def report_path(self, item_id: str) -> Path:
        folder = "incidents" if item_id.startswith("INC-") else "analysis"
        return self.root / "sentinel" / folder / (item_id + ".md")

    # ---- read tools --------------------------------------------------------------------
    def snapshot_date(self) -> str:
        return self._board().get("snapshot_date", "")

    def known_ids(self) -> set:
        board = self._board()
        return {f["id"] for f in board["findings"]} | {i["id"] for i in board.get("incidents", [])}

    def list_findings(self) -> str:
        board = self._board()
        rows = []
        # Ask the engine about each report now, rather than trusting board.json, which is only
        # rebuilt at the end of the run.
        for f in board["findings"]:
            rows.append({"id": f["id"], "severity": f["severity"], "risk": f["risk_score"], "title": f["title"],
                         "stage": f["stage"], "has_passing_report": self.report_passes(f["id"])})
        incidents = []
        for inc in board.get("incidents", []):
            incidents.append({"id": inc["id"], "severity": inc["severity"], "headline": inc["headline"],
                              "findings": inc["findings"], "has_passing_report": self.report_passes(inc["id"])})
        return json.dumps({"findings": rows, "incidents": incidents}, indent=1)

    def show_finding(self, finding_id) -> str:
        return self.engine("show", _check_id(finding_id))

    def timeline(self, finding_id) -> str:
        return self.engine("timeline", _check_id(finding_id))

    def get_incident(self, incident_id) -> str:
        _check_id(incident_id)
        for inc in self._board().get("incidents", []):
            if inc["id"] == incident_id:
                keep = ("id", "headline", "severity", "risk_score", "findings", "subjects")
                return json.dumps({k: inc[k] for k in keep if k in inc}, indent=1)
        raise ToolError("No incident %s." % incident_id)

    def read_report(self, item_id) -> str:
        path = self.report_path(_check_id(item_id))
        if not path.exists():
            return "No report for %s yet." % item_id
        return path.read_text(encoding="utf-8")

    def check_all_reports(self) -> str:
        return self.engine("check-report", "sentinel/analysis", "sentinel/incidents") or "No reports yet."

    # ---- the one write ------------------------------------------------------------------
    def submit_report(self, assignment: str, author: str, markdown) -> str:
        """Write the report for the analyst's own assignment, then run the engine's citation check.

        The path comes from the assignment, never from the model. The front matter must name
        the right author and subject, so a model cannot pass its work off as a hand-written sample.
        """
        if not isinstance(markdown, str) or not markdown.strip():
            raise ToolError("The report is empty.")
        if len(markdown) > MAX_REPORT_CHARS:
            raise ToolError("The report is %d characters. Keep it under %d." % (len(markdown), MAX_REPORT_CHARS))
        meta = parse_frontmatter(markdown)
        subject_key = "incident" if assignment.startswith("INC-") else "finding"
        problems = []
        if meta.get("generated_by") != author:
            problems.append("Front matter must say generated_by: %s" % author)
        if meta.get(subject_key) != assignment:
            problems.append("Front matter must say %s: %s (your assignment)" % (subject_key, assignment))
        if problems:
            raise ToolError("Not written. " + " ".join(problems))
        path = self.report_path(assignment)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown.rstrip() + "\n", encoding="utf-8")
        rel = path.relative_to(self.root).as_posix()
        return "Written to %s. Engine citation check:\n%s" % (rel, self.engine("check-report", rel))

    def report_passes(self, item_id: str) -> bool:
        path = self.report_path(item_id)
        if not path.exists():
            return False
        rel = path.relative_to(self.root).as_posix()
        return self.engine("check-report", rel).startswith("OK")


# ---- tool definitions the model sees ----------------------------------------------------
def _schema(props=None, required=()):
    return {"type": "object", "properties": props or {}, "required": list(required), "additionalProperties": False}


_ID = {"type": "string", "description": "A finding id such as FND-AC001-dlevi"}

TOOL_DEFS = {
    "list_findings": {
        "description": "List open findings and linked incidents from the latest scan, with severity, risk, stage and whether a passing report exists.",
        "input_schema": _schema()},
    "show_finding": {
        "description": "Engine output for one finding: summary, risk factors, evidence ids with summaries, the deterministic plan and eligible approvers. Same as `sentinel.py show <id>`.",
        "input_schema": _schema({"finding_id": _ID}, ["finding_id"])},
    "timeline": {
        "description": "Dated facts for one finding in order, each with its evidence id. Same as `sentinel.py timeline <id>`.",
        "input_schema": _schema({"finding_id": _ID}, ["finding_id"])},
    "get_incident": {
        "description": "One linked incident: its headline, severity and member findings.",
        "input_schema": _schema({"incident_id": {"type": "string", "description": "An incident id such as INC-ec9f62"}}, ["incident_id"])},
    "read_report": {
        "description": "Read the current report for a finding or incident, if one has been written.",
        "input_schema": _schema({"item_id": {"type": "string", "description": "A finding or incident id"}}, ["item_id"])},
    "check_all_reports": {
        "description": "Run the engine's citation check on every report. Same as `sentinel.py check-report sentinel/analysis sentinel/incidents`.",
        "input_schema": _schema()},
    "submit_report": {
        "description": "Save your report for your assigned finding or incident, then run the engine's citation check on it and return the result. If it says FAIL, fix the report and submit again. The file location is chosen for you.",
        "input_schema": _schema({"markdown": {"type": "string", "description": "The whole report, starting with its --- front matter"}}, ["markdown"])},
    "dispatch_analyst": {
        "description": "Hand one finding or incident to an analyst agent, who writes its report and runs the citation check. Returns when the analyst is done. Call several at once to run them in parallel.",
        "input_schema": _schema({
            "agent": {"type": "string", "enum": list(ANALYSTS), "description": "Which analyst"},
            "item_id": {"type": "string", "description": "The finding or incident id"},
            "note": {"type": "string", "description": "One line for the analyst, for example what to focus on"}},
            ["agent", "item_id", "note"])},
}

LEAD_TOOLS = ("list_findings", "show_finding", "get_incident", "dispatch_analyst", "check_all_reports")
ANALYST_TOOLS = ("show_finding", "timeline", "submit_report")
INVESTIGATOR_TOOLS = ("get_incident", "show_finding", "timeline", "read_report", "submit_report")


def tool_list(names):
    """Tool definitions in a fixed order, strict, so the prompt cache stays warm and inputs match the schema."""
    return [dict(name=n, strict=True, **TOOL_DEFS[n]) for n in names]
