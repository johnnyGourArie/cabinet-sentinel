"""Test suite for the Sentinel engine. Standard library only.

    python3 -m unittest discover -s engine/tests -v

The suite checks four different things, deliberately:
  1. Detection:   the planted problems are found, the planted non-problems are not.
  2. Control:     approvals are bound to an exact plan and refused when anything is off.
  3. Integrity:   the audit ledger and the report guard catch tampering and invention.
  4. Honesty:     an independent regression implementation agrees with the engine.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
REPO = ENGINE.parent
sys.path.insert(0, str(ENGINE))

from sentinel_engine import approvals, core, ledger, lock, regression, remediation, reports, synthetic  # noqa: E402
from sentinel_engine.cli import build_parser, main as cli_main  # noqa: E402
from sentinel_engine.common import iso, parse_timestamp, read_json, write_json  # noqa: E402
from sentinel_engine.snapshot import Snapshot  # noqa: E402
from sentinel_engine.workspace import Workspace  # noqa: E402

NOW = parse_timestamp("2026-11-07T04:30:00Z")
LATER = parse_timestamp("2026-11-09T04:30:00Z")

EXPECTED = {
    "FND-AC001-dlevi": ("Critical", 100),
    "FND-AI002-svc-ai-support-summarizer": ("Critical", 95),
    "FND-AC002-ybar": ("High", 70),
    "FND-DP001-doc-comp-bands": ("High", 70),
    "FND-AI001-svc-ai-support-summarizer": ("High", 60),
    "FND-AC003-tweiss": ("Medium", 40),
    "FND-AI001-svc-ai-sales-research": ("Low", 23),
}


def make_workspace(audit=True):
    tmp = Path(tempfile.mkdtemp(prefix="sentinel-test-"))
    shutil.copytree(str(REPO / "config"), str(tmp / "config"))
    ws = Workspace(tmp)
    synthetic.generate(ws)
    synthetic.reset_state(ws)
    if audit:
        core.audit(ws, NOW)
    return ws


def approve(ws, fid, approver="npeled", when=NOW, **override):
    plan = read_json(ws.proposals / (fid + ".json"))
    record = {"finding_id": fid, "plan_hash": plan["plan_hash"], "decision": "approve", "approver": approver,
              "approver_role": "test", "comment": "test", "decided_at": iso(when)}
    record.update(override)
    write_json(approvals.path_for(ws, fid), record)
    return record


def edit(path, fn):
    data = read_json(path)
    fn(data)
    write_json(path, data)


def apply(ws, fid=None, now=NOW):
    return core.apply_approved(ws, now, only=fid)


def board_row(ws, fid):
    return next(f for f in read_json(ws.state / "board.json")["findings"] if f["id"] == fid)


def result_for(results, fid):
    return next(r for r in results if r["finding"] == fid)


class Base(unittest.TestCase):
    def setUp(self):
        self.ws = make_workspace()
        self.addCleanup(shutil.rmtree, str(self.ws.root), True)

    def findings(self):
        return {f["id"]: f for f in read_json(self.ws.state / "findings.json")}

    def events(self):
        return [e["event"] for e in ledger.read_all(self.ws)]


# ------------------------------------------------------------------ detection
class DetectionTests(Base):
    def test_finds_exactly_the_planted_problems(self):
        self.assertEqual(set(self.findings()), set(EXPECTED))

    def test_severity_and_score_for_each_finding(self):
        found = self.findings()
        for fid, (severity, score) in EXPECTED.items():
            self.assertEqual((found[fid]["severity"], found[fid]["risk_score"]), (severity, score), fid)

    def test_planted_non_problems_are_cleared_with_a_reason(self):
        cleared = {(c["subject"]["id"], c["reason"]) for c in read_json(self.ws.state / "cleared.json")}
        self.assertIn(("ohaddad", "within_grace_period"), cleared)
        self.assertIn(("rkatz", "active_exception"), cleared)
        self.assertIn(("svc-ai-invoice-triage", "compliant"), cleared)
        for who in ("ohaddad", "rkatz", "svc-ai-invoice-triage"):
            self.assertFalse([f for f in self.findings() if who in f], who)

    def test_one_root_cause_is_reported_once(self):
        for fid in ("FND-AC002-dlevi", "FND-AC002-ohaddad", "FND-AC002-rkatz"):
            self.assertNotIn(fid, self.findings())

    def test_every_cited_evidence_id_exists_and_belongs_to_the_finding(self):
        evidence = read_json(self.ws.state / "evidence.json")
        for fid, finding in self.findings().items():
            self.assertGreaterEqual(len(finding["evidence"]), 3, fid)
            for eid in finding["evidence"]:
                self.assertIn(eid, evidence)
                self.assertEqual(evidence[eid]["finding"], fid)

    def test_score_is_exactly_the_sum_of_named_factors(self):
        for fid, finding in self.findings().items():
            self.assertEqual(finding["risk_score"], max(0, min(100, sum(f["points"] for f in finding["risk_factors"]))), fid)

    def test_effective_access_follows_nested_groups(self):
        snap = Snapshot(self.ws)
        grant = snap.grants("dlevi")["res-fin-payroll"]
        self.assertEqual(grant["entries"][0]["path"], ["dlevi", "GG-Finance-Payroll", "DL-Fin-Payroll-RW"])
        self.assertEqual(grant["first_hops"], ["GG-Finance-Payroll"])
        self.assertEqual(grant["permission"], "Modify")

    def test_linked_findings_form_one_incident(self):
        incidents = read_json(self.ws.state / "incidents.json")
        self.assertEqual(len(incidents), 1)
        self.assertEqual(set(incidents[0]["findings"]),
                         {"FND-AC003-tweiss", "FND-AI001-svc-ai-support-summarizer", "FND-AI002-svc-ai-support-summarizer"})

    def test_scan_is_deterministic(self):
        other = make_workspace()
        self.addCleanup(shutil.rmtree, str(other.root), True)
        for name in ("findings.json", "evidence.json", "incidents.json", "cleared.json"):
            self.assertEqual((self.ws.state / name).read_text(), (other.state / name).read_text(), name)

    def test_repeat_scan_only_adds_a_scan_entry(self):
        before = self.events()
        core.audit(self.ws, NOW)
        after = self.events()
        self.assertEqual(after[:len(before)], before)
        self.assertEqual(after[len(before):], ["scan.completed"])

    def test_cyclic_groups_do_not_hang(self):
        def add_cycle(groups):
            groups.append({"name": "GG-Loop-A", "scope": "global", "members": ["GG-Loop-B"], "department": None, "description": ""})
            groups.append({"name": "GG-Loop-B", "scope": "global", "members": ["GG-Loop-A", "dlevi"], "department": None, "description": ""})
        edit(self.ws.company / "directory" / "groups.json", add_cycle)
        snap = Snapshot(self.ws)
        self.assertIn("res-eng-wiki", snap.grants("dlevi"))


class PolicyVariationTests(Base):
    def rescan(self):
        core.audit(self.ws, NOW)
        return self.findings()

    def test_expired_exception_turns_a_cleared_case_into_a_finding(self):
        edit(self.ws.company / "directory" / "exceptions.json",
             lambda ex: [e.update(expires="2026-10-01") for e in ex if e["id"] == "EXC-007"])
        self.assertIn("FND-AC001-rkatz", self.rescan())

    def test_leaver_inside_grace_period_is_cleared(self):
        edit(self.ws.company / "directory" / "users.json",
             lambda us: [u.update(disabled_date="2026-11-06") for u in us if u["id"] == "tweiss"])
        found = self.rescan()
        self.assertNotIn("FND-AC003-tweiss", found)
        self.assertIn(("tweiss", "within_grace_period"),
                      {(c["subject"]["id"], c["reason"]) for c in read_json(self.ws.state / "cleared.json")})

    def test_agent_without_owner_is_flagged(self):
        edit(self.ws.company / "directory" / "agents.json",
             lambda ags: [a.update(owner=None) for a in ags if a["id"] == "svc-ai-invoice-triage"])
        finding = self.rescan()["FND-AI001-svc-ai-invoice-triage"]
        self.assertIn("no_owner", finding["plan_inputs"]["issues"])

    def test_agent_with_write_access_to_confidential_data_is_flagged(self):
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g["members"].append("svc-ai-sales-research") for g in gs if g["name"] == "DL-HR-Comp-RW"])
        self.assertIn("FND-AI002-svc-ai-sales-research", self.rescan())

    def test_out_of_department_restricted_access_is_flagged_without_an_exception(self):
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g["members"].append("akedem") for g in gs if g["name"] == "DL-Fin-Payroll-RW"])
        finding = self.rescan()["FND-AC002-akedem"]
        self.assertEqual(finding["risk_score"], 50)

    def test_an_active_exception_clears_the_same_access(self):
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g["members"].append("akedem") for g in gs if g["name"] == "DL-Fin-Payroll-RW"])
        edit(self.ws.company / "directory" / "exceptions.json", lambda ex: ex.append(
            {"id": "EXC-100", "principal": "akedem", "policies": ["POL-AC-002"], "scope": {"group": "DL-Fin-Payroll-RW"},
             "approved_by": "rtal", "approved_on": "2026-11-01", "expires": "2027-01-01", "reason": "audit support"}))
        self.assertNotIn("FND-AC002-akedem", self.rescan())

    def test_a_clean_estate_produces_no_findings(self):
        ws = make_workspace(audit=False)
        self.addCleanup(shutil.rmtree, str(ws.root), True)
        def clean_groups(gs):
            for g in gs:
                if g["name"] in ("GG-Finance-Payroll", "GG-Finance-Reports"):
                    g["members"] = [m for m in g["members"] if m != "dlevi"]
                if g["name"] == "DL-HR-Reviews-RO":
                    g["members"] = [m for m in g["members"] if m != "ybar"]
                if g["name"] in ("GG-Sales-Leads", "GG-Support-Automation"):
                    g["members"] = [m for m in g["members"] if m != "tweiss"]
                if g["name"] == "DL-Cust-PII-RO":
                    g["members"] = [m for m in g["members"] if m != "svc-ai-support-summarizer"]
        edit(ws.company / "directory" / "groups.json", clean_groups)
        edit(ws.company / "directory" / "agents.json",
             lambda ags: [a.update(owner="lorr", last_review="2026-10-30") for a in ags if a["id"] != "svc-ai-invoice-triage"])
        edit(ws.company / "resources" / "documents.json",
             lambda ds: [d.update(label="Confidential", resource="res-hr-comp") for d in ds if d["id"] == "doc-comp-bands"])
        core.audit(ws, NOW)
        self.assertEqual(read_json(ws.state / "findings.json"), [])
        self.assertEqual(read_json(ws.state / "summary.json")["posture_index"], 100)


# -------------------------------------------------------- plans and approvals
class PlanTests(Base):
    def test_dana_plan_is_minimal_and_keeps_her_engineering_access(self):
        plan = read_json(self.ws.proposals / "FND-AC001-dlevi.json")
        self.assertEqual({(a["group"], a["member"]) for a in plan["actions"]},
                         {("GG-Finance-Payroll", "dlevi"), ("GG-Finance-Reports", "dlevi")})
        self.assertEqual({r["resource"] for r in plan["expected"]["removes_access"]}, {"res-fin-payroll", "res-fin-reports"})
        retained = {r["resource"]: r["at_least"] for r in plan["expected"]["retains_access"]}
        self.assertEqual(retained["res-eng-wiki"], "Modify")
        self.assertEqual(plan["expected"]["collateral"], [])
        self.assertTrue(any("download" in m for m in plan["manual_steps"]))

    def test_separation_of_duties_and_role_ceilings(self):
        plan = read_json(self.ws.proposals / "FND-AC001-dlevi.json")
        self.assertEqual(plan["eligible_approvers"], ["npeled", "rtal"])
        reasons = {e["id"]: e["reason"] for e in plan["excluded_approvers"]}
        self.assertIn("limited to Confidential", reasons["gamar"])
        self.assertIn("Does not own", reasons["hshani"])
        owner_plan = read_json(self.ws.proposals / "FND-AI001-svc-ai-support-summarizer.json")
        self.assertEqual(owner_plan["eligible_approvers"], ["npeled"])
        self.assertIn("Separation of duties", {e["id"]: e["reason"] for e in owner_plan["excluded_approvers"]}["lorr"])

    def test_sales_agent_review_is_manual_only(self):
        plan = read_json(self.ws.proposals / "FND-AI001-svc-ai-sales-research.json")
        self.assertEqual((plan["status"], plan["actions"]), ("manual_only", []))

    def test_preconditions_reject_stale_or_unlisted_actions(self):
        snap = Snapshot(self.ws)
        bad = [{"type": "set_agent_owner", "agent": "svc-ai-support-summarizer", "from": "someone-else", "to": "lorr"},
               {"type": "drop_database", "target": "x"},
               {"type": "remove_group_member", "group": "NoSuchGroup", "member": "dlevi"}]
        self.assertEqual(len(remediation.check_preconditions(snap, bad)), 3)

    def test_the_action_allowlist_has_four_types_and_none_of_them_grants_access(self):
        self.assertEqual(set(remediation.ACTION_TYPES),
                         {"remove_group_member", "set_agent_owner", "set_classification", "move_document"})
        snap = Snapshot(self.ws)
        grants = [{"type": "add_group_member", "group": "GG-Finance-Payroll", "member": "dlevi"},
                  {"type": "grant_access", "principal": "dlevi", "resource": "res-fin-payroll"}]
        for action in grants:
            problems = remediation.check_preconditions(snap, [action])
            self.assertTrue(any("not on the allowlist" in p for p in problems), action["type"])


class ApplyTests(Base):
    def groups(self):
        return {g["name"]: g["members"] for g in read_json(self.ws.company / "directory" / "groups.json")}

    def test_full_flow_applies_verifies_and_records(self):
        approve(self.ws, "FND-AC001-dlevi")
        result = result_for(apply(self.ws), "FND-AC001-dlevi")
        self.assertEqual(result["status"], "applied_verified")
        self.assertTrue(all(c["passed"] for c in result["verification"]["checks"]))
        groups = self.groups()
        self.assertNotIn("dlevi", groups["GG-Finance-Payroll"])
        self.assertNotIn("dlevi", groups["GG-Finance-Reports"])
        self.assertIn("dlevi", groups["GG-Engineering"])
        self.assertNotIn("FND-AC001-dlevi", self.findings())
        snap = Snapshot(self.ws)
        self.assertNotIn("res-fin-payroll", snap.grants("dlevi"))
        self.assertIn("res-eng-wiki", snap.grants("dlevi"))
        events = self.events()
        for expected in ("approval.observed", "change.applied", "verification.passed", "finding.closed"):
            self.assertIn(expected, events)
        self.assertLess(events.index("approval.observed"), events.index("change.applied"))
        self.assertTrue(ledger.verify_chain(self.ws)[0])
        board = read_json(self.ws.state / "board.json")
        self.assertEqual(board["summary"]["remediated"], 1)
        self.assertEqual(board["summary"]["posture_index"], 56)
        self.assertEqual(board["resolved"][0]["approved_by"], "npeled")

    def test_other_people_are_untouched(self):
        before = self.groups()
        approve(self.ws, "FND-AC001-dlevi")
        apply(self.ws)
        after = self.groups()
        for name in before:
            if name not in ("GG-Finance-Payroll", "GG-Finance-Reports"):
                self.assertEqual(before[name], after[name], name)
        self.assertEqual(set(before["GG-Finance-Reports"]) - set(after["GG-Finance-Reports"]), {"dlevi"})

    def test_second_apply_does_nothing(self):
        approve(self.ws, "FND-AC001-dlevi")
        apply(self.ws)
        count = len(ledger.read_all(self.ws))
        self.assertEqual(result_for(apply(self.ws), "FND-AC001-dlevi")["status"], "already_applied")
        self.assertEqual(len(ledger.read_all(self.ws)), count)

    def test_nothing_changes_without_approval(self):
        before = self.groups()
        results = apply(self.ws)
        self.assertEqual(result_for(results, "FND-AC001-dlevi")["status"], "awaiting_approval")
        self.assertEqual(self.groups(), before)

    def refused(self, fid="FND-AC001-dlevi"):
        before = self.groups()
        result = result_for(apply(self.ws), fid)
        self.assertEqual(result["status"], "refused", result)
        self.assertEqual(self.groups(), before, "a refused approval must not change anything")
        self.assertIn("apply.refused", self.events())
        return " | ".join(result["problems"])

    def test_refuses_an_approval_for_a_different_plan(self):
        approve(self.ws, "FND-AC001-dlevi", plan_hash="0" * 64)
        self.assertIn("different plan", self.refused())

    def test_refuses_an_ineligible_approver(self):
        approve(self.ws, "FND-AC001-dlevi", approver="gamar")
        self.assertIn("not eligible", self.refused())

    def test_refuses_an_unknown_approver(self):
        approve(self.ws, "FND-AC001-dlevi", approver="mallory")
        self.assertIn("not on the approvers list", self.refused())

    def test_refuses_a_stale_approval(self):
        approve(self.ws, "FND-AC001-dlevi", decided_at="2026-10-29T04:30:00Z")
        self.assertIn("older than 7 days", self.refused())

    def test_refuses_a_future_dated_approval(self):
        approve(self.ws, "FND-AC001-dlevi", decided_at="2026-11-12T04:30:00Z")
        self.assertIn("future", self.refused())

    def test_refuses_when_the_proposal_file_was_edited(self):
        approve(self.ws, "FND-AC001-dlevi")
        edit(self.ws.proposals / "FND-AC001-dlevi.json", lambda p: p["actions"].pop())
        self.assertIn("modified after it was generated", self.refused())

    def test_refuses_even_when_an_attacker_recomputes_the_hash(self):
        """Forge a plan that removes Dana from Engineering, fix up its hash, and approve that hash."""
        def forge(plan):
            plan["actions"] = [{"type": "remove_group_member", "group": "GG-Engineering", "member": "dlevi", "why": "x", "inverse": {}}]
            plan["plan_hash"] = remediation.plan_hash(plan)
        edit(self.ws.proposals / "FND-AC001-dlevi.json", forge)
        approve(self.ws, "FND-AC001-dlevi")
        self.assertIn("situation changed", self.refused())

    def test_refuses_when_reality_drifted_after_approval(self):
        approve(self.ws, "FND-AC001-dlevi")
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g["members"].append("dlevi") for g in gs if g["name"] == "GG-Finance"])
        self.assertIn("situation changed", self.refused())

    def test_a_rejection_is_recorded_and_respected(self):
        before = self.groups()
        approve(self.ws, "FND-AC001-dlevi", decision="reject", comment="Keep for audit")
        self.assertEqual(result_for(apply(self.ws), "FND-AC001-dlevi")["status"], "rejected")
        self.assertEqual(self.groups(), before)
        self.assertIn("approval.rejected", self.events())
        self.assertEqual(read_json(self.ws.state / "board.json")["findings"][0]["stage"], "rejected")

    def test_partial_plan_fixes_the_owner_and_leaves_the_review_as_manual_work(self):
        fid = "FND-AI001-svc-ai-support-summarizer"
        approve(self.ws, fid, approver="npeled")
        result = result_for(apply(self.ws), fid)
        self.assertEqual(result["status"], "applied_verified", result)
        agents = {a["id"]: a for a in read_json(self.ws.company / "directory" / "agents.json")}
        self.assertEqual(agents["svc-ai-support-summarizer"]["owner"], "lorr")
        self.assertEqual(self.findings()[fid]["plan_inputs"]["issues"], ["review_overdue"])
        row = next(f for f in read_json(self.ws.state / "board.json")["findings"] if f["id"] == fid)
        self.assertEqual(row["stage"], "manual_follow_up")

    def test_document_is_relabelled_and_moved_to_a_protected_location(self):
        fid = "FND-DP001-doc-comp-bands"
        approve(self.ws, fid, approver="hshani")
        self.assertEqual(result_for(apply(self.ws), fid)["status"], "applied_verified")
        doc = {d["id"]: d for d in read_json(self.ws.company / "resources" / "documents.json")}["doc-comp-bands"]
        self.assertEqual((doc["label"], doc["resource"]), ("Confidential", "res-hr-comp"))
        self.assertNotIn(fid, self.findings())
        self.assertIn("res-hr-comp", Snapshot(self.ws).grants("hshani"))

    def test_every_executable_plan_applies_and_the_estate_ends_up_clean(self):
        for fid, finding in self.findings().items():
            plan = read_json(self.ws.proposals / (fid + ".json"))
            if plan["status"] == "executable":
                approve(self.ws, fid, approver=plan["eligible_approvers"][0])
        results = apply(self.ws)
        for r in results:
            self.assertIn(r["status"], ("applied_verified", "manual_only"), r)
        result = regression.run(self.ws, Snapshot(self.ws), NOW)
        self.assertTrue(result["posture_ok"], [p for p in result["posture"] if not p["passed"]])
        self.assertTrue(result["safety_ok"])
        self.assertEqual(set(self.findings()), {"FND-AI001-svc-ai-sales-research", "FND-AI001-svc-ai-support-summarizer"})


class UntrustedFileTests(Base):
    """Approvals and proposals sit on disk where anything can write them. A bad one is refused. It never stops the engine."""
    FID = "FND-AC001-dlevi"

    def groups(self):
        return {g["name"]: g["members"] for g in read_json(self.ws.company / "directory" / "groups.json")}

    def test_a_malformed_approval_is_refused_and_the_board_still_builds(self):
        bodies = {"not json": b"{oops", "an array": b"[]", "a string": b'"approve"', "not utf-8": b"\xff\xfe{}"}
        for label, body in bodies.items():
            before = self.groups()
            approvals.path_for(self.ws, self.FID).write_bytes(body)
            result = result_for(apply(self.ws), self.FID)
            self.assertEqual(result["status"], "refused", label)
            self.assertIn("cannot be used", result["problems"][0], label)
            self.assertEqual(self.groups(), before, label)
            core.build_board(self.ws, NOW)
            self.assertEqual(board_row(self.ws, self.FID)["stage"], "approval_invalid", label)

    def test_wrong_kinds_of_value_in_an_approval_are_refused(self):
        for label, override in {"approver is a list": {"approver": ["npeled"]}, "approver is an object": {"approver": {"id": "npeled"}},
                                "time is a number": {"decided_at": 20261107}, "hash is an object": {"plan_hash": {"x": 1}},
                                "time is a bare date": {"decided_at": "20261107"}, "time has no zone": {"decided_at": "2026-11-07T04:30:00"},
                                "time is out of range": {"decided_at": "0001-01-01T00:00:00+23:59"}}.items():
            before = self.groups()
            approve(self.ws, self.FID, **override)
            self.assertEqual(result_for(apply(self.ws), self.FID)["status"], "refused", label)
            self.assertEqual(self.groups(), before, label)
            core.build_board(self.ws, NOW)
            self.assertEqual(board_row(self.ws, self.FID)["stage"], "approval_invalid", label)

    def test_a_damaged_proposal_is_refused_and_the_next_scan_rebuilds_it(self):
        good = read_json(self.ws.proposals / (self.FID + ".json"))
        for label, damage in {"lost its keys": lambda p: write_json(p, {"finding_id": self.FID}),
                              "not json": lambda p: p.write_text("not json"), "an array": lambda p: p.write_text("[1, 2]")}.items():
            approve(self.ws, self.FID)
            damage(self.ws.proposals / (self.FID + ".json"))
            before = self.groups()
            result = result_for(apply(self.ws), self.FID)
            self.assertEqual(result["status"], "refused", label)
            self.assertIn("proposal file", result["problems"][0], label)
            self.assertEqual(self.groups(), before, label)
            core.build_board(self.ws, NOW)  # must not raise
            core.audit(self.ws, NOW)
            rebuilt = read_json(self.ws.proposals / (self.FID + ".json"))
            self.assertEqual(rebuilt["plan_hash"], good["plan_hash"], label)
        self.assertTrue(ledger.verify_chain(self.ws)[0])

    def test_the_status_field_of_a_proposal_is_not_trusted(self):
        """`status` is outside the plan hash. Whether a plan can run is decided by its actions, and a scan puts the field right."""
        edit(self.ws.proposals / "FND-AI001-svc-ai-sales-research.json", lambda p: p.update(status="executable"))
        approve(self.ws, "FND-AI001-svc-ai-sales-research")
        self.assertEqual(result_for(apply(self.ws), "FND-AI001-svc-ai-sales-research")["status"], "manual_only")
        edit(self.ws.proposals / (self.FID + ".json"), lambda p: p.update(status="manual_only"))
        core.audit(self.ws, NOW)
        self.assertEqual(read_json(self.ws.proposals / (self.FID + ".json"))["status"], "executable")

    def test_nothing_is_applied_while_the_ledger_is_broken(self):
        approve(self.ws, self.FID)
        with self.ws.ledger_path.open("a", encoding="utf-8") as handle:
            handle.write('{"seq": 99, "cut short\n')
        before = self.groups()
        result = result_for(apply(self.ws), self.FID)
        self.assertEqual(result["status"], "refused")
        self.assertIn("ledger does not verify", " ".join(result["problems"]))
        self.assertEqual(self.groups(), before)


class ReturningFindingTests(Base):
    """A finding that was fixed and later comes back is a new round: it needs its own decision and can be fixed again."""
    FID = "FND-AC001-dlevi"

    def groups(self):
        return {g["name"]: g["members"] for g in read_json(self.ws.company / "directory" / "groups.json")}

    def fix_then_bring_back(self):
        approve(self.ws, self.FID)
        self.assertEqual(result_for(apply(self.ws), self.FID)["status"], "applied_verified")
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g["members"].append("dlevi") for g in gs if g["name"] in ("GG-Finance-Payroll", "GG-Finance-Reports")])
        core.audit(self.ws, LATER)

    def test_the_used_approval_does_not_decide_the_new_round(self):
        self.fix_then_bring_back()
        row = board_row(self.ws, self.FID)
        self.assertEqual(row["stage"], "awaiting_approval")
        self.assertIn("has come back", row["stage_notes"][0])
        self.assertIsNone(row["approval"])
        self.assertEqual(row["spent_approval"]["approver"], "npeled")
        before = self.groups()
        self.assertEqual(result_for(apply(self.ws, now=LATER), self.FID)["status"], "awaiting_approval")
        self.assertEqual(self.groups(), before, "the old approval must not apply the change a second time")

    def test_a_new_approval_fixes_it_again(self):
        self.fix_then_bring_back()
        approve(self.ws, self.FID, when=LATER, comment="again")
        self.assertEqual(board_row(self.ws, self.FID)["stage"], "awaiting_approval")  # the board is rebuilt by the engine, not by the file
        core.build_board(self.ws, LATER)
        self.assertEqual(board_row(self.ws, self.FID)["stage"], "approved")
        result = result_for(apply(self.ws, now=LATER), self.FID)
        self.assertEqual(result["status"], "applied_verified", result)
        self.assertNotIn("dlevi", self.groups()["GG-Finance-Payroll"])
        self.assertNotIn(self.FID, self.findings())
        self.assertEqual(result_for(apply(self.ws, now=LATER), self.FID)["status"], "already_applied")
        self.assertTrue(ledger.verify_chain(self.ws)[0])
        checks = regression.run(self.ws, Snapshot(self.ws), LATER)
        self.assertTrue(checks["safety_ok"], checks["safety"])
        events = [e["event"] for e in ledger.read_all(self.ws) if e["subject"] == self.FID]
        self.assertEqual(events.count("approval.observed"), 2)
        self.assertEqual(events.count("change.applied"), 2)

    def test_an_earlier_failed_verification_does_not_stick_to_the_new_round(self):
        self.fix_then_bring_back()
        entries = ledger.read_all(self.ws)
        history = [e for e in entries if e["subject"] == self.FID]
        history.insert(3, dict(history[3], event="verification.failed"))  # as if round one had ended badly
        cycle = core._current_cycle(history)
        self.assertEqual(cycle[0]["event"], "finding.opened")
        self.assertNotIn("verification.failed", [e["event"] for e in cycle])

    def test_an_approval_for_a_finding_that_went_away_is_left_alone(self):
        """Someone fixed it by hand before the engine ran. The decision on file is not an error and is not reported on every run."""
        approve(self.ws, self.FID)
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g.update(members=[m for m in g["members"] if m != "dlevi"]) for g in gs
                         if g["name"] in ("GG-Finance-Payroll", "GG-Finance-Reports")])
        core.audit(self.ws, NOW)
        count = len(ledger.read_all(self.ws))
        self.assertEqual(result_for(apply(self.ws), self.FID)["status"], "closed")
        self.assertEqual(len(ledger.read_all(self.ws)), count)


# ------------------------------------------------------------------ integrity
class LedgerTests(Base):
    def lines(self):
        return self.ws.ledger_path.read_text().splitlines()

    def test_a_fresh_ledger_verifies(self):
        self.assertEqual(ledger.verify_chain(self.ws), (True, []))

    def test_editing_an_entry_is_detected_at_that_entry(self):
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["data"]["severity"] = "Low"
        lines[1] = json.dumps(entry, sort_keys=True)
        self.ws.ledger_path.write_text("\n".join(lines) + "\n")
        ok, problems = ledger.verify_chain(self.ws)
        self.assertFalse(ok)
        self.assertIn("Entry 2", problems[0])

    def test_deleting_an_entry_is_detected(self):
        lines = self.lines()
        del lines[2]
        self.ws.ledger_path.write_text("\n".join(lines) + "\n")
        ok, problems = ledger.verify_chain(self.ws)
        self.assertFalse(ok)
        self.assertIn("Entry 3", problems[0])

    def test_reordering_entries_is_detected(self):
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.ws.ledger_path.write_text("\n".join(lines) + "\n")
        self.assertFalse(ledger.verify_chain(self.ws)[0])

    def test_a_line_that_is_not_an_entry_is_reported_and_never_stops_the_engine(self):
        """A crash in the middle of a write, or an edit by hand, leaves a line that is not JSON or not an entry."""
        good = self.ws.ledger_path.read_text()
        count = len(good.splitlines())
        for label, extra in {"cut short": '{"seq": 99, "ts": "2026', "not an object": "42", "an entry with no hash": '{"seq": 16, "event": "x"}',
                             "pretends to be a placeholder": json.dumps({"seq": count + 1, "ts": "", "actor": "x", "event": "ledger.unreadable",
                                                                         "subject": "ledger", "data": {}, "prev_hash": "", "hash": ""})}.items():
            self.ws.ledger_path.write_text(good + extra + "\n")
            ok, problems = ledger.verify_chain(self.ws)
            self.assertFalse(ok, label)
            self.assertIn("Entry %d" % (count + 1), problems[0], label)
            self.assertIn("not a ledger entry", problems[0], label)
            board = core.build_board(self.ws, NOW)  # the dashboard data must still build, and say the chain is broken
            self.assertFalse(board["ledger"]["ok"], label)
            self.assertEqual(board["ledger"]["tail"][0]["event"], "ledger.unreadable", label)
            self.assertFalse(next(s for s in regression.run(self.ws, Snapshot(self.ws), NOW)["safety"] if s["id"] == "S2")["passed"], label)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli_main(["--root", str(self.ws.root), "verify-ledger"])
        self.assertEqual(code, 2)
        self.assertIn("LEDGER BROKEN", out.getvalue())

    def test_bytes_that_are_not_text_are_reported_too(self):
        with self.ws.ledger_path.open("ab") as handle:
            handle.write(b"\xff\xfe\x00garbage\n")
        ok, problems = ledger.verify_chain(self.ws)
        self.assertFalse(ok)
        self.assertIn("not a ledger entry", problems[0])

    def test_a_scan_entry_edited_by_hand_does_not_break_the_board(self):
        lines = self.lines()
        entry = json.loads(lines[-1])
        self.assertEqual(entry["event"], "scan.completed")
        entry["data"] = {"by_severity": "none", "findings": "many"}
        lines[-1] = json.dumps(entry, sort_keys=True)
        self.ws.ledger_path.write_text("\n".join(lines) + "\n")
        board = core.build_board(self.ws, NOW)
        self.assertEqual(board["posture_history"], [])
        self.assertFalse(board["ledger"]["ok"])

    def test_the_cli_reports_a_broken_chain_with_a_failing_exit_code(self):
        lines = self.lines()
        entry = json.loads(lines[0])
        entry["actor"] = "someone-else"
        lines[0] = json.dumps(entry, sort_keys=True)
        self.ws.ledger_path.write_text("\n".join(lines) + "\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli_main(["--root", str(self.ws.root), "verify-ledger"])
        self.assertEqual(code, 2)
        self.assertIn("LEDGER BROKEN", out.getvalue())


class RegressionTests(Base):
    def test_independent_checks_agree_with_the_engine_before_remediation(self):
        result = regression.run(self.ws, Snapshot(self.ws), NOW)
        self.assertEqual(regression.flat_posture(result), {
            "P1:dlevi:res-fin-payroll", "P2:tweiss:GG-Sales-Leads", "P2:tweiss:GG-Support-Automation",
            "P3:svc-ai-support-summarizer:res-cust-pii", "P4:svc-ai-support-summarizer", "P5:doc-comp-bands"})
        self.assertTrue(result["safety_ok"])

    def test_continuity_check_catches_a_change_that_breaks_a_real_user(self):
        edit(self.ws.company / "directory" / "groups.json",
             lambda gs: [g.update(members=[m for m in g["members"] if m != "dlevi"]) for g in gs if g["name"] == "GG-Engineering"])
        result = regression.run(self.ws, Snapshot(self.ws), NOW)
        s1 = next(s for s in result["safety"] if s["id"] == "S1")
        self.assertFalse(s1["passed"])
        self.assertIn("dlevi", s1["violations"][0])

    def test_a_change_with_no_matching_approval_is_caught(self):
        ledger.append(self.ws, NOW, "intruder", "change.applied", "FND-AC001-dlevi", {"plan_hash": "abc", "changes": []})
        result = regression.run(self.ws, Snapshot(self.ws), NOW)
        self.assertFalse(next(s for s in result["safety"] if s["id"] == "S3")["passed"])

    def test_one_approval_cannot_cover_two_changes(self):
        s3 = lambda: next(s for s in regression.run(self.ws, Snapshot(self.ws), NOW)["safety"] if s["id"] == "S3")
        ledger.append(self.ws, NOW, "human:npeled", "approval.observed", "FND-AC001-dlevi", {"plan_hash": "abc"})
        ledger.append(self.ws, NOW, "engine", "change.applied", "FND-AC001-dlevi", {"plan_hash": "abc", "changes": []})
        self.assertTrue(s3()["passed"])
        ledger.append(self.ws, NOW, "engine", "change.applied", "FND-AC001-dlevi", {"plan_hash": "abc", "changes": []})
        self.assertFalse(s3()["passed"])
        self.assertEqual(len(s3()["violations"]), 1)

    def test_a_resource_without_an_allowed_list_falls_back_to_its_owner(self):
        """A real export may leave `allowed_departments` out. The engine and the independent checks both read it as "the owner only"."""
        edit(self.ws.company / "resources" / "resources.json", lambda rs: [r.pop("allowed_departments") for r in rs if r["id"] == "res-fin-payroll"])
        core.audit(self.ws, NOW)
        self.assertIn("FND-AC001-dlevi", self.findings())
        self.assertIn("P1:dlevi:res-fin-payroll", regression.flat_posture(regression.run(self.ws, Snapshot(self.ws), NOW)))


class LockTests(Base):
    """Two engine runs at once could both write ledger entry N. Commands that write take a lock (security assessment, F7)."""

    def test_a_second_run_waits_and_then_says_why_it_gave_up(self):
        with lock.engine_lock(self.ws) as path:
            self.assertTrue(path.exists())
            with self.assertRaises(lock.Busy) as caught:
                with lock.engine_lock(self.ws, wait=0):
                    self.fail("two runs held the lock at once")
            self.assertIn("Another engine run", str(caught.exception))
        self.assertFalse(path.exists(), "the lock is released when the run ends")

    def test_the_lock_is_released_when_a_run_fails(self):
        with self.assertRaises(RuntimeError):
            with lock.engine_lock(self.ws):
                raise RuntimeError("boom")
        with lock.engine_lock(self.ws, wait=0):
            pass

    def test_a_lock_left_behind_by_a_dead_run_is_taken_over(self):
        path = self.ws.sentinel / lock.NAME
        path.write_text("not-a-pid\n")
        old = time.time() - lock.STALE_SECONDS - 5
        os.utime(str(path), (old, old))
        with lock.engine_lock(self.ws, wait=0):
            pass
        if os.name == "posix":
            gone = subprocess.Popen([sys.executable, "-c", "pass"])
            gone.wait()
            path.write_text("%d\n" % gone.pid)
            recent = time.time() - 5
            os.utime(str(path), (recent, recent))
            with lock.engine_lock(self.ws, wait=0):
                pass

    def test_a_live_lock_is_not_stolen(self):
        path = self.ws.sentinel / lock.NAME
        path.write_text("%d\n" % os.getpid())
        recent = time.time() - 5
        os.utime(str(path), (recent, recent))
        with self.assertRaises(lock.Busy):
            with lock.engine_lock(self.ws, wait=0):
                pass
        path.unlink()

    def test_the_cli_takes_the_lock_for_commands_that_write_and_not_for_ones_that_read(self):
        original = lock.WAIT_SECONDS
        lock.WAIT_SECONDS = 0
        self.addCleanup(setattr, lock, "WAIT_SECONDS", original)
        with lock.engine_lock(self.ws):
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                self.assertEqual(cli_main(["--root", str(self.ws.root), "audit"]), 1)
                self.assertEqual(cli_main(["--root", str(self.ws.root), "verify-ledger"]), 0)
                self.assertEqual(cli_main(["--root", str(self.ws.root), "show", "FND-AC001-dlevi"]), 0)
            self.assertIn("Another engine run is in progress", err.getvalue())

    def test_scans_started_at_the_same_moment_keep_the_ledger_intact(self):
        before = len(ledger.read_all(self.ws))
        runs = [subprocess.Popen([sys.executable, str(ENGINE / "sentinel.py"), "--root", str(self.ws.root), "audit"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for _ in range(6)]
        for run in runs:
            _, err = run.communicate(timeout=120)
            self.assertEqual(run.returncode, 0, err.decode("utf-8", "replace"))
        entries = ledger.read_all(self.ws)
        self.assertEqual(ledger.verify_chain(self.ws), (True, []))
        self.assertEqual(len(entries) - before, 6)
        self.assertEqual([e["seq"] for e in entries], list(range(1, len(entries) + 1)))


class ReportGuardTests(Base):
    def write(self, text, name="report.md"):
        path = self.ws.analysis / name
        path.write_text(text, encoding="utf-8")
        return path

    def cite(self, fid, n=2):
        return " ".join("[%s]" % e for e in self.findings()[fid]["evidence"][:n])

    def good(self, extra=""):
        return ("---\ntype: analysis\nfinding: FND-AC001-dlevi\ngenerated_by: identity-analyst\n---\n"
                "Dana still holds Finance access %s. Policy POL-AC-001 applies. %s\n" % (self.cite("FND-AC001-dlevi"), extra))

    def test_a_grounded_report_passes(self):
        self.assertEqual(reports.check_report(self.ws, self.write(self.good())), [])

    def test_invented_evidence_is_rejected(self):
        problems = reports.check_report(self.ws, self.write(self.good("Also see [EV-ffffff].")))
        self.assertTrue(any("EV-ffffff" in p and "invented" in p for p in problems))

    def test_evidence_from_an_unrelated_finding_is_rejected(self):
        other = self.findings()["FND-DP001-doc-comp-bands"]["evidence"][0]
        problems = reports.check_report(self.ws, self.write(self.good("Compare [%s]." % other)))
        self.assertTrue(any("unrelated finding" in p for p in problems))

    def test_related_findings_may_be_cited(self):
        text = ("---\ntype: investigation\nfinding: FND-AI002-svc-ai-support-summarizer\ngenerated_by: incident-investigator\n---\n"
                "Orphaned agent %s and its leaver owner %s.\n" % (self.cite("FND-AI002-svc-ai-support-summarizer"), self.cite("FND-AC003-tweiss")))
        self.assertEqual(reports.check_report(self.ws, self.write(text)), [])

    def test_made_up_findings_and_policies_are_rejected(self):
        problems = reports.check_report(self.ws, self.write(self.good("See FND-AC001-nobody and POL-XX-999.")))
        self.assertTrue(any("FND-AC001-nobody" in p for p in problems))
        self.assertTrue(any("POL-XX-999" in p for p in problems))

    def test_missing_front_matter_and_thin_citation_are_rejected(self):
        self.assertTrue(reports.check_report(self.ws, self.write("Just prose with no front matter.")))
        thin = "---\ntype: analysis\nfinding: FND-AC001-dlevi\ngenerated_by: x\n---\nOne cite %s.\n" % self.cite("FND-AC001-dlevi", 1)
        self.assertTrue(any("at least 2" in p for p in reports.check_report(self.ws, self.write(thin, "thin.md"))))

    def test_old_reports_still_pass_after_the_finding_is_fixed(self):
        path = self.write(self.good())
        approve(self.ws, "FND-AC001-dlevi")
        apply(self.ws)
        self.assertNotIn("FND-AC001-dlevi", self.findings())
        self.assertEqual(reports.check_report(self.ws, path), [])

    def test_a_report_that_is_not_text_fails_the_check_and_does_not_stop_the_board(self):
        path = self.ws.analysis / "FND-AC001-dlevi.md"
        path.write_bytes(self.good().encode("utf-8") + b"\xff\xfe")
        self.assertTrue(any("not valid UTF-8" in p for p in reports.check_report(self.ws, path)))
        core.build_board(self.ws, NOW)
        self.assertFalse(board_row(self.ws, "FND-AC001-dlevi")["analysis_check"]["ok"])

    def test_a_very_long_report_is_shortened_for_the_dashboard_and_says_so(self):
        path = self.ws.analysis / "FND-AC001-dlevi.md"
        path.write_text(self.good("word " * 4000), encoding="utf-8")
        core.build_board(self.ws, NOW)
        row = board_row(self.ws, "FND-AC001-dlevi")
        self.assertTrue(row["analysis_check"]["ok"])
        self.assertLess(len(row["analysis"]), core.REPORT_CHARS + 200)
        self.assertIn("The full report is in sentinel/analysis/FND-AC001-dlevi.md", row["analysis"])

    def test_every_shipped_reference_report_passes_the_guard(self):
        """The sample reports are hand-written. This stops them rotting when the synthetic data changes."""
        shipped = sorted((REPO / "examples" / "reference-reports").glob("*.md"))
        self.assertGreaterEqual(len(shipped), 4)
        for src in shipped:
            dest = (self.ws.incidents if src.name.startswith("INC-") else self.ws.analysis) / src.name
            shutil.copyfile(str(src), str(dest))
            self.assertEqual(reports.check_report(self.ws, dest), [], src.name)
            self.assertTrue(src.read_text(encoding="utf-8").startswith("---"), src.name)
            self.assertNotIn("—", src.read_text(encoding="utf-8"), "%s contains an em dash" % src.name)

    # ---- incident notes: same rules as finding reports, plus "only evidence from inside the incident"
    def incident(self):
        incidents = read_json(self.ws.state / "incidents.json")
        self.assertEqual(len(incidents), 1)
        return incidents[0]

    def incident_cites(self, n=2):
        inc = self.incident()
        return " ".join("[%s]" % self.findings()[fid]["evidence"][0] for fid in inc["findings"][:n])

    def incident_note(self, incident_id=None, cites=None, front=True):
        iid = incident_id or self.incident()["id"]
        cites = self.incident_cites() if cites is None else cites
        head = "---\ntype: incident\n%sgenerated_by: incident-investigator\n---\n" % ("incident: %s\n" % iid if front else "")
        path = self.ws.incidents / "note.md"
        path.write_text("%sThe leaver, the orphaned agent and its data access are one story %s.\n" % (head, cites), encoding="utf-8")
        return path

    def test_a_grounded_incident_note_passes(self):
        self.assertEqual(reports.check_report(self.ws, self.incident_note()), [])

    def test_incident_note_must_name_a_real_incident(self):
        problems = reports.check_report(self.ws, self.incident_note(front=False))
        self.assertTrue(any("must name its incident" in p for p in problems))
        problems = reports.check_report(self.ws, self.incident_note(incident_id="INC-000000"))
        self.assertTrue(any("INC-000000" in p and "does not exist" in p for p in problems))

    def test_incident_note_cannot_cite_evidence_from_outside_the_incident(self):
        outsider = self.findings()["FND-AC001-dlevi"]["evidence"][0]
        problems = reports.check_report(self.ws, self.incident_note(cites=self.incident_cites() + " [%s]" % outsider))
        self.assertTrue(any(outsider in p and "not part of incident" in p for p in problems))

    def test_incident_note_needs_real_citations(self):
        problems = reports.check_report(self.ws, self.incident_note(cites=self.incident_cites(1)))
        self.assertTrue(any("at least 2" in p for p in problems))
        problems = reports.check_report(self.ws, self.incident_note(cites=self.incident_cites() + " [EV-ffffff]"))
        self.assertTrue(any("EV-ffffff" in p and "invented" in p for p in problems))

    def test_incident_note_stays_valid_after_the_incident_is_resolved(self):
        path = self.incident_note()
        for fid in self.incident()["findings"]:
            approve(self.ws, fid)
        apply(self.ws)
        self.assertEqual(read_json(self.ws.state / "incidents.json"), [])
        self.assertEqual(reports.check_report(self.ws, path), [])


# ----------------------------------------------------------------------- CLI
class CliTests(Base):
    def run_cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli_main(["--root", str(self.ws.root), "--now", iso(NOW)] + list(args))
        return code, out.getvalue()

    def test_commands_run_and_print_useful_output(self):
        code, out = self.run_cli("audit")
        self.assertEqual(code, 0)
        self.assertIn("FND-AC001-dlevi", out)
        self.assertIn("Checked and cleared on purpose", out)
        code, out = self.run_cli("show", "FND-AC001-dlevi")
        self.assertEqual(code, 0)
        self.assertIn("Eligible approvers: Noa Peled", out)
        code, out = self.run_cli("timeline", "FND-AC001-dlevi")
        self.assertIn("2026-09-14", out)
        self.assertEqual(self.run_cli("regression")[0], 0)
        self.assertEqual(self.run_cli("verify-ledger")[0], 0)
        self.assertEqual(self.run_cli("report")[0], 0)
        self.assertEqual(self.run_cli("show", "FND-NOPE")[0], 1)

    def test_options_work_on_either_side_of_the_subcommand(self):
        """The agents' instructions say `show <finding-id> --json`. A person may say `--json show <id>`."""
        self.run_cli("audit")
        for args in (("show", "FND-AC001-dlevi", "--json"), ("--json", "show", "FND-AC001-dlevi")):
            code, out = self.run_cli(*args)
            self.assertEqual(code, 0, args)
            row = json.loads(out)
            self.assertEqual(row["id"], "FND-AC001-dlevi")
            self.assertIn("analysis_check", row)
        parser = build_parser()
        self.assertFalse(parser.parse_args(["show", "FND-X"]).json)
        self.assertEqual(parser.parse_args(["show", "FND-X"]).actor, "engine")
        self.assertEqual(parser.parse_args(["--actor", "a1", "show", "FND-X"]).actor, "a1")
        self.assertEqual(parser.parse_args(["show", "FND-X", "--actor", "a2"]).actor, "a2")
        self.assertEqual(parser.parse_args(["audit", "--now", "2026-11-06T00:00:00Z"]).now, "2026-11-06T00:00:00Z")
        self.assertEqual(parser.parse_args(["--now", "2026-11-06T00:00:00Z", "audit"]).now, "2026-11-06T00:00:00Z")

    def test_check_report_exit_codes(self):
        bad = self.ws.analysis / "bad.md"
        bad.write_text("no front matter")
        self.assertEqual(self.run_cli("check-report", str(bad))[0], 1)

    def test_check_report_accepts_folders_so_instructions_need_no_shell_globs(self):
        """zsh on a Mac refuses to run a command whose glob matches nothing, so the agents are told to pass folders."""
        self.run_cli("audit")
        empty = self.ws.incidents  # exists and holds no report yet
        code, out = self.run_cli("check-report", str(empty))
        self.assertEqual((code, out.strip()), (0, ""), "an empty folder is fine")
        good = self.ws.analysis / "FND-AC001-dlevi.md"
        good.write_text((Path(__file__).resolve().parents[2] / "examples" / "reference-reports" / "FND-AC001-dlevi.md").read_text(encoding="utf-8"))
        code, out = self.run_cli("check-report", str(self.ws.analysis), str(empty))
        self.assertEqual(code, 0)
        self.assertIn("OK", out)
        self.assertIn("FND-AC001-dlevi.md", out)
        (self.ws.analysis / "bad.md").write_text("no front matter")
        code, out = self.run_cli("check-report", str(self.ws.analysis))
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)
        code, out = self.run_cli("check-report", str(self.ws.analysis / "does-not-exist.md"))
        self.assertEqual(code, 1)
        self.assertIn("No such file or folder", out)

    def run_quietly(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--root", str(self.ws.root), "--now", iso(NOW)] + list(args))
        return code, out.getvalue(), err.getvalue()

    def test_a_missing_or_unreadable_file_gives_a_plain_message_not_a_traceback(self):
        fresh = make_workspace(audit=False)
        self.addCleanup(shutil.rmtree, str(fresh.root), True)
        for command in (["show", "FND-AC001-dlevi"], ["report"]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli_main(["--root", str(fresh.root)] + command)
            self.assertEqual(code, 1, command)
            self.assertIn("Missing file", err.getvalue(), command)
            self.assertIn("board.json", err.getvalue(), command)
        (self.ws.config / "approvers.json").write_text("{ this is not json")
        for command in (["audit"], ["apply"], ["board"]):
            code, _, err = self.run_quietly(*command)
            self.assertEqual(code, 1, command)
            self.assertIn("Unreadable file", err, command)
            self.assertIn("approvers.json", err, command)
        empty = Path(tempfile.mkdtemp(prefix="sentinel-empty-"))
        self.addCleanup(shutil.rmtree, str(empty), True)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(["--root", str(empty), "audit"])
        self.assertEqual(code, 1)
        self.assertIn("Missing file", err.getvalue())

    def test_a_run_with_nothing_to_apply_says_so_in_one_line(self):
        code, out, _ = self.run_quietly("apply")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "Nothing to apply: 6 waiting for a decision, 1 need a person.")
        approve(self.ws, "FND-AC001-dlevi")
        code, out, _ = self.run_quietly("apply")
        self.assertIn("APPLIED VERIFIED", out)
        self.assertNotIn("Nothing to apply", out)
        code, out, _ = self.run_quietly("apply")
        self.assertEqual(out.strip(), "Nothing to apply: 5 waiting for a decision, 1 need a person, 1 already applied.")

    def test_scripted_demo_runs_end_to_end(self):
        code, out = self.run_cli("demo")
        self.assertEqual(code, 0)
        self.assertIn("APPLIED VERIFIED", out)
        self.assertIn("Ledger OK", out)


if __name__ == "__main__":
    unittest.main()
