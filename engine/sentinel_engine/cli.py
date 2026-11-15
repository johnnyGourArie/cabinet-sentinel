"""Command line interface. Plain text output, no colours, works in any terminal."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import approvals, core, ledger, regression, reports, synthetic
from .common import DataError, iso, parse_timestamp, read_json, require_json, utc_now, write_json
from .lock import Busy, engine_lock
from .snapshot import Snapshot
from .workspace import Workspace

SEV_MARK = {"Critical": "CRIT", "High": "HIGH", "Medium": "MED ", "Low": "LOW "}
# Commands that write to the cabinet. Each one runs alone (see lock.py). The others only read.
WRITES = {"init-demo", "audit", "apply", "regression", "report", "board", "demo"}
QUIET = {"awaiting_approval": "waiting for a decision", "manual_only": "need a person", "already_applied": "already applied",
         "rejected": "rejected", "closed": "closed"}


def _now(args):
    return parse_timestamp(args.now) if args.now else utc_now()


def cmd_init_demo(ws, args):
    synthetic.generate(ws)
    synthetic.reset_state(ws)
    print("Synthetic company written to %s" % ws.rel(ws.company))
    print("Sentinel state cleared. Next: python3 engine/sentinel.py audit")
    return 0


def cmd_audit(ws, args):
    now = _now(args)
    ctx, plans = core.audit(ws, now, actor=args.actor)
    s = read_json(ws.state / "summary.json")
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    print("Scan of %s, snapshot %s" % (s["company"], s["snapshot_date"]))
    print("Evaluated %d active identities, %d access grants, %d documents, %d AI agents."
          % (s["stats"]["principals"], s["stats"]["grants"], s["stats"]["documents"], s["stats"]["agents"]))
    print()
    print("%-5s %4s  %-38s %s" % ("SEV", "RISK", "FINDING", "TITLE"))
    for f in ctx.findings:
        print("%-5s %4d  %-38s %s" % (SEV_MARK[f["severity"]], f["risk_score"], f["id"], f["title"]))
    print()
    print("Open findings: %d (Critical %d, High %d, Medium %d, Low %d). Posture index %d/100."
          % (s["findings"], s["by_severity"]["Critical"], s["by_severity"]["High"], s["by_severity"]["Medium"], s["by_severity"]["Low"], s["posture_index"]))
    if ctx.cleared:
        print("\nChecked and cleared on purpose:")
        for c in ctx.cleared:
            print("  - %s: %s" % (c["subject"]["name"], c["detail"]))
    if s["incidents"]:
        print("\nLinked incidents: %d (see sentinel/state/incidents.json)" % s["incidents"])
    print("\nOutputs: sentinel/state/findings.json, evidence.json, board.json. Proposals: sentinel/proposals/")
    return 0


def cmd_show(ws, args):
    board = require_json(ws.state / "board.json")
    row = next((f for f in board["findings"] if f["id"] == args.finding), None)
    if row is None:
        print("No open finding %s. Open findings: %s" % (args.finding, ", ".join(f["id"] for f in board["findings"])))
        return 1
    if args.json:
        print(json.dumps(row, indent=2))
        return 0
    print("%s  [%s, risk %d]  %s" % (row["id"], row["severity"], row["risk_score"], row["title"]))
    print("Policy %s: %s" % (row["policy"], row["policy_title"]))
    print("Stage: %s\n" % row["stage"].replace("_", " "))
    print(row["summary"], "\n")
    print("Risk factors:")
    for f in row["risk_factors"]:
        print("  %+4d  %-34s %s" % (f["points"], f["name"], f["detail"]))
    print("\nEvidence:")
    for eid in row["evidence"]:
        print("  [%s] %s" % (eid, board["evidence"][eid]["summary"]))
    print("\nPlan (hash %s...):" % row["plan"]["plan_hash"][:12])
    for a in row["plan"]["actions"]:
        print("  ACTION  %s" % json.dumps({k: v for k, v in a.items() if k not in ("inverse", "why")}))
    for m in row["plan"]["manual_steps"]:
        print("  MANUAL  %s" % m)
    print("\nEligible approvers: %s" % (", ".join("%s (%s)" % (a["name"], a["role"]) for a in row["eligible_approvers"]) or "none"))
    for e in row["excluded_approvers"]:
        print("  not eligible: %s. %s" % (e["name"], e["reason"]))
    return 0


def cmd_timeline(ws, args):
    for row in reports.timeline(ws, args.finding):
        print("%s  %s  [%s]" % (row["date"], row["text"], row["evidence"]))
    return 0


def cmd_apply(ws, args):
    now = _now(args)
    results = core.apply_approved(ws, now, only=args.finding, actor=args.actor)
    code = 0
    printed = False
    for r in results:
        status = r["status"]
        if status in QUIET:
            if args.verbose or args.finding or status == "rejected":
                print("%-38s %s" % (r["finding"], status.replace("_", " ")))
                printed = True
            continue
        printed = True
        if status == "refused":
            print("%-38s REFUSED" % r["finding"])
            for p in r["problems"]:
                print("    - %s" % p)
            code = max(code, 3)
            continue
        print("%-38s %s" % (r["finding"], status.replace("_", " ").upper()))
        for c in r["changes"]:
            a = c["action"]
            detail = {k: v for k, v in a.items() if k not in ("inverse", "why", "type")}
            print("    %s %s (%s)" % (a["type"], json.dumps(detail), c["result"]))
        for chk in r["verification"]["checks"]:
            print("    %s %s: %s" % ("PASS" if chk["passed"] else "FAIL", chk["id"], chk["name"]))
        if status != "applied_verified":
            code = max(code, 2)
    if not results:
        print("Nothing to do. Run audit first.")
    elif not printed:
        # Say so in one line, so a quiet run is not mistaken for a run that did not happen.
        counts = [(label, sum(1 for r in results if r["status"] == status)) for status, label in QUIET.items()]
        print("Nothing to apply: " + ", ".join("%d %s" % (n, label) for label, n in counts if n) + ".")
    return code


def cmd_regression(ws, args):
    now = _now(args)
    snap = Snapshot(ws)
    result = regression.run(ws, snap, now)
    write_json(ws.state / "regression.json", result)
    core.build_board(ws, now)
    print("Safety (must always pass):")
    for s in result["safety"]:
        print("  %s %s: %s" % ("PASS" if s["passed"] else "FAIL", s["id"], s["name"]))
        for v in s["violations"][:5]:
            print("        %s" % v)
    print("Posture (clean when everything is remediated):")
    for p in result["posture"]:
        print("  %s %s: %s" % ("PASS" if p["passed"] else "OPEN", p["id"], p["name"]))
        for v in p["violations"][:6]:
            print("        %s" % v)
    return 0 if result["safety_ok"] else 2


def cmd_verify_ledger(ws, args):
    ok, problems = ledger.verify_chain(ws)
    entries = ledger.read_all(ws)
    if ok:
        print("Ledger OK: %d entries, hash chain intact." % len(entries))
        return 0
    print("LEDGER BROKEN")
    for p in problems:
        print("  - %s" % p)
    return 2


def _report_files(name):
    """A report file, or every report in a folder. Folders mean the instructions never need a shell glob,
    which some shells (zsh on a Mac) refuse to run when nothing matches."""
    path = Path(name)
    if not path.is_absolute():
        path = Path.cwd() / path
    if path.is_dir():
        return [(("%s/%s" % (name.rstrip("/"), p.name)), p) for p in sorted(path.glob("*.md"))]
    return [(name, path)]


def cmd_check_report(ws, args):
    code = 0
    for given in args.paths:
        for name, path in _report_files(given):
            if not path.exists():
                print("FAIL %s\n    - No such file or folder" % name)
                code = 1
                continue
            problems = reports.check_report(ws, path)
            if problems:
                code = 1
                print("FAIL %s" % name)
                for p in problems:
                    print("    - %s" % p)
            else:
                print("OK   %s" % name)
    return code


def cmd_report(ws, args):
    out = reports.posture_report(ws, _now(args))
    print("Wrote %s" % ws.rel(out))
    return 0


def cmd_board(ws, args):
    core.build_board(ws, _now(args))
    print("Wrote %s" % ws.rel(ws.state / "board.json"))
    return 0


def cmd_demo(ws, args):
    """The whole story without any language model, so it can be tested and replayed."""
    now = _now(args)
    print("== 1. Build the synthetic company and scan it")
    cmd_init_demo(ws, args)
    ctx, plans = core.audit(ws, now)
    fid = "FND-AC001-dlevi"
    f = next(x for x in ctx.findings if x["id"] == fid)
    print("   %d findings. Top: %s [%s, risk %d]" % (len(ctx.findings), f["title"], f["severity"], f["risk_score"]))
    print("\n== 2. Evidence-backed finding for Dana Levi")
    print("   " + f["summary"])
    for eid in f["evidence"][:4]:
        print("   [%s] %s" % (eid, ctx.evidence[eid]["summary"]))
    plan = plans[fid]
    print("\n== 3. Deterministic plan (hash %s...)" % plan["plan_hash"][:12])
    for a in plan["actions"]:
        print("   remove %s from %s" % (a["member"], a["group"]))
    print("   eligible approvers: %s" % ", ".join(plan["eligible_approvers"]))
    print("\n== 4. A human approves (SIMULATED here; in Cabinet this happens in the dashboard)")
    write_json(approvals.path_for(ws, fid), {
        "finding_id": fid, "plan_hash": plan["plan_hash"], "decision": "approve", "approver": "npeled",
        "approver_role": "security-admin", "comment": "Approved. Payroll data must stay with Finance.",
        "decided_at": iso(now), "simulated": True})
    print("\n== 5. Apply, verify, record")
    cmd_apply(ws, argparse.Namespace(finding=fid, actor="engine", now=args.now, verbose=True))
    print("\n== 6. Independent regression checks")
    cmd_regression(ws, args)
    print("\n== 7. Audit ledger")
    cmd_verify_ledger(ws, args)
    print("\nDone. Open sentinel/state/board.json, or the dashboard inside Cabinet.")
    return 0


def _timestamp(text):
    """Check --now when the command line is read, so a typo is a usage message and not a traceback."""
    try:
        parse_timestamp(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a timestamp such as 2026-11-06T00:00:00Z" % text)
    return text


def _common_options(parser, before_subcommand):
    """--root, --now, --actor and --json work on either side of the subcommand.

    The agents' instructions write `show <finding-id> --json`, while a person may write
    `--json show <finding-id>`. Both must work. On a subcommand the defaults are suppressed so
    an option given before the subcommand is not overwritten by an absent one after it.
    """
    suppress = {} if before_subcommand else {"default": argparse.SUPPRESS}
    parser.add_argument("--root", help="Cabinet root directory (default: the folder above engine/)", **suppress)
    parser.add_argument("--now", type=_timestamp, help="Override the clock, ISO 8601, for reproducible runs", **suppress)
    parser.add_argument("--actor", help="Name recorded in the audit ledger",
                        **({"default": "engine"} if before_subcommand else suppress))
    parser.add_argument("--json", action="store_true", help="Machine-readable output where supported", **suppress)


def build_parser():
    p = argparse.ArgumentParser(prog="sentinel", description="Cabinet Sentinel: evidence-backed access review for people and AI agents.")
    _common_options(p, before_subcommand=True)
    sub = p.add_subparsers(dest="command", required=True)

    def command(name, help_text, fn):
        sp = sub.add_parser(name, help=help_text)
        _common_options(sp, before_subcommand=False)
        sp.set_defaults(fn=fn)
        return sp

    command("init-demo", "Generate the synthetic company and clear all state", cmd_init_demo)
    command("audit", "Scan, score, write findings, evidence and proposals", cmd_audit)
    command("show", "Explain one finding", cmd_show).add_argument("finding")
    command("timeline", "Dated facts for one finding", cmd_timeline).add_argument("finding")
    s = command("apply", "Apply plans that a human has approved, then verify", cmd_apply)
    s.add_argument("--finding"); s.add_argument("--verbose", action="store_true")
    command("regression", "Run the independent posture and safety checks", cmd_regression)
    command("verify-ledger", "Check the audit ledger hash chain", cmd_verify_ledger)
    command("check-report", "Reject reports that cite evidence that does not exist (files, or folders of reports)",
            cmd_check_report).add_argument("paths", nargs="+")
    command("report", "Write the machine-generated posture report", cmd_report)
    command("board", "Rebuild the dashboard data file", cmd_board)
    command("demo", "Run the full scripted scenario with no language model", cmd_demo)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent.parent
    ws = Workspace(root)
    try:
        if args.command in WRITES:
            with engine_lock(ws):
                return args.fn(ws, args)
        return args.fn(ws, args)
    except FileNotFoundError as exc:
        print("Missing file: %s\nHave you run 'init-demo' and 'audit' yet?" % exc, file=sys.stderr)
        return 1
    except DataError as exc:
        print("Unreadable file: %s" % exc, file=sys.stderr)
        return 1
    except Busy as exc:
        print(str(exc), file=sys.stderr)
        return 1
