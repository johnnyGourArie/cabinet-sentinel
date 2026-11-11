"""Synthetic company: "Northstar Logistics".

Everything here is invented. It exists so the engine can be demonstrated and
tested without touching any real directory. The data is shaped like an Active
Directory export (AGDLP groups, ACLs on shares) and contains a small number of
deliberate problems plus several deliberate non-problems, so the tests can
check both what Sentinel finds and what it correctly leaves alone.

Planted problems (the "truth set" the tests assert against):
  1. dlevi    moved Finance -> Engineering 53 days ago, still in two Finance groups,
              and used the access afterwards (including a payroll download).
  2. tweiss   disabled leaver, still in two groups, and owner of an AI agent.
  3. ybar     had an exception for HR reviews that expired, still has the access.
  4. svc-ai-support-summarizer   orphaned AI agent (owner is the leaver) that can
              read Restricted customer data it should not reach.
  5. svc-ai-sales-research       AI agent whose 90-day review is overdue.
  6. doc-comp-bands   salary data sitting in the all-staff share, labelled Internal.

Planted non-problems (must NOT produce findings):
  - ohaddad  moved 3 days ago: inside the 7-day grace period.
  - rkatz    keeps Finance reports under an active, approved exception.
  - svc-ai-invoice-triage   compliant AI agent with read-only Confidential access.
  - Public and Internal documents with no sensitive content.
"""
from __future__ import annotations

import datetime as dt
import random
import shutil

from .common import write_json

SNAPSHOT_DATE = "2026-11-06"
COMPANY = "Northstar Logistics"


def _user(uid, name, dept, title, manager, **extra):
    record = {
        "id": uid, "name": name, "email": "%s@northstar.example" % uid,
        "department": dept, "title": title, "manager": manager, "status": "active",
        "last_logon": "2026-11-05",
    }
    record.update(extra)
    return record


def users():
    return [
        _user("ebenari", "Eli Ben-Ari", "Executive", "CEO", None),
        _user("rtal", "Ron Tal", "Finance", "CFO", "ebenari"),
        _user("mgreen", "Maya Green", "Finance", "Payroll Manager", "rtal"),
        _user("nbarak", "Noam Barak", "Finance", "Senior Accountant", "rtal"),
        _user("sdayan", "Shira Dayan", "Finance", "AP Specialist", "rtal"),
        _user("ocohen", "Omer Cohen", "Finance", "Financial Analyst", "rtal"),
        _user("hshani", "Hadas Shani", "HR", "HR Director", "ebenari"),
        _user("ykatz", "Yael Katz", "HR", "HR Business Partner", "hshani"),
        _user("akedem", "Amir Kedem", "HR", "Recruiter", "hshani"),
        _user("imizrahi", "Idan Mizrahi", "Engineering", "VP Engineering", "ebenari"),
        _user("dlevi", "Dana Levi", "Engineering", "Platform Engineer", "imizrahi",
              prev_department="Finance", department_changed="2026-09-14"),
        _user("rkatz", "Rina Katz", "Engineering", "Data Engineer", "imizrahi",
              prev_department="Finance", department_changed="2026-09-28"),
        _user("tshapira", "Tal Shapira", "Engineering", "Backend Engineer", "imizrahi"),
        _user("nlevy", "Nir Levy", "Engineering", "Site Reliability Engineer", "imizrahi"),
        _user("gavni", "Gal Avni", "Engineering", "Frontend Engineer", "imizrahi"),
        _user("rgolan", "Roni Golan", "Sales", "VP Sales", "ebenari"),
        _user("kperez", "Karen Perez", "Sales", "Sales Operations", "rgolan"),
        _user("eazulay", "Eden Azulay", "Sales", "Account Executive", "rgolan"),
        _user("lorr", "Lena Orr", "Support", "Head of Support", "ebenari"),
        _user("ohaddad", "Omar Haddad", "Support", "Support Specialist", "lorr",
              prev_department="Sales", department_changed="2026-11-03"),
        _user("ybar", "Yossi Bar", "Support", "Support Engineer (Tier 2)", "lorr"),
        _user("dsegal", "Dror Segal", "Support", "Support Engineer (Tier 2)", "lorr"),
        _user("mfarah", "Mona Farah", "Support", "Support Specialist (Tier 1)", "lorr"),
        _user("tweiss", "Tom Weiss", "Support", "Support Automation Lead", "lorr",
              status="disabled", disabled_date="2026-08-20", last_logon="2026-08-19"),
        _user("ahalevi", "Avi Halevi", "Marketing", "Marketing Lead", "ebenari"),
        _user("lmeir", "Liat Meir", "Marketing", "Content Marketer", "ahalevi"),
        _user("npeled", "Noa Peled", "Security", "CISO", "ebenari"),
        _user("sbenzvi", "Sagi Ben-Zvi", "Security", "Security Engineer", "npeled"),
        _user("gamar", "Gil Amar", "IT", "IT Administrator", "npeled"),
    ]


def _group(name, scope, members, department=None, description=""):
    return {"name": name, "scope": scope, "members": members,
            "department": department, "description": description}


def groups(user_list):
    active = [u["id"] for u in user_list if u["status"] == "active"]
    all_staff = active + ["tweiss"]  # a leaver left in the baseline group, which policy ignores
    G, D = "global", "domain_local"
    return [
        _group("GG-All-Staff", G, all_staff, None, "Baseline group for every employee"),
        _group("GG-Finance", G, ["rtal", "mgreen", "nbarak", "sdayan", "ocohen"], "Finance"),
        _group("GG-Finance-Payroll", G, ["mgreen", "rtal", "dlevi"], "Finance", "Payroll team"),
        _group("GG-Finance-Reports", G, ["rtal", "nbarak", "ocohen", "dlevi", "rkatz"], "Finance", "Board and management reports"),
        _group("GG-Finance-AP", G, ["sdayan", "nbarak", "svc-ai-invoice-triage"], "Finance", "Accounts payable"),
        _group("GG-Exec-Office", G, ["ebenari"], "Executive"),
        _group("GG-HR", G, ["hshani", "ykatz", "akedem"], "HR"),
        _group("GG-HR-Leads", G, ["hshani", "ykatz"], "HR"),
        _group("GG-Engineering", G, ["imizrahi", "dlevi", "rkatz", "tshapira", "nlevy", "gavni"], "Engineering"),
        _group("GG-Sales", G, ["rgolan", "kperez", "eazulay"], "Sales"),
        _group("GG-Sales-Leads", G, ["rgolan", "kperez", "ohaddad", "tweiss"], "Sales"),
        _group("GG-Support", G, ["lorr", "ohaddad", "ybar", "dsegal", "mfarah"], "Support"),
        _group("GG-Support-Tier2", G, ["lorr", "ybar", "dsegal"], "Support"),
        _group("GG-Support-Automation", G, ["tweiss", "lorr", "svc-ai-support-summarizer"], "Support"),
        _group("GG-Marketing", G, ["ahalevi", "lmeir"], "Marketing"),
        _group("GG-Security-Team", G, ["npeled", "sbenzvi"], "Security"),
        _group("GG-IT", G, ["gamar"], "IT"),
        _group("DL-Fin-Payroll-RW", D, ["GG-Finance-Payroll"]),
        _group("DL-Fin-Reports-RO", D, ["GG-Finance-Reports", "GG-Exec-Office"]),
        _group("DL-Fin-Invoices-RO", D, ["GG-Finance-AP"]),
        _group("DL-HR-General-RW", D, ["GG-HR"]),
        _group("DL-HR-Reviews-RO", D, ["GG-HR-Leads", "ybar"], None, "ybar added directly under EXC-003"),
        _group("DL-HR-Comp-RW", D, ["GG-HR-Leads"]),
        _group("DL-Eng-Wiki-RW", D, ["GG-Engineering"]),
        _group("DL-Sales-Pipeline-RO", D, ["GG-Sales-Leads", "svc-ai-sales-research"]),
        _group("DL-Support-KB-RW", D, ["GG-Support", "GG-Support-Automation"]),
        _group("DL-Cust-PII-RO", D, ["GG-Support-Tier2", "svc-ai-support-summarizer"], None, "Customer data, read only"),
        _group("DL-Sec-Logs-RW", D, ["GG-Security-Team"]),
        _group("DL-Mkt-Assets-RW", D, ["GG-Marketing"]),
        _group("DL-Web-Public-RW", D, ["GG-Marketing"]),
    ]


def agents():
    return [
        {"id": "svc-ai-invoice-triage", "name": "Invoice Triage Agent", "platform": "Cabinet",
         "owner": "sdayan", "purpose": "Classify and route supplier invoices", "status": "active",
         "created": "2026-04-10", "last_review": "2026-09-15", "last_permission_change": "2026-04-10"},
        {"id": "svc-ai-support-summarizer", "name": "Support Summarizer Agent", "platform": "Cabinet",
         "owner": "tweiss", "purpose": "Summarise support tickets every night", "status": "active",
         "created": "2026-03-02", "last_review": "2026-05-20", "last_permission_change": "2026-07-02"},
        {"id": "svc-ai-sales-research", "name": "Sales Research Agent", "platform": "Cabinet",
         "owner": "rgolan", "purpose": "Prospect research from public sources", "status": "active",
         "created": "2026-02-18", "last_review": "2026-06-30", "last_permission_change": "2026-02-18"},
    ]


def exceptions():
    return [
        {"id": "EXC-007", "principal": "rkatz", "policies": ["POL-AC-001"], "scope": {"group": "GG-Finance-Reports"},
         "approved_by": "rtal", "approved_on": "2026-09-28", "expires": "2027-01-31",
         "reason": "FP&A data pipeline handover to Engineering"},
        {"id": "EXC-003", "principal": "ybar", "policies": ["POL-AC-002"], "scope": {"group": "DL-HR-Reviews-RO"},
         "approved_by": "hshani", "approved_on": "2026-06-30", "expires": "2026-09-30",
         "reason": "Support escalation audit, three months"},
    ]


def _res(rid, name, path, dept, owner, cls, allowed, acl):
    return {"id": rid, "name": name, "path": path, "owner_department": dept, "data_owner": owner,
            "classification": cls, "allowed_departments": allowed,
            "acl": [{"principal": p, "permission": perm} for p, perm in acl]}


def resources():
    return [
        _res("res-fin-payroll", "Finance Payroll", r"\\fs01\Finance\Payroll", "Finance", "rtal", "Restricted", ["Finance"],
             [("DL-Fin-Payroll-RW", "Modify")]),
        _res("res-fin-reports", "Finance Board Reports", r"\\fs01\Finance\Board-Reports", "Finance", "rtal", "Confidential",
             ["Finance", "Executive"], [("DL-Fin-Reports-RO", "Read")]),
        _res("res-fin-invoices", "Finance Invoices", r"\\fs01\Finance\Invoices", "Finance", "rtal", "Confidential", ["Finance"],
             [("DL-Fin-Invoices-RO", "Read")]),
        _res("res-hr-general", "HR General", r"\\fs01\HR\General", "HR", "hshani", "Internal", ["HR"],
             [("DL-HR-General-RW", "Modify"), ("GG-All-Staff", "Read")]),
        _res("res-hr-reviews", "HR Performance Reviews", r"\\fs01\HR\Performance-Reviews", "HR", "hshani", "Confidential", ["HR"],
             [("DL-HR-Reviews-RO", "Read")]),
        _res("res-hr-comp", "HR Compensation", r"\\fs01\HR\Compensation", "HR", "hshani", "Confidential", ["HR"],
             [("DL-HR-Comp-RW", "Modify")]),
        _res("res-eng-wiki", "Engineering Wiki", r"\\fs01\Engineering\Wiki", "Engineering", "imizrahi", "Internal", ["Engineering"],
             [("DL-Eng-Wiki-RW", "Modify"), ("GG-All-Staff", "Read")]),
        _res("res-sales-pipeline", "Sales Pipeline", r"\\fs01\Sales\Pipeline", "Sales", "rgolan", "Confidential", ["Sales"],
             [("DL-Sales-Pipeline-RO", "Read")]),
        _res("res-support-kb", "Support Knowledge Base", r"\\fs01\Support\Knowledge-Base", "Support", "lorr", "Internal", ["Support"],
             [("DL-Support-KB-RW", "Modify"), ("GG-All-Staff", "Read")]),
        _res("res-cust-pii", "Customer Data", r"\\fs01\Support\Customer-Data", "Support", "lorr", "Restricted", ["Support"],
             [("DL-Cust-PII-RO", "Read")]),
        _res("res-sec-logs", "Security Incident Logs", r"\\fs01\Security\Incident-Logs", "Security", "npeled", "Restricted", ["Security"],
             [("DL-Sec-Logs-RW", "Modify")]),
        _res("res-mkt-assets", "Marketing Brand Assets", r"\\fs01\Marketing\Brand-Assets", "Marketing", "ahalevi", "Public", ["Marketing"],
             [("DL-Mkt-Assets-RW", "Modify"), ("GG-All-Staff", "Read")]),
        _res("res-shared-general", "Company Shared Folder", r"\\fs01\Shared\Company-General", "IT", "gamar", "Internal", ["IT"],
             [("GG-All-Staff", "Modify")]),
        _res("res-public-site", "Public Website Content", r"\\fs01\Web\Public-Content", "Marketing", "ahalevi", "Public", ["Marketing"],
             [("DL-Web-Public-RW", "Modify")]),
    ]


def _doc(did, name, resource, dept, label, flags):
    return {"id": did, "name": name, "resource": resource, "owner_department": dept, "label": label,
            "flags": flags, "dlp_scan": {"scanner": "synthetic-dlp", "scanned": "2026-11-05"}}


def documents():
    return [
        _doc("doc-payroll-q3", "2026-Q3-payroll.xlsx", "res-fin-payroll", "Finance", "Restricted", ["salary_data", "bank_account_numbers"]),
        _doc("doc-board-q3", "Q3-board-pack.pdf", "res-fin-reports", "Finance", "Confidential", ["financial_statements"]),
        _doc("doc-invoices", "Supplier-invoices-2026-10.zip", "res-fin-invoices", "Finance", "Confidential", ["bank_account_numbers"]),
        _doc("doc-hr-review-h2", "Review-cycle-H2.docx", "res-hr-reviews", "HR", "Confidential", ["performance_data"]),
        _doc("doc-comp-bands", "Q3-comp-bands.xlsx", "res-shared-general", "HR", "Internal", ["salary_data"]),
        _doc("doc-tickets", "tickets-export-2026-10.csv", "res-cust-pii", "Support", "Restricted", ["customer_pii"]),
        _doc("doc-ir-014", "IR-2026-014.md", "res-sec-logs", "Security", "Restricted", ["credentials"]),
        _doc("doc-holiday", "Holiday-calendar-2026.pdf", "res-shared-general", "IT", "Internal", []),
        _doc("doc-eng-onboarding", "Engineering-onboarding.md", "res-eng-wiki", "Engineering", "Internal", []),
        _doc("doc-brand", "Brand-guidelines.pdf", "res-mkt-assets", "Marketing", "Public", []),
    ]


def policies():
    return {"policies": [
        {"id": "POL-AC-001", "category": "Identity", "title": "Access follows the role",
         "statement": "When an employee changes department, memberships in groups bound to the previous department must be removed within 7 days.",
         "params": {"grace_days": 7}},
        {"id": "POL-AC-002", "category": "Identity", "title": "Sensitive data stays with its department",
         "statement": "Confidential and Restricted data may only be reached by people in the owning or explicitly allowed departments, or under an approved, unexpired exception.",
         "params": {"classifications": ["Confidential", "Restricted"]}},
        {"id": "POL-AC-003", "category": "Identity", "title": "Leavers lose their groups",
         "statement": "Accounts of people who have left must be removed from every group except the baseline group within 1 day.",
         "params": {"grace_days": 1, "baseline_groups": ["GG-All-Staff"]}},
        {"id": "POL-AI-001", "category": "AI agents", "title": "Every AI agent has an accountable owner",
         "statement": "Each AI agent must have a named, active human owner, a documented purpose, and an access review within the last 90 days.",
         "params": {"review_days": 90}},
        {"id": "POL-AI-002", "category": "AI agents", "title": "AI agents follow least privilege",
         "statement": "AI agents may not read Restricted data, and may not write to Confidential or Restricted data, without an approved exception.",
         "params": {"forbidden_read_classes": ["Restricted"], "forbidden_write_classes": ["Confidential", "Restricted"]}},
        {"id": "POL-DP-001", "category": "Data protection", "title": "Content is classified and stored by what it contains",
         "statement": "A document that contains sensitive data must carry a label, and live in a location, at least as protective as the data requires.",
         "params": {
             "flag_to_class": {
                 "salary_data": "Confidential", "bank_account_numbers": "Confidential",
                 "financial_statements": "Confidential", "performance_data": "Confidential",
                 "customer_pii": "Restricted", "credentials": "Restricted"},
             "broad_groups": ["GG-All-Staff"]}},
    ]}


# --------------------------------------------------------------------- events
def _event(ts, principal, resource, document, action):
    return {"ts": ts, "principal": principal, "resource": resource, "document": document, "action": action}


def events(user_list):
    rnd = random.Random(20261106)
    out = []

    normal_use = {
        "mgreen": [("res-fin-payroll", "doc-payroll-q3")], "rtal": [("res-fin-reports", "doc-board-q3")],
        "nbarak": [("res-fin-reports", "doc-board-q3"), ("res-fin-invoices", "doc-invoices")],
        "sdayan": [("res-fin-invoices", "doc-invoices")], "ocohen": [("res-fin-reports", "doc-board-q3")],
        "hshani": [("res-hr-comp", None), ("res-hr-reviews", "doc-hr-review-h2")],
        "ykatz": [("res-hr-comp", None), ("res-hr-reviews", "doc-hr-review-h2")], "akedem": [("res-hr-general", None)],
        "imizrahi": [("res-eng-wiki", "doc-eng-onboarding")], "tshapira": [("res-eng-wiki", "doc-eng-onboarding")],
        "nlevy": [("res-eng-wiki", None)], "gavni": [("res-eng-wiki", None)],
        "rgolan": [("res-sales-pipeline", None)], "kperez": [("res-sales-pipeline", None)], "eazulay": [("res-sales-pipeline", None)],
        "lorr": [("res-support-kb", None)], "ybar": [("res-cust-pii", "doc-tickets"), ("res-support-kb", None)],
        "dsegal": [("res-cust-pii", "doc-tickets"), ("res-support-kb", None)], "mfarah": [("res-support-kb", None)],
        "ohaddad": [("res-support-kb", None)], "ahalevi": [("res-mkt-assets", "doc-brand")], "lmeir": [("res-mkt-assets", "doc-brand")],
        "npeled": [("res-sec-logs", "doc-ir-014")], "sbenzvi": [("res-sec-logs", "doc-ir-014")], "gamar": [("res-shared-general", "doc-holiday")],
    }
    start = dt.date(2026, 9, 1)
    for uid, targets in sorted(normal_use.items()):
        for _ in range(6):
            day = start + dt.timedelta(days=rnd.randint(0, 65))
            resource, doc = rnd.choice(targets)
            action = rnd.choice(["read", "read", "read", "modify"])
            ts = "%sT%02d:%02d:00Z" % (day.isoformat(), rnd.randint(7, 17), rnd.randint(0, 59))
            out.append(_event(ts, uid, resource, doc, action))

    # Planted: Dana Levi, before and after the transfer
    out += [
        _event("2026-09-02T09:20:00Z", "dlevi", "res-fin-payroll", "doc-payroll-q3", "read"),
        _event("2026-09-09T11:05:00Z", "dlevi", "res-fin-payroll", "doc-payroll-q3", "modify"),
        _event("2026-09-22T10:41:00Z", "dlevi", "res-fin-reports", "doc-board-q3", "read"),
        _event("2026-10-02T09:14:00Z", "dlevi", "res-fin-payroll", "doc-payroll-q3", "download"),
        _event("2026-10-21T15:03:00Z", "dlevi", "res-fin-payroll", "doc-payroll-q3", "read"),
        _event("2026-10-12T10:00:00Z", "dlevi", "res-eng-wiki", "doc-eng-onboarding", "modify"),
    ]
    # Planted: Yossi Bar, around the exception expiry (2026-09-30)
    out += [
        _event("2026-09-10T13:30:00Z", "ybar", "res-hr-reviews", "doc-hr-review-h2", "read"),
        _event("2026-10-04T08:50:00Z", "ybar", "res-hr-reviews", "doc-hr-review-h2", "read"),
        _event("2026-10-18T14:12:00Z", "ybar", "res-hr-reviews", "doc-hr-review-h2", "read"),
    ]
    # Planted: non-HR people opening the compensation file in the all-staff share
    out += [
        _event("2026-09-20T09:00:00Z", "ykatz", "res-shared-general", "doc-comp-bands", "modify"),
        _event("2026-10-12T16:25:00Z", "nlevy", "res-shared-general", "doc-comp-bands", "read"),
        _event("2026-10-30T12:40:00Z", "gavni", "res-shared-general", "doc-comp-bands", "read"),
        _event("2026-11-02T09:55:00Z", "tshapira", "res-shared-general", "doc-comp-bands", "read"),
    ]
    # Planted: allowed exception holder
    out.append(_event("2026-10-10T10:15:00Z", "rkatz", "res-fin-reports", "doc-board-q3", "read"))
    # Nightly agent runs
    day = dt.date(2026, 9, 6)
    while day <= dt.date(2026, 11, 5):
        out.append(_event("%sT02:00:00Z" % day.isoformat(), "svc-ai-support-summarizer", "res-cust-pii", "doc-tickets", "read"))
        day += dt.timedelta(days=1)
    day = dt.date(2026, 10, 1)
    while day <= dt.date(2026, 11, 5):
        out.append(_event("%sT03:00:00Z" % day.isoformat(), "svc-ai-invoice-triage", "res-fin-invoices", "doc-invoices", "read"))
        day += dt.timedelta(days=1)

    out.sort(key=lambda e: (e["ts"], e["principal"], e["resource"], e["action"]))
    for index, event in enumerate(out, start=1):
        event["id"] = "evt-%05d" % index
    return out


# ------------------------------------------------------------------- writers
def generate(ws) -> None:
    """Write the full synthetic company into <root>/company."""
    base = ws.company
    user_list = users()
    write_json(base / "meta.json", {"company": COMPANY, "snapshot_date": SNAPSHOT_DATE,
                                     "domain": "northstar.example",
                                     "note": "Entirely synthetic data for demonstration and tests."})
    write_json(base / "directory" / "users.json", user_list)
    write_json(base / "directory" / "groups.json", groups(user_list))
    write_json(base / "directory" / "agents.json", agents())
    write_json(base / "directory" / "exceptions.json", exceptions())
    write_json(base / "resources" / "resources.json", resources())
    write_json(base / "resources" / "documents.json", documents())
    write_json(base / "logs" / "access-events.json", events(user_list))
    write_json(base / "policies" / "policies.json", policies())


def reset_state(ws) -> None:
    """Remove every generated output so the demo starts clean. Keeps .gitkeep files."""
    for folder in (ws.state, ws.proposals, ws.approvals, ws.audit, ws.reports, ws.analysis, ws.incidents):
        if folder.exists():
            for child in folder.iterdir():
                if child.name == ".gitkeep":
                    continue
                if child.is_dir():
                    shutil.rmtree(str(child))
                else:
                    child.unlink()
        else:
            folder.mkdir(parents=True, exist_ok=True)
        (folder / ".gitkeep").touch()
