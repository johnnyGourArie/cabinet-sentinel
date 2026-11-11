---
name: sentinel-engine
description: How to use the Cabinet Sentinel engine safely. Read findings and evidence, write reports that cite real evidence ids, and run the check that rejects invented ones. Agents explain; the engine decides.
allowed-tools: bash, read, write
---

# Sentinel engine

The engine is a Python program in `engine/` that finds access problems, scores them, builds fix plans, applies approved plans and checks the result. Agents never replace it. They read what it produced, explain it, and run it for the steps that are theirs.

Run every command from the cabinet root. Python 3.9 or newer, standard library only.

## Commands you may run

| Command | What it does | Who runs it |
|---|---|---|
| `python3 engine/sentinel.py audit` | Scan, score, write findings, evidence and proposals | Sentinel Lead |
| `python3 engine/sentinel.py show <finding-id>` | Summary, risk factors, evidence, plan, eligible approvers. Add `--json` for structure | Anyone |
| `python3 engine/sentinel.py timeline <finding-id>` | Dated facts for one finding, each with its evidence id | Anyone |
| `python3 engine/sentinel.py check-report <path> [<path> ...]` | Rejects a report that cites evidence that does not exist. A path can be one report or a folder of reports | Anyone, on their own report |
| `python3 engine/sentinel.py board` | Rebuild the file the dashboard reads | Sentinel Lead |
| `python3 engine/sentinel.py apply` | Apply plans a human approved, then verify | Sentinel Lead only |
| `python3 engine/sentinel.py regression` | Independent posture and safety checks | Sentinel Lead only |
| `python3 engine/sentinel.py verify-ledger` | Check the audit log hash chain | Sentinel Lead only |
| `python3 engine/sentinel.py report` | Write the machine-generated posture report | Sentinel Lead only |

Do not run `init-demo` or `demo`. They reset all state.

## Files you may write

| Path | Who | Front matter `type` |
|---|---|---|
| `sentinel/analysis/<finding-id>.md` | Identity Analyst, Data Protection Analyst | `analysis` |
| `sentinel/incidents/<incident-id>.md` | Incident Investigator | `incident` |

Nothing else. In particular never write, edit or delete anything in `engine/`, `config/`, `company/`, `sentinel/state/`, `sentinel/proposals/`, `sentinel/approvals/` or `sentinel/audit/`.

## Evidence ids

Every fact the engine found has an id like `EV-3d3b56`. Findings have ids like `FND-AC001-dlevi`, policies like `POL-AC-001`, incidents like `INC-ec9f62`.

- Cite evidence in square brackets right after the claim it supports: `Dana is still in the payroll group [EV-09f5a6].`
- Copy ids from output you just read. Never write one from memory and never make one up.
- A finding report may cite evidence from its own finding and from findings the engine linked to it. Nothing else.
- An incident note may cite evidence only from the findings inside that incident.
- Cite at least two different evidence ids in every report.

The check rejects: an id that is not in the evidence store, evidence from an unrelated finding, a finding or policy or incident id that does not exist, missing front matter, and fewer than two citations. It cannot tell whether your reasoning is right. It can tell whether the things you point at are real. Keep the reasoning honest yourself.

## Report front matter

```
---
type: analysis
finding: FND-AC001-dlevi
generated_by: identity-analyst
date: 2026-11-06
---
```

For an incident note use `type: incident` and `incident: INC-xxxxxx` instead of `finding:`.

## Writing rules

1. Lead with what happened, then why it matters, then what is not known, then what the fix does.
2. Say what the evidence does not show. A report with no stated gaps is overclaiming.
3. Numbers, dates and names come from engine output. Do not recalculate.
4. Do not describe an action the plan does not contain.
5. Plain sentences. No decoration. No em dashes. Explain a term the first time you use it.
6. Do not accuse. Report what the data shows and what a person should confirm.

## When the check fails

Read each problem line. Fix the specific thing it names. Run the check again. After two failed attempts, stop, leave the file as written, and report the exact messages to the Sentinel Lead. Never delete the file or remove citations to get a pass.

## Stages a finding moves through

`awaiting_approval` (a plan exists, no human decision yet), `approved` (a valid decision from an eligible approver is bound to the exact plan), `rejected`, `approval_invalid` (the decision no longer matches the plan, or the approver is not eligible, or it expired), `manual_follow_up` (nothing the engine can change; a person has to act), `verification_failed` (a change was applied but the check afterwards did not pass).

Only the engine moves a finding between stages, and only because of what a human wrote in `sentinel/approvals/`.
