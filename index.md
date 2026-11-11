---
title: Cabinet Sentinel
created: '2026-11-07T00:00:00Z'
modified: '2026-11-07T00:00:00Z'
tags: [security, access-management, ai-agents, governance, enterprise, cabinet]
order: 1
---
# Cabinet Sentinel

An enterprise security team made of AI agents, built inside Cabinet. It answers one question every week: who can reach what, and should they?

When an employee moves from Finance to Engineering and keeps the payroll folder, Sentinel notices, shows the evidence, explains the risk in plain language, proposes the exact change, and waits. Only a named human with the right role can approve it. After that the engine applies the change, checks the result, and writes everything to a tamper-evident log.

> **The AI recommends and investigates. Deterministic security controls enforce permissions.**
>
> No agent can change a permission. The agents write explanations that must cite real evidence. A script they cannot edit does the finding, the scoring, the applying and the checking.

All data in this cabinet is synthetic (a made-up company called Northstar Logistics). Nothing here connects to a real directory.

## The team

- **[[.agents/sentinel-lead]]** is the lead. It runs the scan, hands each finding to the right analyst, checks every report against the evidence, and runs the apply step once a human has approved.
- **[[.agents/identity-analyst]]** explains access findings: people who moved, left, or hold access they should not, and AI agents with no owner or an overdue review.
- **[[.agents/data-protection-analyst]]** explains data findings: sensitive documents that are under-classified or shared too widely.
- **[[.agents/incident-investigator]]** connects related findings into one story, builds timelines, and says what to check by hand.

## What runs when

| Cadence | Job | Owner | Output |
|---|---|---|---|
| **Nightly** (02:15) | [[.jobs/nightly-access-review]] | Sentinel Lead | Fresh scan, findings, proposals, and analyst reports |
| **Every 15 minutes** | [[.jobs/apply-approved-changes]] | Sentinel Lead | Applies approved plans, verifies, runs regression checks |
| **Weekly** (Mon 07:40) | [[.jobs/weekly-posture-report]] | Sentinel Lead | Posture report in `sentinel/reports/` |

The apply job is switched off by default. Turn it on after you have read the [[docs/security-assessment]].

## Try it in two minutes

1. Open the **[[sentinel-dashboard]]** app. It shows the posture score, the open findings, the AI agent register and the audit trail.
2. Click the top finding, **Dana Levi, stale Finance access**. Read the evidence, the score breakdown and the proposed fix.
3. Choose an eligible approver, tick the review box, and press **Approve**. The dashboard saves one small file, `sentinel/approvals/<finding>.json`.
4. Ask the Sentinel Lead to apply it, or run `make apply`. The engine removes the two group memberships, checks that Dana can no longer reach Finance data while still reaching Engineering, and records both steps in the ledger.
5. Open the **Audit trail** tab. The hash chain should read intact.

No language model is needed for steps 1 to 5. The agents add the written explanations; the engine produces every fact.

## Where things live

| Folder | What it holds |
|---|---|
| `company/` | The synthetic directory: users, groups, AI agents, documents, access logs |
| `config/` | Risk model, approver list, expected-access baseline. Treat as read-only in production |
| `engine/` | The deterministic Python engine and its tests. Agents run it, never edit it |
| `sentinel/state/` | Latest scan results the dashboard reads |
| `sentinel/proposals/` | One proposed fix per finding, each with a plan hash |
| `sentinel/approvals/` | Human decisions, bound to a plan hash |
| `sentinel/analysis/` and `sentinel/incidents/` | Agent-written reports, checked against the evidence |
| `sentinel/audit/` | The hash-chained ledger |
| `docs/` | Architecture, deployment guide, security assessment, demo script |

## Rules every agent follows

1. Cite evidence by its ID, for example `[EV-3d3b56]`. A report that cites an ID that does not exist is rejected by `check-report`.
2. Never edit anything in `engine/`, `config/`, `company/`, `sentinel/state/`, `sentinel/proposals/`, `sentinel/approvals/` or `sentinel/audit/`.
3. Never approve anything, and never write to `sentinel/approvals/`. Approving is a human act.
4. Say what you do not know. If the evidence does not show something, write that it does not show it.
