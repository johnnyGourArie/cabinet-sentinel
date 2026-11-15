# Architecture

![Cabinet Sentinel architecture](architecture.png)

The picture is `architecture.svg` (scalable) and `architecture.png` (2x). This page explains it.

## The rule everything follows

**The AI recommends and investigates. Deterministic security controls enforce permissions.**

Four AI agents do the work that needs reading and judgement: explaining a finding, comparing it with the evidence, linking related findings, writing it up. None of them can change a permission. A small, deterministic Python engine does everything where a wrong answer would hurt: finding violations, scoring them, building the fix, checking that a person really approved it, applying it, and proving it worked. A person decides.

## The five lanes

| Lane | What lives there | What it can do |
|---|---|---|
| People | Approvers (security lead, data owners, directory administrator) and the dashboard | Read evidence and the exact plan, approve or reject |
| AI agents | Sentinel Lead, Identity Analyst, Data Protection Analyst, Incident Investigator | Read findings by ID, write reports that cite evidence IDs. By instruction, only the Lead runs the engine's `apply` step. The engine refuses an unapproved plan whoever runs it |
| Files | `sentinel/state`, `proposals`, `analysis`, `incidents`, `approvals`, `audit`, `reports` | The shared record. Plain files with Git history behind them |
| Engine | `engine/sentinel_engine`, about 2,500 lines of Python, standard library only | Scan, score, plan, check approval, apply, verify, record |
| Directory | Active Directory or Entra ID in a real deployment. A synthetic company in JSON here | Holds the permissions. Changed only through four allowlisted actions |

## Data flow, in the order the picture numbers it

1. **Read-only export.** The engine reads the directory export: users, groups, AI agents, exceptions, share ACLs, document labels, access events and the written policies. It follows nested groups to work out who can reach what, and remembers which direct memberships each access depends on.
2. **Findings, evidence, proposals.** For each policy violation the engine writes a finding with a risk score where every point has a name, a set of evidence records with stable IDs (`EV-xxxxxx`), and a proposal: the smallest set of actions that fixes it, with a sha256 hash of the plan.
3. **Read by ID.** The Lead sends each finding to the right analyst. The analyst reads the finding and its evidence, and writes a short report that cites evidence IDs. The engine itself groups related findings into incidents, for example the same person across several policies. The Incident Investigator writes the timeline and the likely cause for each incident, citing the same evidence.
4. **A person reviews.** The approver opens the finding in the dashboard and sees the evidence, the explanation, the risk factors and the exact plan. They approve or reject.
5. **Approval.** The decision is saved as a small file that names the finding, the plan hash, the approver and the time.
6. **Check, apply, verify.** The Lead runs `apply`. The engine does not trust the file. It re-checks the plan hash, rebuilds the plan from current data to see whether reality has drifted, confirms the approver is on the list, is eligible for this data class and department, is not the subject of the finding, and approved within seven days. Only then does it perform the allowlisted actions. Then it verifies.
7. **Every step recorded.** Each event is appended to a hash-chained ledger: finding opened, proposal created, approval observed, change applied, verification result, finding closed.

## Controls, by what they stop

| Threat | Control | Where |
|---|---|---|
| An agent invents evidence | Citation guard: a report that cites an ID that does not exist, or belongs to another finding, fails. The dashboard shows a warning and collapses the text | `reports.py`, `sentinel.py check-report` |
| An agent or a person edits a proposal after it was generated | The proposal's own hash is recomputed before applying | `approvals.py` |
| An approval is reused for a different plan, or goes stale | Approval is bound to the plan hash, the plan is rebuilt from fresh data, approval expires in seven days | `approvals.py`, `core.apply_approved` |
| The wrong person approves | Role ceilings, department ownership, no approving a finding you are the subject of | `config/approvers.json`, `remediation.eligible_approvers` |
| A fix breaks someone's work | Plan predicts which access must remain. Verification V4 and the safety suite S1 check it afterwards | `core.verify`, `regression.py` |
| A fix leaves the problem or creates another | V1 to V3 and V6, plus five independent posture checks written separately from the engine | `core.verify`, `regression.py` |
| A change happens that nobody approved | Safety check S3: every applied change has an approval before it in the ledger | `regression.py` |
| The record is edited | Hash chain with sequence numbers. Detects, does not prevent | `ledger.py` |
| An agent smuggles HTML or script into the page | The dashboard renders text nodes only and is sealed with a strict content security policy | `sentinel-dashboard/index.html`, `engine/seal_dashboard.py` |
| The engine does something unexpected | Four action types only: remove a group member, set an AI agent owner, set a document label, move a document | `remediation.ACTION_TYPES` |

## Stages of a finding

`awaiting approval` then either `approved` or `rejected`. An approval the engine does not accept shows as `approval invalid`, with the reasons. A plan with no executable action, for example a missing business owner, shows as `manual follow up`. After a change that fails verification, the stage is `verification failed` and it stays visible until someone deals with it. A verified fix leaves the open list and appears under "Fixed and verified".

## Why these choices

- **Why not let the model decide.** A model can explain and summarise well, but it cannot be tested for the one thing a security control must do: give the same answer every time for the same facts. The engine can, and has 126 tests that say so.
- **Why an additive score.** A reviewer should be able to ask "why 94?" and be shown the arithmetic. Every number is a named factor in `config/risk-model.json`.
- **Why bind approval to a plan hash.** What a person approved is exactly what runs. If anything underneath changes, the old approval stops working.
- **Why independent regression checks.** If the engine and its tests share one mistaken idea, the tests agree with it. The posture checks answer the same questions with a deliberately naive method (repeat until no new group appears) instead of the engine's breadth first walk, and they do not reuse its reachability code. If the two ever disagree, one of them has a bug.
- **Why plain files inside Cabinet.** Cabinet already keeps documents, agents, schedules and history as files in Git. Sentinel uses exactly that, so the agents, the dashboard, the jobs and the audit trail are all things Cabinet already knows how to run, show and version.

## What is built and what is not

Built and tested: the engine, the four agents' instructions, the three scheduled jobs, the dashboard, the citation guard, the approval and verification flow, the hash-chained ledger, and a run through a real Cabinet v0.5.0 install of approve, apply, verify and record.

Not built: a collector for a real directory, the adapter that writes a change back to one, authenticated approvals, and a live run of the agents. See `docs/security-assessment.md` for the full list of limits and what closes each one.
