# Customer deployment guide

How to take Cabinet Sentinel from this synthetic prototype to a pilot in a real organisation. It is written for the engineer doing the deployment (the forward deployed engineer) and for the customer's security team, who will review it.

What exists today: the engine, the four agents, the dashboard, the Cabinet files, and a synthetic company called Northstar Logistics. What does not exist yet: the collector that reads a real directory, and the adapter that writes an approved change back to it. This guide says so plainly and plans around the gap.

## 1. What the customer gets

- A regular answer to "who can reach what, and should they?" for people and for AI agents.
- Every finding carries its evidence, a plain-language explanation, a score they can audit, and the smallest fix.
- A person approves one exact plan. Nothing changes without that.
- A tamper-evident record of what was found, who approved, what changed and whether it was verified.

## 2. Before you start

| Item | Needed |
|---|---|
| A dedicated host or VM | Linux or macOS. Python 3.9 or newer for the engine (standard library only). Node.js 22 or newer for Cabinet (Node 20 runs with a warning). No inbound internet access needed. |
| Cabinet | Started with `npx cabinetai run` from this folder. Pin the version. Turn on its single shared password with `KB_PASSWORD`, or put it behind your single sign-on proxy. |
| A model provider for the agents | Cabinet runs agents through a local command line tool, either Claude Code or Codex CLI. Decide with the customer what that provider may see (see below). |
| A read-only service account | For the collector. It reads users, groups, memberships, share ACLs and audit logs. It cannot write. |
| Named approvers | A security lead, a data owner for each department, and a directory administrator for lower-risk changes. They go in `config/approvers.json`. |
| A written access policy | Even a one-page one. It becomes `company/policies/policies.json`. |

**What the agents see.** The analyst agents read finding and evidence files. Those contain names, group names, resource paths and dates. They do not need file contents. The data protection analyst is told in its instructions not to open documents, but that is an instruction, not a technical block. Settle with the customer whether the provider may receive this metadata before the first run.

**What the agents can reach.** Agents and skills run with Cabinet's own environment, including `.cabinet.env`. Do not put directory credentials or any other secret there.

## 3. Three phases

Each phase has an exit test. Do not move on until it passes.

| Phase | Weeks | What runs | What a person does | Exit test |
|---|---|---|---|---|
| 0. Observe | 1 to 2 | Collector, `audit`, analysts explain | Security reviews every finding with the engineer and tunes the policies and the scoring | The customer agrees the findings are real and the false positive rate is acceptable |
| 1. Recommend and approve | 3 to 6 | Same, plus the approval flow in the dashboard | Approvers decide. A directory administrator carries out each approved plan by hand | Every approved plan is carried out, and the next scan closes its finding with no new findings |
| 2. Apply a narrow set | 7 onward | The `apply` step through a directory adapter, for one low-risk action first | Approvers decide. A named person is on call for rollback | Two weeks with no failed verification and no failed safety check |

Phase 2 needs the adapter described in section 6. It is not built.

**What the record shows in phase 1.** The engine's `apply` is not used, so the ledger has no `approval.observed` or `change.applied` entry. It does have `finding.opened`, `proposal.created` and, after the administrator acts and the collector runs again, `finding.closed` with the reason "no longer detected". The signed decision is in `sentinel/approvals/` and in Cabinet's Git history. A small command that records "carried out by X at time T against plan hash H" is worth adding in the pilot, so the chain is complete.

## 4. The data the engine reads

The engine reads JSON files under `company/`. A collector produces exactly these. Run `make reset` once and look at the sample files before you write anything.

| File | Fields | Likely source |
|---|---|---|
| `meta.json` | company, domain, note, snapshot_date | The collector |
| `directory/users.json` | id, name, email, department, title, manager, status (`active` or `disabled`), last_logon | Directory user export, joined with the HR system for department and manager |
| `directory/groups.json` | name, scope (`global` or `domain_local`), department (the department the group is bound to, or null), description, members (user ids, agent ids or group names) | Group export. Direct members only. The engine follows nested groups itself, in the usual layered pattern: accounts in global groups, global groups in domain-local groups, domain-local groups on ACLs |
| `directory/agents.json` | id, name, platform, purpose, owner, status, created, last_permission_change, last_review | An AI agent register. If there is none, building it is part of the pilot |
| `directory/exceptions.json` | id, principal, scope, policies, reason, approved_by, approved_on, expires | The existing exception or ticketing process |
| `resources/resources.json` | id, name, path, classification (`Public`, `Internal`, `Confidential`, `Restricted`), owner_department, allowed_departments, data_owner, acl (list of principal and permission: `Read`, `Modify` or `FullControl`) | File server share ACLs plus a classification list |
| `resources/documents.json` | id, name, label, resource, owner_department, flags (what the scanner found), dlp_scan (scanned, scanner) | A data classification or DLP scanner |
| `logs/access-events.json` | id, ts, principal, resource, document, action (`read`, `modify`, `download`) | File server audit events or cloud audit logs |
| `policies/policies.json` | id, title, category, statement, params | Written with the customer |

The synthetic company has 29 people, 30 groups, 3 AI agents, 14 shared locations, 10 documents and 261 access events. Nothing larger has been tried. Expect to profile and fix performance on a real directory.

If the export holds personal data, decide before the first commit whether `company/` belongs in Git. Cabinet records file changes in Git history, and `.gitignore` does not exclude `company/` today because the shipped data is synthetic.

## 5. Configure it for the customer

1. **Policies.** `company/policies/policies.json`. Six ship: access follows the role (7 day grace), sensitive data stays with its department, leavers lose their groups (1 day), every AI agent has an accountable owner (90 day review), AI agents follow least privilege, and content is classified and stored by what it contains. Change the numbers, the classes and the baseline group names to match the customer's written policy.
2. **Risk model.** `config/risk-model.json`. Every point in a score is a named factor with a number you can edit: data classification, permission level, time out of policy, observed use, whether the actor is an AI agent, breadth, mitigations and governance gaps. Agree these with the security team in phase 0. The engine never changes them.
3. **Approvers.** `config/approvers.json`. Three roles ship: security admin (may approve up to Restricted), data owner (up to Restricted, only for their own department) and directory administrator (up to Confidential). The approval lifetime is 7 days. The engine refuses anyone outside the list, anyone above their ceiling, and the person the finding is about.
4. **Business continuity checks.** `config/expected-access.json`. Named people who must still hold at least a given level on a given resource after any change, each with the reason. A fix that breaks one of these fails the safety checks. Write these with each department head.
5. **Dashboard.** If you change `sentinel-dashboard/index.html`, run `make seal` to refresh its content security policy. `make check` fails if the seal is out of date.

## 6. The write-back gap

Today `apply` changes the JSON snapshot, not a directory. The seam is one function, `apply_actions` in `engine/sentinel_engine/remediation.py`. It performs the four allowlisted actions (remove a group member, set an AI agent owner, set a document label, move a document) and returns a change record with the inverse of each.

For a real deployment, in order of preference:

1. **Generate, do not execute.** For each approved plan, produce the exact commands for the customer's directory and let an administrator run them. This is phase 1. It builds trust, and it needs no write credentials anywhere near the agents.
2. **A narrow executor.** A small, separate program with its own credentials that can perform only the four allowlisted actions, runs on a different host from the agents, accepts only plans that passed the engine's checks, and refuses everything else. This is phase 2.

Whichever you choose, keep what sits around the seam as it is. Before: the plan hash check, approver eligibility, expiry, re-deriving the plan from current data, and the preconditions check. After: verification V1 to V6, the independent regression checks and the ledger entries. Two details to get right. Verification reads a fresh snapshot, so the adapter must trigger a new collection before it verifies. The preconditions check reads the snapshot too, so it must run against a fresh collection, not a stale one.

A first version of the collector and the command generator is the largest piece of engineering in a deployment. Plan time for it.

## 7. Security setup checklist

Read `docs/security-assessment.md` first. The minimum for a pilot:

- [ ] Cabinet on a dedicated host, behind single sign-on or at least `KB_PASSWORD`, listening on a private interface
- [ ] `engine/` and `config/` changed only through reviewed Git commits. Cabinet's file API does not stop anyone with access to the UI from rewriting them
- [ ] No directory credentials or other secrets in Cabinet's environment
- [ ] Approvals authenticated, by signing them or by making `sentinel/approvals/` writable only by the dashboard's identity. Until then treat approver identity as unauthenticated and keep `apply` off
- [ ] The newest ledger hash copied somewhere administrators cannot edit, on a schedule
- [ ] A person reads the analysts' reports during the pilot
- [ ] The `apply-approved-changes` job left disabled until phase 2

## 8. Running it

| When | What | Who |
|---|---|---|
| Nightly | The `nightly-access-review` job: scan, hand findings that lack a passing report to the analysts, run the citation check, rebuild the board | Sentinel Lead (Cabinet job) |
| Any time | Open the dashboard, review a finding, approve or reject one plan | Named approvers |
| After approval | Phase 1: an administrator carries out the plan. Phase 2: the `apply` step | Directory administrator, or the executor |
| Weekly | The `weekly-posture-report` job: the engine's table of facts plus a short note from the Lead | Sentinel Lead (Cabinet job) |
| Weekly | Compare five analyst reports with the engine's facts and record any disagreement | Security analyst |
| Monthly | Copy the `hash` on the last line of `sentinel/audit/ledger.jsonl` to protected storage and compare it with the previous copy. Run `make ledger` | Security |

Cabinet queues every task an agent proposes for one-click approval. In a nightly run, someone has to click through the analyst tasks, or they wait.

## 9. If something goes wrong

| Symptom | What it means | What to do |
|---|---|---|
| `REFUSED` from `apply`, with reasons listed | The approval did not pass a check: wrong plan hash, approver not eligible, expired, or the situation changed | Read the reasons the engine prints. Ask an eligible approver to approve the current plan. Do not edit the approval file |
| A `FAIL` on any of V1 to V6 after a change | The change did not do what the plan predicted, or it broke something people need. V5 is the safety suite and V6 the independent posture checks | The status reads "applied verification failed" and the dashboard shows "verification failed". Stop applying. Read the ledger entry for that change. Reverse it by hand using the inverse action recorded there |
| `LEDGER BROKEN` | An entry was edited, removed or reordered | Treat as an incident. The message names the first broken entry |
| A report is marked "This report failed the citation check. Do not rely on it." | The agent cited evidence that does not exist or belongs to another finding | Ask the analyst to redo it. Do not delete the file |
| "Approval by ... is waiting for the engine" | The decision is saved and `apply` has not run yet | Ask the Sentinel Lead to apply, or run `make apply` |

There is no rollback command yet; it is listed in the security assessment. Two engine runs cannot write at the same moment: the second waits for the first.

## 10. Measuring the pilot

| Measure | Why |
|---|---|
| Median days from first detection to verified fix | The main outcome |
| Findings the customer judged not real | The false positive rate. Fix the policy or the data, not the customer |
| Reports that passed the citation check on the first try | Whether the agents stay grounded |
| Reports a person marked wrong or misleading | Whether the explanations can be trusted |
| Failed verifications and failed safety checks | Must be zero for two weeks before phase 2 |
| Open findings by severity, week over week | The posture trend |
| AI agents with an active owner and a review inside 90 days | The governance trend |

## 11. Handover checklist

- [ ] The customer's security team has read the security assessment and agreed the open items
- [ ] Every policy and risk number has an owner on the customer side
- [ ] Each approver has made at least one real decision
- [ ] The collector runs on a schedule with a read-only account
- [ ] Someone on the customer side can run `make test`, `make apply` and `make ledger`
- [ ] The ledger anchoring job is in place
- [ ] A named person owns this after the engineer leaves
