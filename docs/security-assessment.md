# Security assessment

This is the builder's own assessment of Cabinet Sentinel. It is not an independent audit. It says what the design protects, how each control was tested, what is weak, and what should change before this touches a real directory.

The prototype runs on synthetic data only (a made-up company called Northstar Logistics). Nothing here has been connected to a real Active Directory or Entra ID.

## 1. The design in one paragraph

The AI recommends and investigates. Deterministic security controls enforce permissions. Four agents in Cabinet read findings and write explanations. A plain Python engine (standard library only, no language model) finds problems, scores them, builds the smallest fix, checks that a named human approved that exact plan, applies it through four allowlisted actions, and then proves the result with six checks and an independent regression suite. Every step lands in a hash-chained ledger.

## 2. What is being protected, and from whom

| Asset | Why it matters |
|---|---|
| Directory permissions (group membership, agent ownership, document labels) | The thing the whole product exists to change safely |
| The approval record | It is the only authority to change anything |
| The audit ledger | It is the evidence that the process was followed |
| The truth of what agents say | An approver relies on the explanation to decide |
| The Cabinet host | It holds the engine, the config, and the agents |

| ID | Threat |
|---|---|
| T1 | An agent writes a plausible but false explanation |
| T2 | An agent, misled or malfunctioning, tries to change a permission or fake an approval |
| T3 | Hostile text in directory data (a group description, a file name) tries to steer an agent |
| T4 | A person approves something they should not: self-approval, wrong department, an old or replayed approval |
| T5 | Someone edits a proposal, an approval, the config, or the ledger on disk |
| T6 | Agent-written text runs as script in the dashboard, which shares an origin with Cabinet |
| T7 | A fix removes access a person still needs |

## 3. Controls and how each was tested

All 90 tests run with `make test`. "Browser" means the 26 checks run in headless Chrome. "Live" means observed in the real Cabinet v0.5.0, run in an isolated sandbox.

| Threat | Control | Tested by |
|---|---|---|
| T1 | Citation guard (`check-report`) rejects reports that cite evidence IDs, findings, policies or incidents that do not exist, cite evidence from an unrelated finding, or cite fewer than two items. The dashboard shows a failure banner and hides a failing report by default. | Unit: invented evidence, unrelated evidence, made-up finding and policy IDs, thin reports, incident notes, old reports after a fix. Browser: failing report is collapsed. |
| T1 | Reports must say what the evidence does not show. | Persona instructions only. Not enforced by code. |
| T2 | The agents' instructions give them no approve step and no apply step (only the Lead runs `apply`, and the engine refuses anything unapproved). | Static tests on persona text. Not enforced by Cabinet. See finding F1. |
| T2 | The engine applies only four action types: remove group member, set agent owner, set classification, move document. None grants access. | Unit: unlisted and grant-like actions are refused. |
| T4 | An approval is bound to a SHA-256 hash of the exact plan. Any change to the plan voids it. | Unit: approval for a different plan, edited proposal, attacker who recomputes the hash. |
| T4 | Approver eligibility: role ceilings by data class, owners approve only their own department, anyone involved in a finding is excluded. | Unit: separation of duties, role ceilings, unknown approver. Browser: ineligible names cannot be chosen. |
| T4 | Approvals expire after 7 days. Future-dated approvals are refused. | Unit |
| T4, T5 | Before applying, the engine rebuilds the plan from live data. If reality drifted since approval, it refuses. | Unit |
| T5 | Every ledger entry includes the hash of the previous entry. | Unit: edit, delete and reorder are each detected at the right entry. |
| T7 | Plans simulate the removal first, so the dashboard shows who loses access and who keeps theirs. After applying, checks V1 to V6 confirm the finding is gone, nothing new appeared, the access meant to go is gone, the access still needed is intact, and the safety suite passes. | Unit: Dana keeps her Engineering access; other people are untouched. Live. |
| T7 | An independent, deliberately naive implementation re-checks posture (P1 to P5) and safety (S1 to S3, including "every applied change had a matching approval"). | Unit: it agrees with the engine before remediation; it catches a change that breaks a real user; it catches a change with no approval. |
| T6 | The dashboard is one HTML file under a strict Content-Security-Policy that allows only its own hashed script and style, fonts from its own folder (`font-src 'self'`), `connect-src 'self'`, no inline handlers and no HTML sinks. All dynamic text is set as DOM text nodes. Agent markdown goes through a small renderer that cannot produce links or HTML. | Unit: policy matches the code, no sinks in the script, no external URLs. Browser: hostile markdown stays inert; an injected inline script is blocked. Live: the page works under Cabinet's sandboxed iframe. |

## 4. Findings

Ranked by how much they matter for a real deployment.

### F1. Approver identity is selected, not authenticated (High)

The approval file says `"approver": "npeled"`. Nothing proves who wrote it. The engine checks the name against `config/approvers.json` and enforces role and department rules for that name, but it cannot tell a person from a script.

Evidence from the live run: after Noa Peled's approval was saved through Cabinet, Cabinet's own history recorded the write as made by the local user `Root`, not by `npeled`.

Why it matters: the agents are told never to write to `sentinel/approvals/`. Cabinet cannot stop them. It runs agents with `--dangerously-skip-permissions`, and every agent can write anywhere in the data folder. An agent that was misled by injected text could write an approval for an eligible person.

What to do:
1. Sign approvals. A WebAuthn assertion or an SSO-issued token over the plan hash, verified by the engine, makes forgery impossible without the approver's device.
2. Make `sentinel/approvals/` writable only by the dashboard's service identity, not by the agent runtime.
3. Have the engine check Git provenance: the commit that introduced an approval file must not be authored by an agent identity. Cabinet's history engine labels agent commits with `agent@cabinet.local`. This is a detective control that I have read in Cabinet's source but not tested with a live agent run.

### F2. Cabinet's file API lets anyone who can reach it rewrite the config and the engine (High)

Cabinet's `PUT /api/assets/<path>` writes any file under the data folder, with no check on the path or content. That includes `config/approvers.json`, `engine/*.py` and `company/`. Cabinet's own threat model is local-only, single user, no per-person sign-in (it has one optional shared password, `KB_PASSWORD`).

Why it matters: someone who can open the Cabinet UI can add themselves as a security-admin, or change the engine. A control that its own subject can edit is not a control.

What to do: run `apply` from a separate, trusted checkout that agents and the dashboard cannot write to; mount `engine/` and `config/` read-only; change them only through reviewed, signed Git commits; set `KB_PASSWORD` or put Cabinet behind single sign-on; bind it to localhost or a private network.

### F3. The ledger detects tampering but does not prevent it (Medium)

Someone with write access can rewrite the whole chain and recompute every hash. What the chain gives you is that a partial edit is caught at the exact entry.

What to do: periodically store the newest hash somewhere administrators cannot edit (write-once storage, a signed timestamp, a remote syslog). Verify the chain against that anchor.

### F4. The citation guard proves references are real, not that reasoning is right (Medium)

A report can cite real evidence and still draw a wrong conclusion. That is why a person approves, and why every report has a "what the evidence does not show" section. Nobody has yet judged real model output. The sample reports in `examples/reference-reports/` were written by hand.

What to do: during a pilot, have a human grade a sample of agent reports each week and track how often they disagree with the engine.

### F5. Prompt injection through directory data has not been tested (Medium)

Agents read evidence text that came from the directory: names, descriptions, file names. A hostile string in one of those fields could try to steer an agent. What I tested is the other direction: hostile text in an agent's output cannot run in the dashboard. I did not test hostile text in an agent's input, because no model was run (see section 5).

What to do: pass agents only the fields they need; truncate and strip control text from free-text fields before it enters evidence; run the agents without directory credentials so that a steered agent has nothing to misuse; red-team this with a real model before any pilot.

### F6. Cabinet gives agents wide powers by design (Medium)

From Cabinet's own documentation: agents run with `--dangerously-skip-permissions`; a skill has no runtime trust gate once attached; skill bundles inherit the contents of `.cabinet.env`. The `allowed-tools` line in `SKILL.md` is shown to the person who installs a skill. It is not enforced when the skill runs.

What to do: run Cabinet on a dedicated host; keep directory credentials and other secrets out of its environment; keep the skill markdown-only (the project has a test for that, because Cabinet then needs no trust decision).

### F7. Apply has no rollback command and no locking (Low to Medium)

Each applied action records its exact inverse in the ledger. There is no `rollback` command yet, so reversing a change is a manual step that uses those records. Two `apply` runs at the same moment are not coordinated. In practice the second run would refuse because the group member is already gone, but that is luck rather than design.

What to do: add a rollback command driven by the recorded inverses; take a lock file during `apply`.

### F8. Scope limits of the prototype (Information)

- The data is synthetic and small: 31 active identities, 170 access grants, 10 documents, 3 AI agents.
- The PowerShell collector idea for real Active Directory has not been written or run.
- Windows file paths, Entra ID, nested-group depth at enterprise scale and concurrent users have not been tested.

## 5. What was verified, and what was not

| Verified | How |
|---|---|
| The detection, scoring, planning, approval, apply, verification and ledger logic | 90 unit tests, including deliberate attacks on the approval and ledger paths |
| The full approve, apply, verify, refresh loop in a browser | 26 headless Chrome checks against a local stand-in for Cabinet's file API |
| The same loop inside real Cabinet v0.5.0 | Cabinet loaded the cabinet; showed all four agents with the skill attached; scheduled the two enabled jobs and left the disabled apply job off; served the dashboard; accepted the approval through its file API; recorded it in Git history; the engine applied it and the posture score rose from 41 to 56 |
| Hostile content cannot run in the dashboard | Browser checks plus static tests |

| Not verified | Why it matters |
|---|---|
| Any live agent run | The test machine had no model login. The persona instructions have never been executed by a model. The quality of real analyst reports is unknown. A static test now parses every engine command quoted in the instructions with the real command line parser. It was added after a final read-through found two commands that an agent would have run and had rejected (`show <finding-id> --json`, and `check-report` with no file). That is one class of defect a live run would have surfaced, and there may be others |
| Prompt injection through agent inputs | Needs a live model |
| Real directory data and the collector | None was available |
| Scale and concurrency | Only small synthetic data was run |
| Independent review | This document is the author's own |

## 6. Hardening order for a pilot

1. Authenticate approvals (F1). Nothing else matters if approvals can be forged.
2. Separate the engine and config from the agent runtime (F2).
3. Start read-only: observe and recommend for a month before enabling `apply`.
4. Anchor the ledger head outside the host (F3).
5. Red-team prompt injection with a real model and real field lengths (F5).
6. Add rollback and locking (F7).
7. Grade agent reports against the engine each week (F4).
