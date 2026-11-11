# Cabinet Sentinel

An enterprise security team made of AI agents, built inside [Cabinet](https://github.com/hilash/cabinet). Every week it answers one question: **who can reach what, and should they?**

> **The AI recommends and investigates. Deterministic security controls enforce permissions.**

![The Sentinel overview](docs/screenshots/redesign/01-overview.png)

The dashboard uses Cabinet's own look: parchment sheets, a rust accent, a serif wordmark and Inter for everything you read twice. Inside Cabinet it follows Cabinet's light or dark theme. More views are in [`docs/screenshots/redesign`](docs/screenshots/redesign).

## The story it tells

Dana Levi moved from Finance to Engineering. Policy gave her seven days to lose her Finance access. Seven weeks later she still has write access to payroll, and she downloaded the payroll file after the deadline.

Sentinel finds it, shows the evidence, explains the risk in plain language, proposes the smallest fix (remove two group memberships), and waits. Only a named person with the right role can approve that exact plan. The engine then re-checks the approval, applies the change, runs six verification checks plus an independently written test suite, and records every step in a tamper-evident ledger.

All data is synthetic, from a made-up company called Northstar Logistics. Nothing connects to a real directory.

## What is in the box

| Deliverable | Where |
|---|---|
| Working application | This folder: a Cabinet with four agents, three scheduled jobs, an embedded dashboard and a Python engine |
| Architecture diagram | [`docs/architecture.png`](docs/architecture.png), [`docs/architecture.svg`](docs/architecture.svg), explained in [`docs/architecture.md`](docs/architecture.md) |
| Customer deployment guide | [`docs/deployment-guide.md`](docs/deployment-guide.md) |
| Security assessment | [`docs/security-assessment.md`](docs/security-assessment.md) |
| Explainer video (3:34, captions burned in) | Shared separately, because it is too large for the repo. Its subtitles are in [`docs/video/cabinet-sentinel-explainer.srt`](docs/video/cabinet-sentinel-explainer.srt) |
| Demo video script, with a voiceover timed to the video | [`docs/demo-script.md`](docs/demo-script.md) |

## Run it

You need Python 3.9 or newer and `make`. On a Mac, `xcode-select --install` provides both. Check everything at once with `make doctor`: it lists what is missing and how to install it.

### 1. In the terminal, no browser and no model

```bash
make reset            # synthetic company, scan, sample analyst reports
make scripted-demo    # the whole story with a simulated approval (this resets the demo first)
make check            # 90 tests and the dashboard seal check
```

### 2. The dashboard on its own

```bash
make reset
make serve            # http://127.0.0.1:8765/
```

Open the top finding, choose an eligible approver, tick the box and press Approve. Then apply it with `make apply`, or start the server with `AUTO_APPLY=1 make serve` and it applies after each decision. The server is a small local stand-in for the part of Cabinet the dashboard talks to.

### 3. Inside Cabinet

Needs Node.js 22 or newer (20 works with a warning) and a supported agent command line tool (Claude Code or Codex CLI) if you want the agents and scheduled jobs to run.

```bash
CABINET_TELEMETRY_DISABLED=1 npx cabinetai run     # from this folder
```

Open http://localhost:4000. This folder ships a small setup file (`.agents/.config/company.json`), so Cabinet skips its own setup wizard. You will still see two prompts: choose "Use default" for where to keep files, and press Skip on the short tour. Click `sentinel-dashboard` in the file tree to open the app. Opening its address directly does not render it. The Team page lists the four agents. The apply job is off by default; read the security assessment before you turn it on.

### 4. Browser tests (optional)

```bash
cd tests/ui && npm install && npx playwright install chromium && cd ../..
make ui-test
```

It works on a temporary copy and never touches this folder.

## What has been checked, and what has not

| Checked | How |
|---|---|
| Engine behaviour: scoring, plans, approvals, ledger, citation guard, verification, and that every command quoted in the agents' instructions parses and runs | 90 automated tests (`make test`), run on Python 3.11, 3.12, 3.13 and 3.14. Not run on 3.9, which is what a Mac may ship with. A static scan found no syntax newer than 3.7 |
| The full story, with no model | `make scripted-demo` |
| The dashboard, including hostile markup staying inert and a policy that blocks injected scripts | 26 browser checks (`make ui-test`), run on Linux with Chrome |
| Cabinet integration | Run on a real Cabinet v0.5.0 install: the agents, the skill and the three jobs were recognised, the dashboard loaded as an embedded app, an approval written by the dashboard was applied, verified and recorded. The engine was run directly for that step, not through the Lead agent. Screenshots are in `docs/screenshots` and show the previous dashboard design; the current design is in `docs/screenshots/redesign`. Their footer reads "Degraded", which is what Cabinet shows when no agent provider is signed in |

| Not checked | Why it matters |
|---|---|
| Any live agent run | No model login was available. The analyst reports in the demo are hand-written samples, and the dashboard labels them so |
| Prompt injection against a live model | The engine and dashboard are built so an agent cannot change a permission, but this has not been tried with a real model |
| Authenticated approvals | The approver is chosen from a list, not signed in. Cabinet has one optional shared password and no per-person sign-in |
| A real directory | There is no collector for Active Directory or Entra ID, and no write-back. `apply` changes JSON files |
| Scale | Run on 29 people, 30 groups and 261 events |
| macOS and Windows | Built and tested on Linux. The engine is standard library Python and should run anywhere, but that is unproven |

The full list, with what closes each item, is in [`docs/security-assessment.md`](docs/security-assessment.md).

## How it is organised

| Path | What it holds |
|---|---|
| `.agents/` | The four agents' instructions and the shared engine skill |
| `.jobs/` | Nightly review, weekly posture report, and the apply job (off by default) |
| `sentinel-dashboard/` | The dashboard: one HTML file with a sealed content security policy, plus its fonts (SIL Open Font License) so nothing loads from the internet. An embedded Cabinet app |
| `engine/` | The deterministic engine (about 2,500 lines, standard library only), a local dev server, and 90 tests |
| `config/` | Risk model, approver list, business continuity checks |
| `company/` | The synthetic directory the engine reads |
| `sentinel/` | Everything the engine and agents write: state, proposals, approvals, reports, ledger |
| `examples/reference-reports/` | The hand-written sample reports that `make reset` copies into place |
| `tests/ui/` | The browser test |
| `docs/` | Architecture, deployment guide, security assessment, demo script, explainer video, screenshots |

## Licence

Not chosen yet. Choose one before making this public.
