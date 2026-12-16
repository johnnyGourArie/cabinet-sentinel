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
make check            # 126 engine tests, the live-run tests and the dashboard seal check
```

### 2. The dashboard on its own

```bash
make reset
make serve            # http://127.0.0.1:8765/
```

Open the top finding, choose an eligible approver, tick the box and press Approve. Then apply it with `make apply`, or start the server with `AUTO_APPLY=1 make serve` and it applies after each decision. The server is a small local stand-in for the part of Cabinet the dashboard talks to.

### 3. A live agent run on a real Claude model

The same four agents, running on Claude through the Anthropic API instead of inside Cabinet. The lead reads the scan and hands each finding to the right analyst. The analysts read the engine's evidence and write their reports. Every report goes through the engine's citation check. The run ends with every fix still waiting for a human, because the agents have no tool that can apply or approve anything.

You need Python 3.10 or newer (the Anthropic SDK needs it) and an API key from the [Anthropic Console](https://console.anthropic.com). Keep the key on your own computer.

```bash
make live-setup                       # once: a local .venv with the Anthropic SDK
export ANTHROPIC_API_KEY=...          # or: ant auth login
make live-demo                        # fresh company and scan, then the whole team
make live-demo ONLY=FND-AC001-dlevi   # one analyst on one finding, quicker
make serve                            # see the reports in the dashboard, labelled AI-written
```

If `python3` on your Mac is older than 3.10, run `make live-setup PY=python3.12` (any 3.10 or newer). Like `make reset`, a live run rewrites `sentinel/`. Run `make reset` to go back to the hand-written samples.

What to watch for in the terminal:

- The lead lists the findings and dispatches them in parallel. A wrong hand-off (for example a document finding sent to the identity analyst) is refused by the runner, not by the model.
- Each analyst calls `show_finding` and `timeline`, then `submit_report`. The runner chooses where the file goes and runs `check-report` on it. A report that cites evidence that does not exist comes back as FAIL and the analyst has to fix it.
- The incident investigator goes last and builds on the analysts' reports.
- At the end: the lead's summary, the citation check on every report, the token count and an estimated cost (Opus 5.5 at $4 / $20 per million input / output tokens, as of this writing). Transcripts of every agent go to `scratch/live-runs/`, which git ignores.

The code is in `live/`, outside `engine/`, so the engine stays standard library only. `make test-live` runs its tests with a scripted stand-in for the model, no key and no network.

### 4. Inside Cabinet

Needs Node.js 22 or newer (20 works with a warning) and a supported agent command line tool (Claude Code or Codex CLI) if you want the agents and scheduled jobs to run.

```bash
CABINET_TELEMETRY_DISABLED=1 npx cabinetai run     # from this folder
```

Open http://localhost:4000. This folder ships a small setup file (`.agents/.config/company.json`), so Cabinet skips its own setup wizard. You will still see two prompts: choose "Use default" for where to keep files, and press Skip on the short tour. Click `sentinel-dashboard` in the file tree to open the app. Opening its address directly does not render it. The Team page lists the four agents. The apply job is off by default; read the security assessment before you turn it on.

### 5. Browser tests (optional)

```bash
cd tests/ui && npm install && npx playwright install chromium && cd ../..
make ui-test
```

It works on a temporary copy and never touches this folder.

## How it is organised

| Path | What it holds |
|---|---|
| `.agents/` | The four agents' instructions and the shared engine skill |
| `.jobs/` | Nightly review, weekly posture report, and the apply job (off by default) |
| `sentinel-dashboard/` | The dashboard: one HTML file with a sealed content security policy, plus its fonts (SIL Open Font License) so nothing loads from the internet. An embedded Cabinet app |
| `engine/` | The deterministic engine (about 2,500 lines, standard library only), a local dev server, and 126 tests |
| `live/` | The live agent run: the agents on a real Claude model through the Anthropic API, with engine-only tools and offline tests |
| `config/` | Risk model, approver list, business continuity checks |
| `company/` | The synthetic directory the engine reads |
| `sentinel/` | Everything the engine and agents write: state, proposals, approvals, reports, ledger |
| `examples/reference-reports/` | The hand-written sample reports that `make reset` copies into place |
| `tests/ui/` | The browser test |
| `docs/` | Architecture, deployment guide, security assessment, demo script, explainer video, screenshots |

## Licence

Not chosen yet. Choose one before making this public.
