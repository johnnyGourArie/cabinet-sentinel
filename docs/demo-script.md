# Demo video script

One case, told start to finish: **Dana Levi moved from Finance to Engineering and kept her access to payroll.** Everything on screen is synthetic data from a made-up company, Northstar Logistics.

The point of the video is the closing line. Everything before it is the evidence.

## The finished video

The explainer video, `cabinet-sentinel-explainer.mp4`, is shared separately from the repo because of its size. It is a 3 minute 34 second explainer, 1440 by 900 at 30 frames per second, with no sound. Captions are burned in, and the same captions are in [`cabinet-sentinel-explainer.srt`](video/cabinet-sentinel-explainer.srt) for players and upload sites that want a subtitle file.

How it was made, so you can say it accurately:

- The dashboard scenes were recorded from a freshly reset copy of this folder, served by the local dev server (`make serve`), with a scripted browser. The cursor ring and the captions were added on top of the page. Nothing in the dashboard was staged.
- The approval in the video was made through the dashboard. The terminal panel shows the real output of `make apply` from that run: two removals, six verification checks, the regression suite and the ledger check.
- The two Cabinet scenes (the Cabinet home screen and the Team page) come from the earlier draft recording made in Cabinet v0.5.0. They were not re-recorded, so the dashboard itself is never shown inside Cabinet's frame in this cut. The title card says so.
- The analyst explanation is the hand-written sample. The video says so twice.

## Voiceover, timed to the video

Read it over the silent video, or use it as the narration for a live take. Each line fits its slot at a calm pace, about two and a half words a second.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Title card | Cabinet Sentinel. An AI security team that runs inside Cabinet. |
| 0:05 | Cabinet home, the file tree, a click on `sentinel-dashboard` | Sentinel lives inside Cabinet: four agents, three scheduled jobs, and this dashboard. All of the data is synthetic. |
| 0:12 | Overview: "6 findings need a decision" | Every night it asks one question: who can reach what, and should they? |
| 0:18 | Cursor on "Start here" | Today there are seven open findings, and six are waiting for a person to decide. |
| 0:24 | "Where every finding stands", the four steps | Four steps: the engine detects, agents explain, a person decides, and the engine applies and verifies. The agents never touch access. |
| 0:33 | Posture index card, 41 of 100 | The posture index is 41 out of 100. Each open finding subtracts points by severity, so it only rises when something is actually fixed. |
| 0:42 | Findings tab, a risk tooltip, the Critical filter | On the findings page, each one has a severity, a risk score you can check by hand, and a stage. Let's open the top one. |
| 0:53 | Dana's finding opens | Dana Levi moved from Finance to Engineering. Nearly eight weeks later, she is still in two Finance groups. |
| 0:59 | The stepper: detected, explained, waiting for a person | The stepper shows where this stands: detected, explained, and now waiting for a person. |
| 1:05 | "Why this score", the five factors | Risk is 100, and every point has a name: restricted data, past the deadline, used after it, modify rights, and one download. No model guessed this. |
| 1:16 | Evidence, one record opened to its raw data | Each fact is a record with an evidence ID, a source, and the raw data. |
| 1:22 | Analyst explanation, a citation tooltip | The analyst's explanation cites those IDs, and a guard rejects any made-up citation. |
| 1:27 | "Hand-written sample, not model output" tag | This explanation is a hand-written sample, and the page says so. In Cabinet, the Identity Analyst writes it. |
| 1:34 | Proposed fix and predicted result | The fix is the smallest one: remove Dana from two groups. It was simulated first, so nobody else loses access. |
| 1:42 | Who can decide | Only two people can approve: Noa Peled, the CISO, and Ron Tal, the CFO who owns Finance data. The IT admin cannot. |
| 1:51 | Choosing Noa Peled, a comment, the review box, Approve | I approve as Noa, with a comment. The approval is bound to this plan's hash, so if the plan changes, it stops working. |
| 2:01 | "Approval by Noa Peled is waiting for the engine" | Saved, but nothing has changed yet. The engine checks the approval first. |
| 2:07 | Terminal: `make apply`, the two removals | Now the engine applies it: exactly the two removals in the plan. |
| 2:13 | Terminal: PASS V1 to V6 | Six checks pass. The finding is gone, nothing new appeared, and Dana keeps the access she still needs. |
| 2:21 | Terminal: regression suite, ledger OK | A second test suite, written separately, agrees. The ledger chain is intact. |
| 2:28 | "Fixed and verified", every step done, the six checks | Back on the finding, every step is done. The Finance access is gone, and Dana can still use the engineering wiki. |
| 2:40 | Overview: 56 of 100, "+15 from 1 verified fix" | The posture index rises from 41 to 56, and seven open findings became six. |
| 2:49 | A flip to the dark theme and back | It comes in light and dark, in Cabinet's warm palette. |
| 2:57 | Audit trail: ledger intact, the hash chain | Every step lands in a ledger where each entry carries the hash of the one before: opened, planned, approved, applied, verified. Change one line, and the chain breaks at that line. |
| 3:11 | How it works, then "Honest limits of this prototype" | What it doesn't do yet: approvers pick their name instead of signing in, the directory is synthetic, and no agent has run live. |
| 3:21 | Cabinet's Team page | This is the team in Cabinet: a lead and three analysts. They explain. They never change a permission. |
| 3:27 | End card | The goal is not just to deploy AI agents. It is to make sure enterprises can understand, control and trust them. |

## Recording a live take inside Cabinet

Use this when you want the dashboard shown inside Cabinet's own frame, with your voice.

1. From the cabinet folder, run `make reset`. This puts the demo back to its starting position, with Dana's finding waiting for a decision.
2. Start Cabinet with `CABINET_TELEMETRY_DISABLED=1 npx cabinetai run` and finish its first-run steps. Open `sentinel-dashboard` by clicking it in the file tree. Opening its address directly does not render it.
3. Set the browser to about 1440 by 900 and hide bookmarks. The dashboard follows Cabinet's theme: use Cabinet's light "Cabinet" theme so it matches the finished video.
4. Open a terminal in the cabinet folder, ready for `make apply`.
5. Decide how to show the analyst's explanation. Read "Two ways to show the analyst" below before you say anything about it on camera.
6. If anything goes wrong while recording, `make scripted-demo` replays the whole story in the terminal with no browser.

The order of the live take is the order of the table above. Where the dashboard has a shortcut, use it: "Start here" then **Review** on the Overview opens Dana's finding, and **Go to decision** in the finding's header jumps to the approval form.

### Two ways to show the analyst

The explanation in the demo state is a **hand-written sample**. The dashboard labels it that way. It exists so the product can be seen without a model login.

- **Say it plainly (works today).** Use the line in the script that calls it a sample. This is true and it costs nothing.
- **Run the agents first (only if it really works for you).** Ask Sentinel Lead in Cabinet to run the access review, wait for the Identity Analyst's report, check that the dashboard no longer says "sample", and then say "the Identity Analyst wrote this". Do this only if you have watched it happen. A live agent run has not been tested in this project.

## Why the script is shaped this way

- It opens on the question, not the technology. A forward deployed engineer's job is to start from the customer's problem.
- The rule is stated once, early, and then shown rather than repeated: the agent explains, the engine enforces, a person decides.
- Every number said aloud comes from the engine's own output. Nothing is estimated.
- The limits are in the video, in your voice, before anyone has to find them.

## Facts you can say with confidence, once you have seen them yourself

Run each one on your own machine before you say it on camera.

- 90 automated tests pass (`make check`).
- The whole story replays with no model login (`make scripted-demo`).
- 26 browser checks pass on the dashboard, including hostile text staying inert (`make ui-test`).
- Every claim on the dashboard's "Controls that are implemented and tested" card has a unit test behind it.
- The dashboard loads nothing from the internet. Its fonts ship beside it, and its content security policy only allows its own files.
- In a real Cabinet v0.5.0 install during the build, an approval written by the dashboard was applied, verified and recorded. The engine was run directly for the apply step, not through the Lead agent. That run used the previous dashboard design.

## Facts you should not say

- That the agents were run live and checked against real tasks. Not tested.
- That it works with Active Directory or Entra ID. There is no connector yet.
- That approvals are authenticated. They are not.
- That it handles prompt injection. Untested.
- That it scales. It has been run on 29 people and 261 events.
- That the redesigned dashboard was recorded inside Cabinet. In the finished video it was recorded with the local dev server.

## If you are asked to cut it down to two minutes

Keep 0:00 to 0:24, 0:53 to 1:16, 1:42 to 2:21, and the end card. Drop the posture card, the evidence detail, the ledger and the theme flip, and say the limits in one sentence.
