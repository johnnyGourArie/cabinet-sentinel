---
type: analysis
finding: FND-AC001-dlevi
generated_by: reference-example
date: 2026-11-06
---

# Dana Levi moved to Engineering but still holds the Finance payroll folder

## What happened
Dana Levi moved from Finance to Engineering on 2026-09-14 [EV-3d3b56]. Policy POL-AC-001 allows seven days to remove the Finance group memberships, so the deadline was 2026-09-21 [EV-c68ea0]. Dana is still a direct member of both GG-Finance-Payroll [EV-09f5a6] and GG-Finance-Reports [EV-d79235].

## Why it matters
Those two groups lead to the Finance Payroll folder with Modify rights, which holds Restricted data [EV-d09cf7], and to the Board Reports folder with Read rights, which holds Confidential data [EV-c53e22]. The engine scores this Critical, 100 out of 100. The biggest part of the score is the sensitivity of the payroll data. The time since the deadline and the fact that the access was used add the next largest parts.

## What the evidence shows
- The move happened 53 days before the snapshot [EV-3d3b56].
- Both memberships are direct, so removing Dana from the two groups removes the access [EV-09f5a6] [EV-d79235].
- There were three access events after the deadline, two reads and one download, between 2026-09-22 and 2026-10-21 [EV-4aa7d0].
- The download was the file 2026-Q3-payroll.xlsx, on 2026-10-02 at 09:14 UTC [EV-c928e3].

## What the evidence does not show
- Why the memberships were left in place. A missed removal and an unrecorded decision look identical in this data.
- What Dana did with the downloaded file, or whether Dana needed it for work. A download is an access event, not proof of misuse.
- What the two reads were for.

## What the proposed fix does
The plan removes Dana from GG-Finance-Payroll and GG-Finance-Reports. After it is applied, the engine checks that Dana can no longer reach the Finance Payroll or Board Reports folders, and that Dana still has working access to the Engineering wiki and the general shared resources. No other person loses access.

Two follow-ups are for people, not the engine. Security asks Dana and the manager whether the downloaded file is needed, and has it deleted or justified. The Finance data owner is told that Restricted and Confidential data was opened after the deadline.

## Questions for the approver
1. Is there any business reason Dana should keep either Finance group? If there is, the route is a time-limited exception with a named approver, not leaving the membership in place.
2. Who will follow up on the 2026-10-02 download [EV-c928e3]?
