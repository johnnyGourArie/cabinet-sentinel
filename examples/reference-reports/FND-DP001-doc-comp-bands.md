---
type: analysis
finding: FND-DP001-doc-comp-bands
generated_by: reference-example
date: 2026-11-06
---

# A salary document is labelled Internal and sits where 28 people can open it

## What is exposed
The file Q3-comp-bands.xlsx. A DLP scan found salary data in it and says it needs Confidential protection or higher [EV-314c69]. It is labelled Internal and stored in the Company Shared Folder, which is also classed Internal [EV-eb82e0].

## Who can reach it
28 active people can reach the Company Shared Folder, because its access list grants the all-staff group access [EV-84e376]. By department that is Engineering 6, Executive 1, Finance 5, HR 3, IT 1, Marketing 2, Sales 3, Security 2 and Support 5 [EV-84e376]. Only 3 of the 28 are in HR, the owning department.

## Who has already opened it
The log shows 3 access events by people outside HR, from gavni, nlevy and tshapira. The first was on 2026-10-12 and the latest on 2026-11-02 [EV-1f9290].

## What the evidence does not show
- Whether those three had a reason to open the file, for example a manager reviewing pay for a team.
- Whether anyone copied the file elsewhere. The evidence lists opens, not copies.
- Whether the DLP result is right. A scan can misjudge what a file contains, so the HR owner should confirm the file really holds salary data [EV-314c69].

## What the proposed fix does
Two steps. The label changes from Internal to Confidential. The file moves from the Company Shared Folder to the HR Compensation folder, which is a Confidential folder owned by HR. After that, access to the file follows the HR folder's access list instead of the all-staff group.

One follow-up is for a person, not the engine: the data owner checks who outside HR opened the file [EV-1f9290] and decides what to do about it.

## Questions for the data owner
1. Is the Q3 compensation file meant to be visible to HR only?
2. Who should ask gavni, nlevy and tshapira why they opened it, and is that needed?
