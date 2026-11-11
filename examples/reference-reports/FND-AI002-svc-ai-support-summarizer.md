---
type: analysis
finding: FND-AI002-svc-ai-support-summarizer
generated_by: reference-example
date: 2026-11-06
---

# The Support Summarizer Agent reads a Restricted customer folder that policy forbids for AI agents

## What happened
The Support Summarizer Agent is a member of the DL-Cust-PII-RO group, which gives it read access to the Customer-Data folder. That folder holds Restricted data [EV-e4975e]. POL-AI-002 says AI agents may not read Restricted data without an approved exception [EV-8c9cf9]. The agent's permissions were last changed on 2026-07-02 [EV-d18dc0].

## Why it matters
The access is in use, not just available: the log shows 61 reads between 2026-09-06 and 2026-11-05 [EV-c9f9f3]. That is consistent with the nightly schedule in the agent's registered purpose [EV-49c668]. An AI agent acts without a person watching each step, which the engine counts as extra risk. The engine scores this Critical, 95 out of 100. The biggest part of the score is the sensitivity of the data, followed by the time out of policy and the use.

## What the evidence shows
- The access is read-only, through one group, to one Restricted folder [EV-e4975e].
- The policy gives AI agents no access to Restricted data unless an exception was approved [EV-8c9cf9].
- The log holds 61 read events since the last permission change [EV-c9f9f3].

## What the evidence does not show
- Whether the agent needs this folder to do its job. Its registered purpose is to summarise support tickets every night [EV-49c668], which may or may not require customer records.
- Whether anything the agent read ended up in a summary or left the folder. The log records reads only.
- How far back the access log goes. The first logged read is 2026-09-06 [EV-c9f9f3], although the permissions changed on 2026-07-02 [EV-d18dc0], so earlier reads may exist that the log does not hold.

## What the proposed fix does
The plan removes svc-ai-support-summarizer from DL-Cust-PII-RO. The agent can then no longer read the Customer-Data folder, and it keeps its access to the Support knowledge base. If the agent really needs the customer data, the plan asks for a time-limited exception with a named approver and an expiry date, and asks the agent's owner to write down why the agent needs it first.

This agent currently has no active owner (see FND-AI001-svc-ai-support-summarizer), which affects who can make that request.

## Questions for the approver
1. Does the nightly ticket summary need the customer folder? If it does, who will own the exception request while the agent has no owner [EV-49c668]?
2. Should the removal wait for a new owner, or happen now? The agent reads the folder on its schedule, with the latest logged read on 2026-11-05 [EV-c9f9f3].
