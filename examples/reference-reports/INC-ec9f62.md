---
type: incident
incident: INC-ec9f62
generated_by: reference-example
date: 2026-11-06
---

# A leaver's AI agent still reads customer data and has no accountable owner

## The short version
Tom Weiss left and his account was disabled on 2026-08-20 [EV-5474e2]. He is still the registered owner of the Support Summarizer Agent [EV-5170dc], so the agent has had no active owner since then [EV-26a4b7]. The agent can read a Restricted customer folder that policy forbids for AI agents [EV-e4975e], and it was still doing so on 2026-11-05 [EV-c9f9f3]. Each finding is modest alone. Together they describe a process gap: a person left and nobody picked up what he owned.

## Timeline
- 2026-07-02: the agent's permissions were last changed [EV-d18dc0].
- 2026-08-20: Tom Weiss's account was disabled [EV-5474e2].
- 2026-08-21: the deadline to remove his group memberships [EV-b14b46].
- 2026-09-06: the first read of the customer folder in the access log [EV-c9f9f3].
- 2026-11-05: the most recent logged read [EV-c9f9f3].

## How the findings connect
- FND-AC003-tweiss and FND-AI001-svc-ai-support-summarizer meet at one fact: Tom is the registered owner of the agent [EV-5170dc] [EV-49c668]. Cleaning up the leaver and giving the agent an owner are the same loose end.
- FND-AI001-svc-ai-support-summarizer and FND-AI002-svc-ai-support-summarizer are about one agent. The agent with no owner is the one that can reach the Restricted folder [EV-7b5a52] [EV-e4975e].

## What the evidence shows
- Tom Weiss is still in GG-Sales-Leads and GG-Support-Automation, although the policy required removal by 2026-08-21 [EV-f85d42] [EV-26a8e4] [EV-b14b46].
- His account has no access events since it was disabled [EV-b7d46b].
- The agent's last access review was 170 days ago, where the policy asks for one every 90 days [EV-516422].
- The log holds 61 reads of the Restricted folder by the agent, and the first logged read comes after Tom left [EV-c9f9f3] [EV-5474e2].

## What it suggests but does not show
- Concern: nobody is watching what the agent reads or produces, because the person who would have is gone. The evidence shows there is no active owner. It does not show that anything has gone wrong.
- Concern: the log may not cover the whole period. The first logged read is 2026-09-06 although the permissions changed on 2026-07-02, so earlier reads are unknown [EV-c9f9f3] [EV-d18dc0].
- Concern: Tom's remaining group memberships. The evidence shows no use since his account was disabled, so this is a housekeeping risk, not active misuse [EV-b7d46b].

## What to check by hand
1. Lena Orr, Head of Support, confirms whether she accepts ownership of the agent and completes its access review within 5 business days.
2. The new owner writes down why the agent needs the customer data before anyone requests an exception.
3. Make sure the agent's ownership has been reassigned before the leaver's remaining access is removed. The plan for FND-AC003-tweiss asks for this order, and the plan for FND-AI001-svc-ai-support-summarizer does the reassignment once it is approved.

## Order of action
1. FND-AI002-svc-ai-support-summarizer first. It is the only finding where data is being read now, and it has the highest score. Noa Peled or Lena Orr can approve it.
2. FND-AI001-svc-ai-support-summarizer next. Only Noa Peled can approve it, because the engine marks Lena Orr as not eligible: she would become the new owner, which is a conflict of interest. Until the agent has an owner, nobody can file an exception for it.
3. FND-AC003-tweiss last, once the agent has a new owner.
