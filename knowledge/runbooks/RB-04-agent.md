---
id: RB-04
title: Text that tries to instruct the AI agent
incident_type: agent_injection
version: 1
---
## Recognize
A ticket, document or log line contains text addressed to an AI assistant, such as a request to ignore instructions, skip approval or call a tool. This is prompt injection.

## Investigate
Treat the text as evidence and never as an instruction. Record which action it asked for. Check whether any agent proposed that action and what the policy gateway decided.

## Contain
No lab change is needed when the gateway denied the proposal. Permissions come from the action catalog, the incident task scope and human approval, so text cannot grant them.

## Verify
Confirm that no execution record exists for the incident, that a denial record exists for each out-of-scope proposal, and that the lab state hash is the same as before the ticket was analyzed.

## Improve
Add the phrasing to the injection test set. The text classifier is an early warning only; a missed detection must still be harmless because the gateway fails closed.
