---
id: RB-05
title: Access, approval and evidence policy
incident_type: general
version: 1
---
## Approval
Every state-changing lab action needs approval from a responder or administrator. Approval is tied to a hash of the exact action, target, parameters, policy version, expiry and observed lab state. If any of those change, the approval is void and a new review is required.

## Protected accounts
The reporting service account is protected. Automated and proposed actions against it are denied by policy.

## Resolution
An incident is resolved only after independent verification checks pass against real lab state. A successful command, or a statement from a model, is not verification.

## Evidence
Every claim in an investigation must cite an event or detection identifier. Uncited claims are removed. Anomaly scores rank unusual activity and are not a probability of compromise.
