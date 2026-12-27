---
id: RB-08
title: Repository security settings changed
incident_type: repo_exposure
version: 1
scope: live
---
## Recognize
GitHub reports settings that differ from the ones you approved: a private repository became public, branch protection was removed, or a new deploy key, webhook or administrator appeared.

## Investigate
Open the repository on GitHub and look at Settings and the security log to see who made the change and when. Ask that person. An unknown deploy key or administrator is urgent.

## Contain
Undo the change on GitHub yourself. Remove keys, webhooks and people you do not recognize. If a private repository was public, even briefly, replace every password, token or key it contained. AegisAI only reads GitHub and cannot do this for you.

## Verify
Choose Check that it worked. AegisAI reads the settings from GitHub again and compares each changed one with the approved value.

## Roll back
If the change was intended, choose Accept the change and the new settings become the approved ones.
