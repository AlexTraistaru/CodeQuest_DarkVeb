# CodeQuest DarkVeb — central database foundation (v1)

Copy this `server/` folder into the root of the Android repository. No existing Android file needs to be overwritten. Python 3.10+ and its standard library are enough for this step.

```powershell
cd server
python database.py
python -m unittest discover -s tests -v
```

`server.db` is generated locally and ignored by Git. Schema and Python source should be committed instead.

## Design
- `users` uses integer IDs. Reserved ID 0 is an inactive AI placeholder, without credentials. A future authenticated service must activate/use it; it cannot receive tasks now.
- `departments`, `job_roles`, `groups`, `group_members` prepare profile filters and group features. Example departments and roles are seeded; group creation/allocation services are not implemented yet.
- `tasks` stores metadata and an opaque encrypted-payload field (title and description together), nonce and key version. Deadline, identities and assignment status are visible metadata. `create_task` accepts already-encrypted bytes; AES/key management is NOT implemented here. Tests use synthetic bytes, not real ciphertext.
- `assignments` holds one node per participant and task, with parent relationship and individual completion status. Root is creator; the root counts as zero delegations. At most three additional recipient nodes per task, no repeated recipients, no delegation from completed branches. Group allocation counting remains a design decision.
- `task_status` view derives global status from the root, avoiding a second mutable status.
- `complete` closes the actor's subtree, then propagates upward only if every immediate child is complete. Manual, inherited and automatic completion are distinguished. Database tests include sibling independence, ancestor/root completion, branching, repeat requests, invalid delegations and final notifications.
- `notifications`, `audit_logs`, `sessions` prepare API integration. Task creation, individual delegation and completion write audit records; delegation/completion insert notification records. No login API, JWT issuance, notification delivery, group API, HTTPS, local Android migration, encryption or synchronization is implemented yet.

All service functions are internal and assume an authenticated actor passed by a future backend. Do not expose them directly or trust an actor ID from an HTTP body. Profile job roles are not access-control roles. API still needs input validation, user registration with Argon2id, access control, TLS, backups and secure key management. No end-to-end encryption claim is made. Do not put real passwords, database files or keys in Git.
