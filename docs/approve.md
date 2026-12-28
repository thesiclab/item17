# Approvals

A matching [door row](doors.md) sets the approval floor for the request:

| Tier | Requirement |
| --- | --- |
| Free | No approval after the caller and row checks pass. |
| Window | An active operator-approved window. |
| Touch | A signed approval for that request, even during a window. |

A pending request has not been sent upstream. Review the operation and caller before approving. Touch binds approval to the request, including its method, target, and body; changing the request requires a new approval. A grant can be consumed once. Expiry or lock-up ends approval authority; lock-up closes the window.

A root service can ask for a Touch of its own on the approval socket. Only uid 0 may call these two operations:

| Operation | Body | Result |
| --- | --- | --- |
| `root/ask` | `action`, `args_sha256`, `summary` (1 to 12 lines; the first is the title) | Parks one Touch and returns its `request` ID. |
| `root/use` | `request`, `args_sha256` | Spends the approved request once. Any other digest is refused. |

`status` tells whether the request was approved. An open window never covers it, and it always needs a touch of its own.

[Sas mode](sas-mode.md) is separate. An active Sas lease does not satisfy a door's Window or Touch requirement.
