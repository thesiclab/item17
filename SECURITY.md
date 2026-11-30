# Security policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |
| < 0.1   | no        |

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository ("Security" tab, "Report a vulnerability").
Do not open a public issue for a security problem. We are two people; we aim to acknowledge a report within 7 days
and to agree a fix and disclosure date with you after that. There is no bug bounty.

## Scope

In scope, anything that lets a job class do more than its manifest allows:

- a job uid reaching another job's files, the operator's files, or any credential;
- getting past the gate's fixed verbs, the mint's checks (caller, unit, manifest, replay, pid reuse), the token's
  scope, or the nft rule on the gate-to-agentgateway hop;
- a job reaching the network outside the chain (except the exceptions its manifest states);
- a generated unit, nft table or sysusers file that is weaker than the manifest says;
- a root subcommand's script that changes something its printed plan did not name, or an undo that leaves state
  behind silently.

Out of scope:

- the operator. The interactive session keeps sudo by design; the secret guard and the egress lock are tripwires
  against the operator's own units, not boundaries (see docs/limits.md);
- bugs in agentgateway, systemd, the kernel or the model provider (report those upstream; tell us if the framework
  should work around one);
- a site package's own adapters (they live in the user's repository).
