# Item 17

Item 17 gives an operator and unattended jobs controlled access to external services without handing them the services' credentials. It installs no doors, jobs, or service credentials by default.

## Beta software

This software is in beta. It may contain bugs, behave unexpectedly, or change between releases. Using it may interrupt your work or cause data loss. Test it in an isolated environment with non-sensitive data, keep backups, and don’t rely on it for critical workloads.

Item 17 has not undergone an independent external security audit. Do not treat its isolation features as a guarantee of security.

The software is provided “as is” under the open-source [license](LICENSE) included with this release. We don’t promise that it will be error-free, secure, or suitable for your particular use. The license explains the warranty disclaimers and limits on liability for losses arising from use of the software, to the extent permitted by applicable law.

This notice does not change your open-source license rights, limit rights or remedies that the law does not allow us to limit, or override commitments in a separate written agreement.

## Quick start

1. [Install Item 17 standalone or with an agent](docs/trailcam-native.md).
2. [Define and install a door](docs/doors.md) for a service you want to reach.
3. [Grant a job access](docs/agent-jobs.md) to the rows it needs, or allow the operator to use the door interactively. For an always-on job, write its enrollment TEST to run before the service starts.
4. Use [approvals](docs/approve.md) to govern sensitive operations. [Sas mode](docs/sas-mode.md) is a separate, temporary operator lease.

## Optional job model default

To supply a default to model-aware job commands, set it in the trusted `site.toml`:

```toml
[models]
default = "example/model-v2"
```

With site prefix `lab`, generated job and TEST units receive `LAB_MODEL`. An explicit `LAB_MODEL` in the job’s `[environment]` takes its place. An agent runner should read `LAB_AGENT_MODEL` (the job’s `[agent].model`) before `LAB_MODEL`. Watch jobs do not inherit the site default. Bare model IDs remain valid for runners that use them.

No migration is required. To opt in or roll back, add or remove `[models].default` and regenerate each affected **installed** class with [`klass add job.toml --replace`](docs/agent-jobs.md#change-jobs-and-doors). Item 17 only passes the name: it does not select a different engine, grant access to a provider or retry with another model.

## Requirements

Item 17 native currently runs only on x86_64 (amd64) Linux. ARM64 is not supported. Trailcam can run on ARM64 without Item 17. See the [installation guide](docs/trailcam-native.md) for the other requirements.

## Door templates

Door templates are distributed separately. Review a template's destination, credential reference, caller grants, and rows before installing it.

Before publishing changes, run `tools/scrub-check --allow tools/scrub-allow.txt .` to check for private data.
