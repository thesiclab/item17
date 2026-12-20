# Item 17

Item 17 gives an operator and unattended jobs controlled access to external services without handing them the services' credentials. It installs no doors, jobs, or service credentials by default.

1. [Install Item 17 standalone or with an agent](docs/trailcam-native.md).
2. [Define and install a door](docs/doors.md) for a service you want to reach.
3. [Grant a job access](docs/agent-jobs.md) to the rows it needs, or allow the operator to use the door interactively.
4. Use [approvals](docs/approve.md) to govern sensitive operations. [Sas mode](docs/sas-mode.md) is a separate, temporary operator lease.

## Requirements

Item 17 native currently runs only on x86_64 (amd64) Linux. ARM64 is not supported. Trailcam can run on ARM64 without Item 17. See the [installation guide](docs/trailcam-native.md) for the other requirements.

## Door templates

Door templates are distributed separately. Review a template's destination, credential reference, caller grants, and rows before installing it.

Before publishing changes, run `tools/scrub-check --allow tools/scrub-allow.txt .` to check for private data.
