# Credential status provider

The optional credential indicator reports the state of a local credential-mode authority. It does not grant, extend or revoke access. It is not proof that a particular caller can use a credential.

## Install

On a systemd host, generate a bundle with the reviewed provider and the primary group of the `[operator].user` login:

```sh
tools/item17 install-credential-status --site site.toml \
  --provider /path/to/provider.py --client-gid "$(id -g operator)"
```

Stage the reviewed bundle in a root-only directory with trusted ancestors and verify its digest before running `run.sh` as root. Do not run a root script from a writable checkout. The installer refuses to overwrite existing files, records undo first and tests the socket as the client user. It samples the provider under a separate unprivileged identity. Use `--simulate --root DIR` to exercise the installer in an empty temporary root.

There is no provider key in `site.toml`. With no authority, omit `--provider`. The socket returns no data and the footer says **Status unavailable**. To attach an authority later, install the reviewed provider at `/usr/local/lib/item17-credential-status/provider.py`, owned by root with mode `0644`, and restart `trailcam-credential-status.service`. Remove a separately added provider before running the installer's undo.

## Site adapter interface

The provider is trusted Python code. Export a callable `read_observation()` with no required arguments. It must sample the local authority on every call, never read client input and never grant or extend access. Return `None` if state is unknown, stale or unverified. For a verified state return a dictionary with these fields:

| Field | Value |
| --- | --- |
| `mode` | `active` or `locked` |
| `seconds_left` | Integer from 1 to 86400 for `active`; `None` for `locked` |
| `valid_for_ms` | Positive integer bounded by the authority's freshness and, when active, its actual expiry |

The reader runs as a separate systemd dynamic user without capabilities. It cannot create sockets or connect to an authorization service. It bounds each observation call to 100 ms, rejects invalid or expired observations, and caps validity at five seconds before accounting for elapsed time. It never returns an earlier observation when a new read fails.

Connect to `/run/trailcam-credential-status/status.sock`, send nothing and read one JSON object to EOF. The socket is owned by root and the client group, mode `0660`. An empty reply means unknown, not locked.

## Built-in Sas provider

The native Trailcam installer supplies the framework's built-in provider. It fills in the local [Sas](sas-mode.md) status path from the site prefix. The provider reads the published lease; it does not contact the broker or read vault contents.

The lease must be a regular root-owned file under root-owned directories, with no writable group or other permission. The provider checks the record format, the current boot ID, and the heartbeat and deadline against the boot clock. An active observation needs a heartbeat less than 30 seconds old and an unexpired lease. It reports `locked` when the record cannot prove Sas is active. That is specific to the Sas lease contract. For a different broker, do not assume a missing record proves the broker has stopped; verify that independently before reporting `locked`.
