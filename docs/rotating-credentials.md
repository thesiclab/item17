# Rotating job credentials

Some CLIs use a refresh token only once. When the CLI refreshes its session, the old sealed copy stops working. A job can ask Item 17 to seal the session it leaves behind, even if the job itself exits with an error.

## Turn it on

In the root-owned `site.toml`, list the credential in `[credentials] raw` and map its name to its one job class in `[credentials] rotating`. The map defaults to empty.

```toml
[credentials]
raw = ["cli-session"]
rotating = { cli-session = "example-job" }
```

List `cli-session` in the job manifest's `[credentials] raw`. Seed it with `item17 seal cli-session --for class:example-job`, then install or regenerate the class. The class and all its helpers must run root-owned framework code. There can be only one rotating credential per class. A custom stop command, site-owned unit, or service ingress is not supported for that class.

## What the job writes

The main unit and each helper get their own `0700` runtime directory on `/run`. The job gets its path from `<PREFIX>_ROTATING_DIR` (`I17_ROTATING_DIR` with the default prefix). These are the paths inside that directory:

- `loaded`: the exact bytes the job copied from `$CREDENTIALS_DIRECTORY/cli-session`. Keep this file unchanged.
- `session/auth-session.json`: the CLI's working copy of those bytes. Create `session` with mode `0700`, keep the file private, and point the CLI at it so it stays on tmpfs.

The session format is UTF-8 JSON with `userKeyPassword`, an optional `cachePassword`, and `session`. The `session` object must have exactly `uid`, `accessToken`, and `refreshToken`, all non-empty strings with no whitespace. Other session formats are not supported. `jobctl shell` gets neither the rotating credential nor its directory: it has no re-seal hook.

## What happens at stop

A root `ExecStopPost=` checks the session before the runtime directory is removed. It refuses malformed or oversized data, symlinks, hard links, non-regular files, and files or directories with the wrong owner or unsafe permissions. A missing session leaves the old seal alone. If the CLI needs a new login, stop the job and helpers and seed the credential again with `item17 seal`.

The hook leaves the seal alone when the working session has the same bytes as `loaded` or when the same value is already sealed. It locks the class's seal directory while comparing and writing. If the seal changed since the job loaded it, the hook refuses to overwrite it with a different value. Do not run two instances that might refresh the same session at once.

Like `item17 seal`, it uses `systemd-creds` with the host key plus TPM2 when available, or the host key alone otherwise. It decrypts the new seal and compares the bytes before replacing the old one. The hook logs only its outcome, never a credential value. Plaintext is not written to the seal store. Use encrypted swap or turn swap off if plaintext from tmpfs or process memory must not reach disk.
