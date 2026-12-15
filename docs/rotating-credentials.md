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

The main unit and each helper get their own `0700` runtime directory on `/run`. The job gets its path from `<PREFIX>_ROTATING_DIR` (`I17_ROTATING_DIR` with the default prefix). It only needs to write:

- `session/auth-session.json`: the CLI's working copy of those bytes. Create `session` with mode `0700`, keep the file private, and point the CLI at it so it stays on tmpfs.

The session format is UTF-8 JSON with `userKeyPassword`, an optional `cachePassword`, and `session`. The `session` object must have exactly `uid`, `accessToken`, and `refreshToken`, all non-empty strings with no whitespace. Other session formats are not supported. `jobctl shell` gets neither the rotating credential nor its directory. Starting the shell stops the main job and its helpers first; starting any of those units stops the shell first.

## What happens at stop

A root `ExecStopPost=` checks the session before the runtime directory is removed. It refuses malformed or oversized data, symlinks, hard links, non-regular files, and files or directories with the wrong owner or unsafe permissions. A missing session leaves the old seal alone. If the CLI needs a new login, stop the job and helpers and seed the credential again with `item17 seal`.

Before the job runs, a root hook records which seal supplied the credential systemd delivered. The job does not write a `loaded` file. At stop the hook leaves an unchanged session alone. It refuses to publish a refresh without a matching startup record or if an administrator or another run changed or removed the seal. Do not run two instances that might refresh the same session at once.

The hook preserves the existing seal's key mode and fixed TPM PCR policy. It leaves unsupported policies alone rather than substituting defaults. Before publishing, it checks the aggregate 1 MiB systemd budget against the other encrypted credentials declared in the unit and reserves 32 KiB for a fresh run token. It decrypts the new seal, compares its bytes and checks its policy before replacing the old one. The hook logs only its outcome, never a credential value. Plaintext is not written to the seal store. Use encrypted swap or turn swap off if plaintext from tmpfs or process memory must not reach disk.
