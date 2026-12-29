# Run one approved script as root

The agent can ask for one script to run as root. A model reviews it, you read it and approve it, and it runs once.
The agent never gets root itself. This is an opt-in add-on: installing Item 17 alone does not install it.

## How it goes

1. The agent sends a bundle: a name, a reason, a script and its undo.
2. The runner keeps its own copy. Only those bytes can ever run.
3. The reviewer job asks a model once. A script that fails the review never reaches you.
4. You get one approval. The approval page shows the review, the whole script and the undo under
   **Read exactly what you approve**. The approval covers exactly that text.
5. After your touch the script runs once. An open window never covers it.
6. The undo was reviewed with the script. Running it needs its own touch.

The review is advice, not a wall: a model can be fooled. **You are the check, so read the script before you touch.**
The YubiKey also works without opening the page.

An approved script is root and can do anything. Its time limit (30 minutes) and private folders only stop accidents.

## Install

You need Item 17 from this same release, [approvals](../../../docs/approve.md) with an enrolled key, and a door to a
model that speaks the Anthropic Messages API. That door must list `job:script-review` in its `users`. The job uses a
door named `anthropic`; to use another door or model, edit `examples/classes/script-review/job.toml` first.

As root, extract the verified release archive under `/root` with `umask 022` and
`tar --no-same-owner --no-same-permissions -xf item17-native.tar`. Then run this in `framework/addons/scripts`:

```sh
./install.sh install --operator LOGIN --prefix NAME
```

`NAME` is the name of your Item 17 install; leave `--prefix` out for `trailcam`. The installer shows its plan and asks
once. At the end it runs one harmless script as a test, which waits for your touch. If a step fails, everything but
the run records is removed again.

## Use it

The agent's session uses the door:

| Call | What it does |
| --- | --- |
| `item17-door scripts POST /submit < bundle.json` | Sends a bundle and returns its run. |
| `item17-door scripts GET /runs` | Shows the newest 20 runs. |
| `echo '{"run": "ID"}' \| item17-door scripts POST /undo` | Asks for the undo of a run. |

A bundle is a JSON file with exactly these four texts, at most 128 KiB:

```json
{
  "name": "add-motd",
  "why": "greet people who log in",
  "script": "cp -a /etc/motd \"$ITEM17_STATE/motd\"\necho hello > /etc/motd\n",
  "undo": "cp -a \"$ITEM17_STATE/motd\" /etc/motd\n"
}
```

- Script and undo share the private folder `$ITEM17_STATE`. Save old values there.
- If there is nothing to undo, write `none` and the reason.
- Never put a key or password in a script. The agent, the reviewer and the model would see it.
- One script at a time. Until it has ended, another one gets `409`.

| State | Meaning |
| --- | --- |
| `reviewing` | The reviewer has not answered yet. |
| `waiting` | It waits for your touch. |
| `starting` | It is running. |
| `done` | It ended with exit code 0. |
| `failed` | It ended with another exit code, a signal or the time limit. |
| `unknown` | The runner did not see how it ended, or whether it started. Look at the machine. |
| `refused` | It did not run. `reason` says why. |

After `done`, `failed` and `unknown` you can ask for the undo. Nothing ever runs again by itself.

## Records, backup and monitoring

Each run has a folder in `/var/lib/NAME-scripts`, readable only by root: the bundle, the result and the first 1 MiB of
output. Back that folder up. `GET /runs` gives the agent the last 20 lines of the output. Watch `NAME-scripts.service`,
and look at every run that ends `failed` or `unknown`.

## Remove

```sh
/usr/local/lib/NAME-scripts/install.sh uninstall --operator LOGIN --prefix NAME
```

It refuses while a script runs. It removes the door, the runner, the reviewer job and the code, and keeps the run
records. Do this before you uninstall Item 17.
