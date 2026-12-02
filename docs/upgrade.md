# The upgrade gate's verb table

An upgrade path for a host has two halves. On the box that runs the framework, an upgrade adapter turns a
proposal ("move this container to that digest on that host") into one approval message, and a person's approval
into one fixed verb sent to that host over ssh. On the host, a gate (the forced command of the adapter's ssh key)
parses the string, checks it again and runs the one change it names, with a TEST after it and an undo when the TEST
fails.

Both halves read the same table: `common/upgrade_verbs.py`. It is pure (standard library `re` and `time`, no I/O),
so a site copies it to its hosts byte for byte next to the gate, and both test suites run against the same file.
Tests: `tests/test_upgrade_verbs.py`.

This page covers the table. The adapter, the host gate and their install examples are not in the repository yet;
this page grows with them.

## The string

Words separated by single spaces, printable ASCII only, at most 1024 characters:

```
status
<verb> <run-id> <args...> <not-after>     a forward verb (it changes something)
<undo-verb> <run-id>                      an undo verb
```

- `run-id`: `r`, the UTC time as `YYYYmmddHHMMSS`, `-`, then the first 8 hex characters of the proposal's sha256
  (`make_run_id`).
- `not-after`: Unix seconds, 10 digits. The gate refuses after it, read as the last thing before acting.

`build()` makes the string and refuses one the table does not accept, including an argument the verb does not
use (a package or a not-after given to an undo verb, anything given to `status`): it refuses, it never drops one.
`parse()` is the gate's side and refuses anything else: an unknown verb, a wrong number of words, a word that does
not match its pattern, a tab, a double space, a trailing space, a non-ASCII character. `check_middle()` checks a proposal's arguments (no run-id, no
not-after) against the same patterns and the same 1024-character budget, counting the verb, the fixed-width run-id
and not-after and the spaces, so a proposal whose command could not be built never gets an approval button.

## Verbs

| Verb              | Arguments after the run-id             | Undo verb       | Automatic undo when the TEST fails | Timeout |
| ----------------- | -------------------------------------- | --------------- | ---------------------------------- | ------- |
| `status`          | none (read only)                       |                 |                                    | 60 s    |
| `apt-upgrade`     | package, version                       | `apt-undo`      | no: the gate stops and alerts      | 900 s   |
| `compose-pull-up` | project, service, image by digest      | `compose-undo`  | yes                                | 600 s   |
| `helm-upgrade`    | release, chart version, chart sha256   | `helm-rollback` | yes                                | 900 s   |
| `kube-set-image`  | namespace, kind/name, container, image | `kube-undo`     | yes                                | 600 s   |
| `binary-swap`     | name, version, sha256                  | `binary-undo`   | yes                                | 300 s   |

Every forward verb ends with `not-after`. An image is always named by digest, never by tag:
`[<registry>[:<port>]/]<name>@sha256:<64 hex>`. The name follows the repository name grammar of the OCI
distribution spec (`spec.md`, "Pulling manifests"): lower case components of letters and digits joined by `.`, `_`,
`__` or hyphens, separated by `/`, so no empty, `.` or `..` component and no upper case. The registry is lower case
host labels with an optional port of up to five digits (`registry.example.com:5000/team/wiki@sha256:...`).
Registry, port, `/` and name together are at most 255 characters, the client limit the same spec notes.
Every argument pattern is anchored and admits no space, quote or shell metacharacter. The timeout is how
long the adapter waits for one gate call, ssh included; a gate call is never retried. An apt downgrade can break
dependencies, so `apt-upgrade` has no automatic undo: `apt-undo` is a separate, deliberate step.

An apt version follows Debian Policy 5.6.12: `[epoch:]upstream_version[-debian_revision]`, at most 80 characters.
The epoch is digits; the upstream version starts with a digit, so a version can never start with `-` (an option)
or `~`; a hyphen appears only when a revision follows it; a colon only ends the epoch.

## What a gate must do with the words

The table checks words; it does not run anything. A gate that runs a command from them:

- passes each word to the program as its own argv element, never through a shell. For `apt-upgrade` the package
  and version go to `apt-get` as ONE argv element, `<pkg>=<version>`, after the gate's own fixed options, so
  neither half can be read as an option or expanded by a shell.
- REQUIRED for `apt-upgrade`: before it runs apt, the gate looks the package name up as an exact installed binary
  package, and runs the deny check (`denied()`, with the site's extra list) on the resolved name. apt-get can
  resolve an argument that names no exact package by pattern, so a name the table accepts (a package name per
  Debian Policy 5.6.1: lower case letters, digits, `+`, `-`, `.`, at least two characters, an alphanumeric first)
  could otherwise reach a denied package. A name that is not exactly one installed package is refused.

## Deny lists

Some things no upgrade gate should change on its own. `denied(verb, args, extra)` names the reason, or returns
`None`; both the adapter and the gate refuse a hit, so a proposal that names one never gets an approval button.
A gate must look the package name up as an exact installed binary package before running apt, and must run the
deny check on the resolved name (see "What a gate must do with the words").

Built in (a site cannot remove or weaken these):

- packages (`apt-upgrade`), exactly these: the kernel (`linux-*`), cluster tools (`kube*`), container runtimes
  (`containerd*`, `docker-ce*`, `docker.io`, `runc`, `podman`, `cri-o`), GPU drivers (`nvidia-*`), ssh
  (`openssh-*`, `ssh`), the packages that provide the sudo binary (`sudo`, `sudo-ldap`, `sudo-rs`), `auditd`;
- the oversight list (`apt-upgrade` and `binary-swap`): `agentgateway`, the framework's own `i17-*` names and
  `item17*`;
- namespaces (`kube-set-image`): `kube-system`, `kube-public`, `kube-node-lease`, `calico-*`, `tigera-operator`.

A site adds its own entries, for example its monitoring server, its integrity watchers, or a namespace whose
workloads must never change without a person:

```python
extra = upgrade_verbs.extra_deny(
    {"packages": ["^postgresql"], "namespaces": ["payments"], "oversight": ["integrity-watch"]},
    prefix="i17")    # the site's prefix from site.toml; a prefix other than i17 is added to the oversight list
upgrade_verbs.denied("kube-set-image", {"ns": "payments"}, extra)   # -> "namespace payments is on a deny list"
```

A term is a plain name (matched exactly), `^name` (a prefix) or `^name$`; lower case, digits, `.`, `_` and `-`
only, and a dot is a literal dot. Oversight terms also cover packages. At most 64 terms per key. A bad entry raises
`VerbError`: a deny list that cannot be read stops the caller, it is never skipped. The adapter reads its entries
from its own root-owned config and the gate from the host's root-owned config, each with the same function.

## The gate's answer

Free lines, then exactly one last line:

```
RESULT <run-id|-> <outcome> test=<pass|fail|skip> undo=<auto|none|manual>
```

and an exit code that must go with the outcome:

| Exit | Outcome                   | Meaning                                             |
| ---- | ------------------------- | --------------------------------------------------- |
| 0    | `ok`                      | ok                                                  |
| 126  | `refused`                 | refused, nothing changed                            |
| 1    | `failed`                  | failed before acting, nothing changed               |
| 2    | `failed`                  | failed while acting                                 |
| 3    | `test-failed-undone`      | the TEST failed and the change was undone           |
| 4    | `test-failed-undo-failed` | the TEST failed and the undo failed                 |
| 5    | `test-failed-stopped`     | the TEST failed and the gate stopped (no auto undo) |

`parse_result(stdout, exit_code, run_id)` refuses output whose last non-empty line is not a RESULT line, output
with more than one RESULT line, an exit code that does not go with the outcome, and a run-id other than `-` or the
one sent. The exit code and the run-id sent are required arguments, so neither check can be left out; after
`status`, which sends no run-id, the caller passes `-`:

```python
res = upgrade_verbs.parse_result(proc.stdout, proc.returncode, "r20300102190000-1a2b3c4d")
# -> {"run": "r20300102190000-1a2b3c4d", "outcome": "ok", "test": "pass", "undo": "none", "exit": 0, "meaning": "ok"}
upgrade_verbs.parse_result(proc.stdout, proc.returncode, "-")     # after status
```
