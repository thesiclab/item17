"""The upgrade gate's verb table. Pure and dependency-free: standard library only (`re`, `time`), no I/O.

Two programs read this table, so the two sides cannot drift:

  - the upgrade adapter (`<prefix>-upgrade`, on the box that runs the framework) builds the strings it sends to a
    host over ssh, and checks an upgrade proposal's arguments before it offers an approval;
  - the host gate (the forced command of that ssh key, on each host that accepts upgrades) parses the string it
    receives with the same table and refuses anything the table does not accept.

A site that copies the host gate to its hosts copies this file with it, byte for byte, and runs both test suites
against the same table. See docs/upgrade.md.

The string over ssh is words separated by single spaces:
  status
  <verb> <run-id> <args...> <not-after>     every forward verb (it changes something)
  <undo-verb> <run-id>                      every undo verb
run-id: `r` + UTC time YYYYmmddHHMMSS + `-` + the first 8 hex of the proposal id. not-after: Unix seconds, 10 digits;
the gate refuses after it, read as the last thing before acting.

Gate output: free lines, then exactly one last line
  RESULT <run-id|-> <outcome> test=<pass|fail|skip> undo=<auto|none|manual>
and an exit code from EXIT below.

Deny lists: the built-in lists below hold what no upgrade gate should ever change on its own (the kernel, the
container runtime, ssh, sudo, the framework itself, the cluster's system namespaces). A site adds its own entries
(its monitoring, its integrity watchers, a namespace that must never change without a person) with `extra_deny()`;
a site can only add entries, never remove a built-in one. The adapter and the host gate each build their extra list
from their own root-owned config and both refuse a hit. A gate looks an apt package name up as an exact installed
binary package before running apt and runs the deny check on the resolved name.
"""

from __future__ import annotations

import re
import time

VERSION = 1

MAX_COMMAND = 1024   # the gate refuses a longer string; build() refuses to make one

RUN_ID_RE = re.compile(r"^r[0-9]{14}-[0-9a-f]{8}$")
NOT_AFTER_RE = re.compile(r"^[0-9]{10}$")

# An image reference, always pinned by digest (no tag): [registry[:port]/]name@sha256:<64 hex>.
# name: the repository name grammar of the OCI distribution spec (spec.md, "Pulling manifests"):
#   [a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*
# so lower case only, and no empty, "." or ".." component. registry: dot-separated host labels (lower case here,
# one spelling per host) with an optional port of up to 5 digits. Registry, port, "/" and name together: at most
# 255 characters, the client limit the same spec notes. Every repeated part starts with a character its neighbour
# cannot hold, so the match does not backtrack catastrophically (tests time it on adversarial input).
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_REGISTRY = _HOST_LABEL + r"(?:\." + _HOST_LABEL + r")*(?::[0-9]{1,5})?"
_NAME_COMPONENT = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
_IMAGE = (r"^(?=[^@]{1,255}@)(?:" + _REGISTRY + r"/)?" + _NAME_COMPONENT + r"(?:/" + _NAME_COMPONENT + r")*"
          r"@sha256:[0-9a-f]{64}$")
_SHA256 = r"^[0-9a-f]{64}$"

# A Debian version (Debian Policy 5.6.12): [epoch:]upstream_version[-debian_revision], at most 80 characters.
# The epoch is an unsigned integer. The upstream version starts with a digit (so a version can never be read as an
# option or begin with a tilde) and holds A-Z a-z 0-9 . + ~ and, only when a revision follows, hyphens; the revision
# (after the last hyphen) holds A-Z a-z 0-9 . + ~. No colon outside the epoch. The classes exclude the hyphen that
# separates them, so the match is a single pass.
_APT_VERSION = r"^(?=.{1,80}$)(?:[0-9]{1,9}:)?[0-9][A-Za-z0-9.+~]*(?:-[A-Za-z0-9.+~]+)*$"

# Argument patterns, by name. Every pattern is anchored and admits no space, quote or shell metacharacter.
ARG_RE: dict[str, re.Pattern] = {
    "run": RUN_ID_RE,
    "not-after": NOT_AFTER_RE,
    # Debian Policy 5.6.1: lower case letters, digits, + - and .; at least two characters; an alphanumeric first.
    # apt-get can resolve a name that is no exact package by pattern, so a gate looks the name up as an exact
    # installed binary package first and runs denied() on the resolved name (docs/upgrade.md).
    "pkg": re.compile(r"^[a-z0-9][a-z0-9.+-]{1,99}$"),
    "apt-version": re.compile(_APT_VERSION),
    "project": re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$"),
    "service": re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$"),
    "image": re.compile(_IMAGE),
    "release": re.compile(r"^[a-z0-9][a-z0-9-]{0,52}$"),
    "chart-version": re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]{1,40})?$"),
    "sha256": re.compile(_SHA256),
    "ns": re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$"),
    "kind/name": re.compile(r"^(deployment|statefulset|daemonset)/[a-z0-9][a-z0-9.-]{0,252}$"),
    "container": re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$"),
    "name": re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$"),
    "binary-version": re.compile(r"^v?[0-9]+(\.[0-9]+){1,3}([-+][0-9A-Za-z.-]{1,40})?$"),
}

# verb -> the argument names in order, exactly as the gate expects them (run-id first, not-after last on forward verbs).
VERBS: dict[str, tuple[str, ...]] = {
    "status": (),
    "apt-upgrade": ("run", "pkg", "apt-version", "not-after"),
    "apt-undo": ("run",),
    "compose-pull-up": ("run", "project", "service", "image", "not-after"),
    "compose-undo": ("run",),
    "helm-upgrade": ("run", "release", "chart-version", "sha256", "not-after"),
    "helm-rollback": ("run",),
    "kube-set-image": ("run", "ns", "kind/name", "container", "image", "not-after"),
    "kube-undo": ("run",),
    "binary-swap": ("run", "name", "binary-version", "sha256", "not-after"),
    "binary-undo": ("run",),
}

# Forward verbs (a proposal names one) and their undo verb. Every verb but `status` acts.
FORWARD: dict[str, str] = {
    "apt-upgrade": "apt-undo",
    "compose-pull-up": "compose-undo",
    "helm-upgrade": "helm-rollback",
    "kube-set-image": "kube-undo",
    "binary-swap": "binary-undo",
}
UNDO = frozenset(FORWARD.values())
ACTING = frozenset(FORWARD) | UNDO
READ_ONLY = frozenset({"status"})

# Automatic undo when the TEST after the change fails: yes for containers, cluster images, Helm releases and binaries;
# no for apt (the gate stops and alerts, because a downgrade can break dependencies).
AUTO_UNDO: dict[str, bool] = {
    "apt-upgrade": False,
    "compose-pull-up": True,
    "helm-upgrade": True,
    "kube-set-image": True,
    "binary-swap": True,
}

# Seconds the adapter waits for one gate call (ssh included) before it gives up. Never retried.
_FAMILY_TIMEOUT = {"apt": 900, "compose": 600, "helm": 900, "kube": 600, "binary": 300}
STATUS_TIMEOUT = 60


class VerbError(ValueError):
    pass


def timeout(verb: str) -> int:
    if verb not in VERBS:
        raise VerbError(f"unknown verb {str(verb)[:40]!r}")
    if verb == "status":
        return STATUS_TIMEOUT
    return _FAMILY_TIMEOUT[verb.split("-", 1)[0]]


# ------------------------------------------------------------------ deny lists

DEFAULT_PREFIX = "i17"

# The oversight list: the framework itself and the gateway in front of every job. A gate must never swap the code
# that watches and limits it. The framework's own names follow the site's prefix: extra_deny(prefix=...) adds it.
OVERSIGHT_DENY = (
    re.compile(r"^agentgateway$"), re.compile(r"^" + DEFAULT_PREFIX + r"-"), re.compile(r"^item17"),
)
# Packages whose upgrade can lock the operator out or take the host down, exactly these and nothing else:
#   the kernel                 linux-*
#   the cluster tools          kube*
#   the container runtimes     containerd*, docker-ce*, docker.io, runc, podman, cri-o
#   the GPU drivers            nvidia-*
#   ssh                        openssh-*, ssh
#   the sudo binary            sudo, sudo-ldap, sudo-rs (the packages that provide /usr/bin/sudo)
#   the audit daemon           auditd
# plus the oversight list above. A prefix entry ends without $, an exact one with it. A site adds its own entries
# with extra_deny(); it can never remove or weaken one of these.
APT_DENY = (
    re.compile(r"^linux-"),
    re.compile(r"^kube"),
    re.compile(r"^containerd"), re.compile(r"^docker-ce"), re.compile(r"^docker\.io$"), re.compile(r"^runc$"),
    re.compile(r"^podman$"), re.compile(r"^cri-o$"),
    re.compile(r"^nvidia-"),
    re.compile(r"^openssh-"), re.compile(r"^ssh$"),
    re.compile(r"^sudo$"), re.compile(r"^sudo-ldap$"), re.compile(r"^sudo-rs$"),
    re.compile(r"^auditd$"),
) + OVERSIGHT_DENY
# Cluster namespaces that hold the cluster itself (its system components and its network plugin).
NS_DENY = (
    re.compile(r"^kube-system$"), re.compile(r"^kube-public$"), re.compile(r"^kube-node-lease$"),
    re.compile(r"^calico-"), re.compile(r"^tigera-operator$"),
)

EXTRA_KEYS = ("packages", "namespaces", "oversight")
EXTRA_MAX = 64                                     # entries per key
_EXTRA_TERM_RE = re.compile(r"^\^?[a-z0-9][a-z0-9._-]{0,62}\$?$")
_PREFIX_RE = re.compile(r"^[a-z][a-z0-9]{0,15}$")


class ExtraDeny:
    """A site's own deny entries, checked and compiled. Build it with extra_deny(); an empty one adds nothing."""

    __slots__ = ("packages", "namespaces", "oversight")

    def __init__(self, packages=(), namespaces=(), oversight=()):
        self.packages = tuple(packages)
        self.namespaces = tuple(namespaces)
        self.oversight = tuple(oversight)


def _term(t, where: str) -> re.Pattern:
    """One deny term: a plain name (`^name$`), a prefix (`^name` ... ending without `$`) or, written with the
    anchors, exactly that. No other regular-expression syntax: a dot is a literal dot."""
    if not isinstance(t, str) or not _EXTRA_TERM_RE.fullmatch(t):
        raise VerbError(f"{where}: {str(t)[:40]!r} is not a name, ^prefix or ^name$ (lower case, digits, . _ -)")
    head = t[1:] if t.startswith("^") else t
    exact = head.endswith("$")
    body = re.escape(head[:-1] if exact else head)
    if not t.startswith("^") and not exact:
        return re.compile(r"^" + body + r"$")       # a bare name is an exact name
    return re.compile(r"^" + body + (r"$" if exact else ""))


def extra_deny(spec=None, prefix: str | None = None) -> ExtraDeny:
    """The site's extra deny entries from a config object {"packages": [...], "namespaces": [...], "oversight": [...]}
    (every key optional, unknown keys refused) plus, when `prefix` differs from the default, the framework's own
    names under that prefix. Raises VerbError on a bad entry: a deny list that cannot be read must stop the caller,
    never be skipped."""
    if spec is None:
        spec = {}
    if not isinstance(spec, dict):
        raise VerbError("deny: an object with the keys " + ", ".join(EXTRA_KEYS))
    unknown = sorted(set(spec) - set(EXTRA_KEYS))
    if unknown:
        raise VerbError(f"deny: unknown key(s) {', '.join(str(k)[:40] for k in unknown)}")
    out = {}
    for k in EXTRA_KEYS:
        terms = spec.get(k, [])
        if not isinstance(terms, list) or len(terms) > EXTRA_MAX:
            raise VerbError(f"deny.{k}: a list of at most {EXTRA_MAX} terms")
        out[k] = [_term(t, f"deny.{k}[{i}]") for i, t in enumerate(terms)]
    if prefix is not None:
        if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
            raise VerbError(f"prefix: {str(prefix)[:20]!r} is not a site prefix")
        if prefix != DEFAULT_PREFIX:
            out["oversight"].append(re.compile(r"^" + re.escape(prefix) + r"-"))
    return ExtraDeny(**out)


def denied(verb: str, args: dict[str, str], extra: ExtraDeny | None = None) -> str | None:
    """Why a forward verb's arguments hit a deny list (built in, or the site's `extra`), or None."""
    ex = extra or ExtraDeny()
    oversight = OVERSIGHT_DENY + ex.oversight
    if verb == "apt-upgrade":
        pkg = args.get("pkg", "")
        if any(rx.search(pkg) for rx in APT_DENY + ex.packages + ex.oversight):
            return f"package {pkg} is on a deny list"
    if verb == "kube-set-image":
        ns = args.get("ns", "")
        if any(rx.search(ns) for rx in NS_DENY + ex.namespaces):
            return f"namespace {ns} is on a deny list"
    if verb == "binary-swap":
        name = args.get("name", "")
        if any(rx.search(name) for rx in oversight):
            return f"binary {name} is on the oversight list"
    return None


# ------------------------------------------------------------------ building and parsing the string

def _check(verb: str, words: list[str]) -> dict[str, str]:
    names = VERBS[verb]
    if len(words) != len(names):
        raise VerbError(f"{verb}: takes {len(names)} argument(s) ({' '.join(names) or 'none'}), got {len(words)}")
    out = {}
    for n, w in zip(names, words):
        if not isinstance(w, str) or not ARG_RE[n].fullmatch(w):
            raise VerbError(f"{verb}: {n} does not match {ARG_RE[n].pattern}")
        out[n] = w
    return out


def middle_args(verb: str) -> tuple[str, ...]:
    """The argument names a proposal carries for a forward verb: all but run-id and not-after."""
    if verb not in FORWARD:
        raise VerbError(f"{str(verb)[:40]!r} is not a forward verb")
    return VERBS[verb][1:-1]


def check_middle(verb: str, args) -> dict[str, str]:
    """Check a proposal's arguments (no run-id, no not-after) for a forward verb; the named dict, or VerbError."""
    names = middle_args(verb)
    if not isinstance(args, list) or len(args) != len(names):
        raise VerbError(f"{verb}: a proposal carries exactly {len(names)} argument(s) ({' '.join(names)})")
    out = {}
    for n, w in zip(names, args):
        if not isinstance(w, str) or not ARG_RE[n].fullmatch(w):
            raise VerbError(f"{verb}: {n} does not match {ARG_RE[n].pattern}")
        out[n] = w
    # the same budget as build(): verb, run-id, these words and not-after, single spaces, at most MAX_COMMAND
    if _forward_length(verb, args) > MAX_COMMAND:
        raise VerbError(f"{verb}: the command would be longer than {MAX_COMMAND} characters")
    return out


RUN_ID_LEN = 24      # r + 14 digits + - + 8 hex, as RUN_ID_RE
NOT_AFTER_LEN = 10   # as NOT_AFTER_RE


def _forward_length(verb: str, middle: list[str]) -> int:
    """The length of the forward command build() makes from these middle words, for any run-id and not-after."""
    words = [verb, "r" * RUN_ID_LEN, *middle, "0" * NOT_AFTER_LEN]
    return len(" ".join(words))


def build(verb: str, run_id: str | None = None, args=(), not_after: int | None = None) -> str:
    """The exact string sent over ssh. Forward verbs need run_id, args and not_after; undo verbs run_id only;
    `status` nothing. An argument the verb does not use is refused, never dropped."""
    if verb not in VERBS:
        raise VerbError(f"unknown verb {str(verb)[:40]!r}")
    args = list(args) if isinstance(args, (list, tuple)) else args
    if not isinstance(args, list):
        raise VerbError(f"{verb}: args must be a list")
    if verb not in FORWARD:
        unused = []
        if verb == "status" and run_id is not None:
            unused.append("run-id")
        if args:
            unused.append("arguments")
        if not_after is not None:
            unused.append("not-after")
        if unused:
            raise VerbError(f"{verb}: takes no {', '.join(unused)}")
    if verb == "status":
        words: list[str] = []
    elif verb in UNDO:
        words = [run_id]
    else:
        if not isinstance(not_after, int) or isinstance(not_after, bool):
            raise VerbError(f"{verb}: not-after must be Unix seconds")
        words = [run_id, *args, str(not_after)]
    _check(verb, words)
    s = " ".join([verb, *words])
    if len(s) > MAX_COMMAND:
        raise VerbError(f"{verb}: the command would be longer than {MAX_COMMAND} characters")
    return s


def parse(command: str) -> tuple[str, dict[str, str]]:
    """The gate's side: (verb, named args) from the received string, or VerbError. Exactly single spaces, no
    leading or trailing space, printable ASCII only."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND:
        raise VerbError(f"no command, or longer than {MAX_COMMAND} characters")
    if not re.fullmatch(r"[\x21-\x7e]+( [\x21-\x7e]+)*", command):
        raise VerbError("words must be printable ASCII separated by single spaces")
    verb, *words = command.split(" ")
    if verb not in VERBS:
        raise VerbError(f"unknown verb {verb[:40]!r}")
    return verb, _check(verb, words)


def make_run_id(utc_seconds: float, proposal_id: str) -> str:
    if not isinstance(proposal_id, str) or not re.fullmatch(r"[0-9a-f]{64}", proposal_id):
        raise VerbError("proposal id: 64 hex characters")
    rid = "r" + time.strftime("%Y%m%d%H%M%S", time.gmtime(int(utc_seconds))) + "-" + proposal_id[:8]
    _check("apt-undo", [rid])
    return rid


# ------------------------------------------------------------------ the gate's answer

OUTCOMES = ("ok", "refused", "failed", "test-failed-undone", "test-failed-undo-failed", "test-failed-stopped")
TESTS = ("pass", "fail", "skip")
UNDOS = ("auto", "none", "manual")

RESULT_RE = re.compile(
    r"^RESULT (r[0-9]{14}-[0-9a-f]{8}|-) (" + "|".join(re.escape(o) for o in OUTCOMES) + r") "
    r"test=(pass|fail|skip) undo=(auto|none|manual)$")

# Exit code -> (outcome it goes with, what it means)
EXIT: dict[int, tuple[str, str]] = {
    0: ("ok", "ok"),
    126: ("refused", "refused (nothing changed)"),
    1: ("failed", "failed before acting (nothing changed)"),
    2: ("failed", "failed while acting"),
    3: ("test-failed-undone", "TEST failed and the change was undone"),
    4: ("test-failed-undo-failed", "TEST failed and the undo failed"),
    5: ("test-failed-stopped", "TEST failed and the gate stopped (no automatic undo)"),
}


def parse_result(stdout: str, exit_code: int, run_id: str) -> dict:
    """The gate's RESULT line, checked. `exit_code` is the gate's exit code and `run_id` the run-id sent (`-` for
    `status`, which sends none); both are required, so neither check can be skipped. Returns {"run", "outcome",
    "test", "undo", "exit", "meaning"}; raises VerbError when the last non-empty line is not a RESULT line, when
    the exit code does not go with the outcome, or when the run-id is neither `-` nor the one sent."""
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        raise VerbError("exit code: an int is required")
    if not isinstance(run_id, str) or not (run_id == "-" or RUN_ID_RE.fullmatch(run_id)):
        raise VerbError("run id: the run-id sent, or - when none was sent, is required")
    lines = [ln for ln in (stdout or "").splitlines() if ln.strip()]
    if not lines:
        raise VerbError("no output, so no RESULT line")
    m = RESULT_RE.fullmatch(lines[-1].rstrip("\r"))
    if not m:
        raise VerbError("the last line is not a RESULT line")
    if sum(1 for ln in lines if ln.startswith("RESULT ")) != 1:
        raise VerbError("more than one RESULT line")
    run, outcome, test, undo = m.groups()
    if run not in ("-", run_id):
        raise VerbError("the RESULT line names another run")
    want = EXIT.get(exit_code)
    if want is None or want[0] != outcome:
        raise VerbError(f"exit code {exit_code} does not go with outcome {outcome}")
    return {"run": run, "outcome": outcome, "test": test, "undo": undo, "exit": exit_code, "meaning": want[1]}
