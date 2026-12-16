"""Job-class manifest. One TOML file per class: jobs/<class>/job.toml,
installed as /etc/i17/jobs/<class>.toml.

Policy keys on the CLASS (sub = spiffe://homebox/job/<class>), never on the uid.
Validation is strict: unknown keys are errors, so a typo cannot silently widen or drop a limit.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from datetime import date, time
from typing import Any

from common import config, paths
from heal.names import AGENT_CLASS as HEAL_AGENT_CLASS



def _site_values(s: "config.Site | None" = None) -> dict:
    """Every manifest-schema value that names a site (common/config.py). Computed when asked for, never at import."""
    s = s or config.site()
    p, fw, home = s.prefix, s.fw_lib, s.operator_home.rstrip("/")
    op = s.data["operator"]
    return {
        "UID_MIN": s.uid_min,
        "UID_MAX": s.uid_max,
        # the operator's home: a job may read an exported folder of it (read-only bind at the same path), never write it
        "AGENT_HOME": home,
        # queues whose CONSUMER is the operator's own user unit, not a job class (folder and group from the operator queues)
        "AGENT_QUEUES": (s.operator,),
        # paths a manifest may never bind into a job: the operator's config and login folders, credentials, the mint
        "FORBIDDEN_BIND_PREFIXES": tuple(op["forbidden_bind_paths"]) + (
            "/etc/credstore", "/etc/credstore.encrypted", f"/var/lib/{p}-mint", "/var/lib/systemd", "/root", "/proc",
            "/sys", "/dev", f"/run/{p}-mint"),
        "ALLOWED_BIND_PREFIXES": ("/srv/pub/", "/srv/queue/", "/usr/local/"),
        # read-only class code folders ([operator] job_code_dirs)
        "JOB_CODE_DIRS": tuple(d.rstrip("/") + "/" for d in op["job_code_dirs"]),
        # raw credentials a manifest may load (name -> what it is)
        "RAW_CREDENTIALS": dict(s.v("credentials", "raw")),
        # the classes that read everything they back up (CAP_DAC_READ_SEARCH, ProtectHome=read-only); their code must be
        # root-owned framework code, never operator-writable class code
        "READ_EVERYTHING_CLASSES": tuple(s.v("classes", "read_everything")),
        "READ_EVERYTHING_CODE_PREFIX": fw + "/",
        # io.unit_results: whose systemd user units a class may read the last results of
        "UNIT_RESULT_USERS": (s.operator,),
        "CLAUDE_CODE_BETAS": tuple(s.v("claude", "betas")),
        "CLAUDE_BIN": s.v("claude", "bin"),
        "CLAUDE_SETTINGS": f"{fw}/install/claude/job-settings.json",
        "CLAUDE_SETTINGS_EDIT": f"{fw}/install/claude/job-settings-edit.json",
        "CLAUDE_SETTINGS_AGENT": f"{fw}/install/claude/job-settings-agent.json",
        "CLAUDE_SETTINGS_HEAL": f"{fw}/install/claude/job-settings-heal.json",
        "PRIVATE_DIR": os.environ.get(f"{s.env_prefix}_PRIVATE_DIR", f"{s.etc}/private"),
        "EDIT_TOOL_CLASSES": tuple(s.v("classes", "edit_tool")),
        # a class whose own queue keeps another name: class -> queue name ([classes] queue_names)
        "QUEUE_NAMES": dict(s.v("classes", "queue_names")),
        # state folders outside /var/lib a class owns and the operator's session also writes ([classes] state_binds)
        "STATE_BINDS": {c: tuple(v) for c, v in s.v("classes", "state_binds").items()},
        "PY": s.python,
        "PREFIX": p,
    }


def _v(name: str):
    return _site_values()[name]


def __getattr__(name: str):
    # schema.UID_MIN etc. still read as attributes, from the site config at the time they are asked for
    if name.startswith("__"):
        raise AttributeError(name)
    if name in ("ROUTES", "LOGIN_ROUTES", "ADAPTER_ROUTES"):
        from common import registry
        return {"ROUTES": registry.routes, "LOGIN_ROUTES": registry.route_adapters,
                "ADAPTER_ROUTES": registry.stub_adapters}[name]()
    vals = _site_values()
    if name in vals:
        return vals[name]
    raise AttributeError(f"manifest.schema has no {name}")


CLASS_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
HELPER_RE = re.compile(r"^[a-z][a-z0-9-]{0,20}$")
TOPIC_ID_RE = re.compile(r"^-?[0-9]{1,20}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
WORD_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,40}$")
ONCAL_RE = re.compile(r"^[A-Za-z0-9*:,./ ~-]{1,80}$")
ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]*$")
CODE_ROOT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)*")
CODE_ROOTS_MAX = 16
SPAN_RE = re.compile(r"^[0-9]{1,6}(ms|s|min|h|d)$")   # systemd time span, one unit (AccuracySec=)
READER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
# a unit the class may read the journal of through i17-jread (jread/jread.py UNIT_RE, no glob)
JOURNAL_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,126}\.(service|timer|socket|path|scope)$")
# The fetch shim's hard cap (adapt/fetch_shim.py MAX_RESPONSE); a class cannot ask for more.
FETCH_MAX_BYTES = 512 * 1024 * 1024

# Routes: the core routes (common/registry.py CORE_ROUTES), the gateway routes and the adapter routes of the site
# package, named as [routes.<name>] tables like any other route, with the class's verbs and parameters (they travel in
# the token's tctx). ROUTES, LOGIN_ROUTES (the adapter routes) and ADAPTER_ROUTES (stub adapters, named in
# `adapters = [...]`) are read from the registry when asked for (module __getattr__ below).
# Queues a job may submit to whose CONSUMER is the operator's own user unit, not a job class. Their group and folder
# come from the install/queues templates, owned by the operator, files read through a default ACL.
# A queue a job class consumes (schedule.queue_trigger) is a class queue (generate.tmpfiles), never the operator's.



# the design: the ONE class that reads everything it backs up (CAP_DAC_READ_SEARCH, ProtectHome=read-only).
# Its code must be root-owned (/usr/local/lib/i17-fw), never operator-writable /srv/jobs: the operator editing the code of a
# class with this capability would be the operator reading every job's state and every root-only file the unit can see.

# io.unit_results: whose systemd user units a class may read the last results of (through i17-jread)


DEFAULT_ANTHROPIC_BETAS = ("oauth-2025-04-20",)  # ASSUMPTION: the OAuth beta value Claude Code sends
# the only server tools a class may be granted (gate/verbs.py GRANTABLE_SERVER_TOOL_RE): web search, run by
# Anthropic. Web fetch, code execution and MCP toolsets stay refused for every class.
SERVER_TOOL_RE = re.compile(r"^web_search_[0-9]{8}$")
# the pinned Claude Code for jobs and the
# root-owned settings every job's `claude -p` loads with --settings (install/claude/job-settings.json). NOT
# /etc/claude-code/managed-settings.json: managed settings apply to every Claude Code on the machine, so they
# would switch off the operator's own hooks (the guards, the redaction, the integrity alerts) too.
# The anthropic-beta values the pinned Claude Code may send, for `betas = ["@claude-code"]` in a manifest.
# ASSUMPTION, derived on from the strings in the pinned 2.1.332 binary (beta-shaped names), minus every
# beta for a feature the gate refuses anyway or a job must not use (files, MCP servers and tunnels, managed agents,
# environments, cloud runs, batches, other providers, OIDC federation). Which of these the CLI really sends for a
# headless -p run is settled by each class's TEST: an unlisted beta is a gate refusal ("anthropic-beta ... is not
# listed") in the TEST unit's journal. Re-derive this list when the pinned claude is updated.
# betas only a class granted web search may send (research)
WEB_SEARCH_BETAS = ("web-search-2025-03-05", "web-search-results-only-2026-11-15")
# Manifest and generator plugins of the site package (common/registry.py extensions(): EXTENSIONS of its generators
# entry point) may own extra top-level manifest tables and [sandbox] keys; their parse results are Manifest.ext[name].
# schedule.path_changed: a .path unit starts the class when one of these files changes (a plugin: the remote's
# override); only files another class publishes, at most 4
PATH_TRIGGER_PREFIX = "/srv/pub/"

# the same job settings without the Edit deny, for a class whose edit stage edits a private working copy in its
# own run folder. Root-owned like the other; a manifest asks for it with routes.anthropic.edit_tool = true, allowed only
# for the classes in [classes] edit_tool of site.toml (EDIT_TOOL_CLASSES).
# reactions the bot may set on a message of its own chat (Bot API setMessageReaction; a Claude class
# shows a 🫡 on an acknowledged reminder and a 😴 on a snoozed one). Only these, whatever a manifest asks for.
TELEGRAM_REACTIONS = ("\U0001fae1", "\U0001f634")


class ManifestError(Exception):
    pass


def _check_keys(d: dict, allowed: set[str], where: str) -> None:
    extra = set(d) - allowed
    if extra:
        raise ManifestError(f"{where}: unknown key(s) {sorted(extra)}")


def _req(d: dict, key: str, typ, where: str):
    if key not in d:
        raise ManifestError(f"{where}: missing {key}")
    v = d[key]
    if not isinstance(v, typ) or (typ is int and isinstance(v, bool)):
        raise ManifestError(f"{where}.{key}: expected {getattr(typ, '__name__', typ)}")
    return v


def _opt(d: dict, key: str, typ, default, where: str):
    if key not in d:
        return default
    return _req(d, key, typ, where)


def check_keys(d: dict, allowed: set[str], where: str) -> None:
    """For site adapters and plugins: refuse unknown keys (ManifestError)."""
    _check_keys(d, allowed, where)


def req(d: dict, key: str, typ, where: str):
    """For site adapters and plugins: a required key of this type (ManifestError)."""
    return _req(d, key, typ, where)


def opt(d: dict, key: str, typ, default, where: str):
    """For site adapters and plugins: an optional key of this type (ManifestError)."""
    return _opt(d, key, typ, default, where)


# a host list too private for the world-readable manifest (a class's trusted hosts can give its
# topic away). The manifest says "@private"; the list is /etc/i17/private/<class>.hosts, one host per line, root-owned,
# group i17-mint, 0640. Readers that only need the manifest's shape (route, login, the generator, the close, the
# checks) never see it; the mint fills it into the token (resolve_private) and refuses to sign when it cannot.
PRIVATE_LIST = "@private"
PRIVATE_ROUTE_KEYS = (("anthropic", "search_domains"), ("fetch", "hosts"))


# Anthropic's web search allowed_domains covers every subdomain of an entry (docs, Server tools > Domain filtering,
# checked: "example.com covers docs.example.com"). So a search domain must never be a parent that many
# unrelated people publish under (shared hosting) or a public suffix: that would open the model's search to anyone's
# pages. The fetch route is exact, but the same list feeds both, so the rule applies to both.
SHARED_PARENTS = frozenset((
    "github.io", "githubusercontent.com", "gitlab.io", "bitbucket.io", "pages.dev", "workers.dev", "netlify.app",
    "netlify.com", "vercel.app", "herokuapp.com", "appspot.com", "web.app", "firebaseapp.com", "azurewebsites.net",
    "cloudfront.net", "amazonaws.com", "blogspot.com", "wordpress.com", "medium.com", "substack.com", "tumblr.com",
    "wixsite.com", "weebly.com", "squarespace.com", "neocities.org", "glitch.me", "repl.co", "ngrok.io", "ngrok.app",
    "fly.dev", "onrender.com", "readthedocs.io", "sites.google.com", "googleusercontent.com", "translate.goog",
    "notion.site", "carrd.co", "surge.sh", "duckdns.org", "no-ip.org", "dyndns.org",
))
SECOND_LEVEL_SUFFIX = frozenset(("co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "nic", "mil"))


def shared_parent(host: str) -> bool:
    """True when host is a shared-hosting parent or a public suffix (a two-label name like co.uk or com.au)."""
    labels = host.split(".")
    if host in SHARED_PARENTS:
        return True
    return len(labels) == 2 and labels[0] in SECOND_LEVEL_SUFFIX and len(labels[1]) == 2


def private_hosts_path(job_class: str) -> str:
    return os.path.join(_v('PRIVATE_DIR'), f"{job_class}.hosts")


def parse_private_hosts(text: str) -> list[str]:
    """One exact host per line (written root-owned by the site's install step). A bad line is refused without naming it."""
    out: list[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        h = line.strip()
        if not h:
            continue
        if not HOST_RE.fullmatch(h):
            raise ManifestError(f"private host list: line {n} is not a plain host name")
        if shared_parent(h):
            raise ManifestError(f"private host list: line {n} is a shared-hosting parent or public suffix")
        if h not in out:
            out.append(h)
    if not 1 <= len(out) <= 64:
        raise ManifestError("private host list: 1..64 hosts")
    return out


def resolve_private(job_class: str, tctx: dict, read=None) -> dict:
    """Return tctx with every "@private" list filled from the class's private file (the mint, before it signs).
    Raises ManifestError when the file is missing, unreadable or malformed: no token is better than a token whose
    list is a bare string (the gate refuses a non-list too)."""
    need = [(r, k) for r, k in PRIVATE_ROUTE_KEYS if isinstance(tctx.get(r), dict) and tctx[r].get(k) == PRIVATE_LIST]
    if not need:
        return tctx
    path = private_hosts_path(job_class)
    try:
        text = read(path) if read else open(path, encoding="utf-8").read()
    except OSError as e:
        raise ManifestError(f"{job_class}: private host list unreadable ({e.strerror or e})") from None
    hosts = parse_private_hosts(text)
    out = {r: dict(v) if isinstance(v, dict) else v for r, v in tctx.items()}
    for r, k in need:
        out[r][k] = list(hosts)
    return out


def _strlist(d: dict, key: str, where: str, pattern: re.Pattern | None = None, default=()) -> list[str]:
    v = d.get(key, list(default))
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ManifestError(f"{where}.{key}: expected a list of strings")
    if pattern:
        for x in v:
            if not pattern.fullmatch(x):
                raise ManifestError(f"{where}.{key}: bad value {x!r}")
    if len(set(v)) != len(v):
        raise ManifestError(f"{where}.{key}: duplicates")
    return list(v)


def strlist(d: dict, key: str, where: str, pattern: "re.Pattern | None" = None, default=()) -> list[str]:
    """For site adapters and plugins: a list of strings, each matching pattern, no duplicates (ManifestError)."""
    return _strlist(d, key, where, pattern, default)


@dataclass
class Manifest:
    job_class: str
    uid: int
    description: str
    command: list[str]
    helpers: dict[str, list[str]]  # helper name -> command; unit i17-job-<class>-<name>.service
    on_calendar: list[str]
    persistent: bool
    accuracy_sec: str
    on_boot_sec: str          # monotonic timer: OnBootSec=, "" = none
    on_unit_active_sec: str   # OnUnitActiveSec=, "" = none
    helper_schedules: dict[str, dict]  # helper name -> {"on_calendar", "persistent", "accuracy_sec"}
    enabled: bool
    ttl: int
    max_lifetime: int
    runtime_max_sec: int
    private_network: bool
    ip_address_allow: list[str]
    read_everything: bool
    idle_priority: bool
    bind_read_only: list[str]
    bind_read_write: list[str]
    reads_pub: list[str]
    publishes: bool
    pub_readers: list[str]
    journal_units: list[str]
    unit_results: list[str]
    consumes_queue: bool
    submits_to: list[str]
    routes: dict[str, dict]
    adapters: list[str]
    requests_per_minute: int
    max_connections: int
    llm_tokens_per_hour: int
    raw_credentials: list[str]
    environment: dict[str, str]
    stop_post: list[str] = field(default_factory=list)   # ExecStopPost= of the main unit
    forward: dict = field(default_factory=dict)   # long-running services: name -> {"to", "allow", "name"} (sandbox.forward)
    service: dict | None = None   # long-running services: a long-running class ([service]): restart_sec, heartbeat_sec, start limits
    ext: dict = field(default_factory=dict)   # plugin name -> what the plugin parsed (common/registry.py extensions)
    path_changed: list[str] = field(default_factory=list)   # a plugin: files whose change starts the class (.path)
    # the Claude classes: routes the class's TEST unit (i17-job-<class>-test.service) does NOT get in its token (the mint
    # drops them): a TEST that must never post (a news job's Telegram line) cannot, whatever its code does
    test_without: list[str] = field(default_factory=list)
    # the Claude classes: the helper a .path unit starts while a file waits in /srv/queue/<class> (schedule.queue_trigger)
    queue_trigger: str = ""
    # a helper systemd starts after EVERY run of the main unit (OnSuccess= and OnFailure=). The helper is its own unit,
    # so the mint gives it its own token; an ExecStopPost= behind the bridge gets none (the mint is asked only while a
    # unit is starting) and fails every run with 78/CONFIG.
    after_run: str = ""
    # [sandbox.hardening_opt_out] name -> reason; names from HARDENING_OPT_OUTS (generate.EXTRA_HARDENING)
    hardening_opt_out: dict = field(default_factory=dict)
    agent: dict | None = None   # [agent]: a one-shot model runner or a persistent Hermes gateway
    rotating_credential: str = ""   # [credentials] rotating in site.toml, not a grant in the manifest
    source: str = ""
    raw: dict = field(default_factory=dict, repr=False)
    code_roots: list[str] = field(default_factory=list)   # release-relative files and directories
    private_code: str = ""   # the class's configured private part, if a code root uses it

    # ---- derived names
    @property
    def user(self) -> str:
        return f"job-{self.job_class}"

    @property
    def unit(self) -> str:
        return f"{_v('PREFIX')}-job-{self.job_class}.service"

    @property
    def units(self) -> list[str]:
        return [self.unit] + [f"{_v('PREFIX')}-job-{self.job_class}-{h}.service" for h in self.helpers]

    @property
    def shell_unit(self) -> str:
        """Transient unit `jobctl shell` creates (only root can create system units); the mint accepts it."""
        return f"{_v('PREFIX')}-job-{self.job_class}-shell.service"

    @property
    def timer(self) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}.timer" if (self.on_calendar or self.on_boot_sec) else None

    def helper_timer(self, helper: str) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}-{helper}.timer" if helper in self.helper_schedules else None

    @property
    def timers(self) -> list[str]:
        """Every timer of the class: the main unit's, then one per scheduled helper (sorted)."""
        out = [self.timer] if self.timer else []
        return out + [f"{_v('PREFIX')}-job-{self.job_class}-{h}.timer" for h in sorted(self.helper_schedules)]

    @property
    def long_running(self) -> bool:
        """an always-on service (a chat bot, an editor, a panel server), no timer."""
        return self.service is not None

    @property
    def heartbeat(self) -> str:
        return f"{self.state_dir}/heartbeat"

    @property
    def path_unit(self) -> str | None:
        return f"{_v('PREFIX')}-job-{self.job_class}.path" if self.path_changed else None

    @property
    def after_run_unit(self) -> str | None:
        """<prefix>-job-<class>-<helper>.service for after_run (started by systemd after each run of the main unit)."""
        return f"{_v('PREFIX')}-job-{self.job_class}-{self.after_run}.service" if self.after_run else None

    @property
    def queue_path_unit(self) -> str | None:
        """The path unit for schedule.queue_trigger, which starts the main command or a helper."""
        if not self.queue_trigger:
            return None
        return self.queue_target_unit.removesuffix(".service") + ".path"

    @property
    def queue_target_unit(self) -> str:
        if self.queue_trigger == "@main":
            return self.unit
        return f"{_v('PREFIX')}-job-{self.job_class}-{self.queue_trigger}.service"

    @property
    def journal_reads(self) -> list[str]:
        """The heal agent reads the healer's service scope, not arbitrary manifest units."""
        if self.job_class != HEAL_AGENT_CLASS:
            return self.journal_units
        s = config.site()
        return [*(f"{p}-*.service" for p in dict.fromkeys([s.prefix, *s.v("heal", "scope")])),
                f"!{s.prefix}-sas*.service"]

    @property
    def claude_settings(self) -> str:
        """The job settings file this class's claude -p loads."""
        if self.job_class == HEAL_AGENT_CLASS:
            return _v('CLAUDE_SETTINGS_HEAL')
        if self.agent and self.agent["engine"] == "claude":
            return _v('CLAUDE_SETTINGS_AGENT')
        if self.routes.get("anthropic", {}).get("edit_tool"):
            return _v('CLAUDE_SETTINGS_EDIT')
        return _v('CLAUDE_SETTINGS')

    @property
    def claude(self) -> bool:
        """A Claude class: it has the anthropic route and its own sealed setup-token."""
        return "anthropic" in self.routes

    @property
    def sub(self) -> str:
        from common import tokens
        return tokens.sub_prefix() + self.job_class

    @property
    def state_dir(self) -> str:
        return f"/var/lib/{self.job_class}/state"

    @property
    def queue_name(self) -> str:
        """The name of the class's own queue folder /srv/queue/<name> and group q-<name>: the class name, unless
        [classes] queue_names gives it another (a class that took over a queue its writers already submit to, such as
        the operator's own queue)."""
        return _v("QUEUE_NAMES").get(self.job_class, self.job_class)

    @property
    def home_dir(self) -> str:
        from common import registry
        for e in registry.extensions():
            h = e.home_dir(self) if hasattr(e, "home_dir") else None
            if h:
                return h
        return f"/var/lib/{self.job_class}/home"

    @property
    def scope(self) -> list[str]:
        return sorted(list(self.routes) + self.adapters)

    def tctx(self) -> dict:
        """The per-route parameters carried in the token. The gate builds requests only from these."""
        out: dict[str, Any] = {}
        for name, r in self.routes.items():
            out[name] = dict(r)
        return out

    @property
    def test_unit(self) -> str:
        return f"{_v('PREFIX')}-job-{self.job_class}-test.service"

    def scope_for(self, unit: str) -> list[str]:
        """The token scope for one of the class's units: the TEST unit loses the routes in test_without."""
        if unit == self.test_unit and self.test_without:
            return [s for s in self.scope if s not in self.test_without]
        return self.scope

    def tctx_for(self, unit: str) -> dict:
        t = self.tctx()
        if unit == self.test_unit and self.test_without:
            return {k: v for k, v in t.items() if k not in self.test_without}
        return t


def _route(name: str, d: dict, where: str) -> dict:
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    if name == "telegram":
        _check_keys(d, {"target", "chat_id", "topic", "max_bytes", "verbs", "content", "words", "link_hosts",
                        "topics", "replies", "reactions"}, where)
        if "target" in d:
            target = _req(d, "target", str, where)
            if "chat_id" in d or "topic" in d:
                raise ManifestError(f"{where}.target: cannot combine with chat_id or topic")
            destination = config.site().v("telegram", "targets").get(target)
            if destination is None:
                raise ManifestError(f"{where}.target: not configured in [telegram.targets]")
            chat, topic = str(destination["chat_id"]), destination.get("topic", 0)
        else:
            chat = _req(d, "chat_id", str, where)
            topic = _opt(d, "topic", int, 0, where)
        if not TOPIC_ID_RE.fullmatch(chat):
            raise ManifestError(f"{where}.chat_id: numeric chat id expected")
        verbs = _strlist(d, "verbs", where, default=("sendMessage",))
        for v in verbs:
            if v not in ("sendMessage", "sendDocument"):
                raise ManifestError(f"{where}.verbs: {v} is not allowed (sendMessage, sendDocument only)")
        content = _opt(d, "content", str, "restricted", where)
        if content not in ("restricted", "text"):
            raise ManifestError(f"{where}.content: restricted or text")
        # long-running services: other topics of the same chat the class may name per message, and replies to a message
        # (reply_parameters, sent even when that message is gone). Replies need content "text" and sendMessage only.
        topics = d.get("topics", [])
        if not isinstance(topics, list) or not all(isinstance(t, int) and not isinstance(t, bool) and 0 < t < 10**9
                                                   for t in topics) or len(set(topics)) != len(topics):
            raise ManifestError(f"{where}.topics: a list of distinct topic ids")
        if len(topics) > 32:
            raise ManifestError(f"{where}.topics: at most 32")
        replies = _opt(d, "replies", bool, False, where)
        if replies and verbs != ["sendMessage"]:
            raise ManifestError(f"{where}.replies: only with verbs = [\"sendMessage\"]")
        # the Claude classes: the bot's own reaction on a message of the class's chat, from a fixed short list
        reactions = d.get("reactions", [])
        if not isinstance(reactions, list) or not all(isinstance(e, str) for e in reactions) \
                or len(set(reactions)) != len(reactions):
            raise ManifestError(f"{where}.reactions: a list of distinct emoji")
        for e in reactions:
            if e not in TELEGRAM_REACTIONS:
                raise ManifestError(f"{where}.reactions: {e!r} is not one of the allowed reactions")
        return {
            "chat_id": chat, "topic": topic, "verbs": verbs,
            "max_bytes": min(_opt(d, "max_bytes", int, 4000, where), 4096 if verbs == ["sendMessage"] else 10_000_000),
            "content": content,
            "words": _strlist(d, "words", where, WORD_RE),
            "link_hosts": _strlist(d, "link_hosts", where, HOST_RE),
            **({"topics": sorted(topics)} if topics else {}),
            **({"replies": True} if replies else {}),
            **({"reactions": list(reactions)} if reactions else {}),
        }
    if name == "ollama":
        _check_keys(d, {"models"}, where)
        models = _strlist(d, "models", where, re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}"))
        if not models:
            raise ManifestError(f"{where}.models: at least one exact model name")
        if config.site().data["gateway"]["ollama_port"] is None:
            raise ManifestError(f"{where}: configure gateway.ollama_port in site.toml first")
        return {"models": models}
    if name == "anthropic":
        _check_keys(d, {"betas", "max_bytes", "models", "server_tools", "search_domains", "edit_tool"}, where)
        betas = _strlist(d, "betas", where, re.compile(r"^@?[a-z0-9-]{3,64}$"), default=DEFAULT_ANTHROPIC_BETAS)
        out_b: list[str] = []
        for x in betas:
            if x == "@claude-code":
                out_b += [b for b in _v('CLAUDE_CODE_BETAS') if b not in out_b]
            elif x.startswith("@"):
                raise ManifestError(f"{where}.betas: unknown macro {x} (only @claude-code)")
            elif x in WEB_SEARCH_BETAS and not d.get("server_tools"):
                raise ManifestError(f"{where}.betas: {x} needs a web search server tool granted")
            elif x not in out_b:
                out_b.append(x)
        server_tools = _strlist(d, "server_tools", where, SERVER_TOOL_RE)
        # the Claude classes: a class granted web search names the exact domains it may search; the gate refuses a web search
        # tool whose allowed_domains is missing, empty or names anything else (the model's reach on the web)
        # "@private": the list lives in /etc/i17/private/<class>.hosts (root:i17-mint 0640), not in
        # the world-readable manifest; only the mint reads it, when it signs a token (resolve_private below)
        if d.get("search_domains") == PRIVATE_LIST:
            domains = PRIVATE_LIST
        else:
            domains = _strlist(d, "search_domains", where, HOST_RE)
            for x in domains:
                if shared_parent(x):
                    raise ManifestError(f"{where}.search_domains: {x} is a shared-hosting parent or public suffix "
                                        "(web search covers every subdomain)")
        if server_tools and not domains:
            raise ManifestError(f"{where}.search_domains: a web search grant needs the exact domains it may search")
        if domains and not server_tools:
            raise ManifestError(f"{where}.search_domains: only with a web search server tool granted")
        if domains != PRIVATE_LIST and len(domains) > 64:
            raise ManifestError(f"{where}.search_domains: at most 64")
        out = {
            "betas": out_b,
            "max_bytes": _opt(d, "max_bytes", int, 8_000_000, where),
            "models": _strlist(d, "models", where, re.compile(r"^[a-z0-9.\-\[\]]{3,64}$")),
            "server_tools": server_tools,
        }
        if domains:
            out["search_domains"] = domains
        if _opt(d, "edit_tool", bool, False, where):
            out["edit_tool"] = True
        return out
    if name in ("webpush", "wallet-subs"):
        # webpush: a payload-free Web Push to Chrome's push service, pass-through; wallet-subs: the wallet signer's
        # list and pay-due calls (gate/verbs.py). No parameters.
        _check_keys(d, set(), where)
        return {}
    if name == "fetch":
        _check_keys(d, {"hosts", "max_bytes"}, where)
        hosts = PRIVATE_LIST if d.get("hosts") == PRIVATE_LIST else _strlist(d, "hosts", where, HOST_RE)
        if not hosts:
            raise ManifestError(f"{where}.hosts: at least one exact host")
        mb = _opt(d, "max_bytes", int, 2_000_000, where)
        if not 1 <= mb <= FETCH_MAX_BYTES:
            raise ManifestError(f"{where}.max_bytes: 1..{FETCH_MAX_BYTES} (the fetch shim's hard cap)")
        return {"hosts": hosts, "max_bytes": mb}
    if name == "mcp":
        _check_keys(d, {"servers"}, where)
        servers = d.get("servers", {})
        if not isinstance(servers, dict):
            raise ManifestError(f"{where}.servers: table of server -> tools")
        from common import mcp_servers as ms
        out = {}
        if not servers:
            raise ManifestError(f"{where}.servers: at least one server")
        for s, tools in servers.items():
            if not re.fullmatch(r"^[a-z0-9-]{1,40}$", s):
                raise ManifestError(f"{where}.servers: bad server name {s!r}")
            if s not in ms.MCP_SERVERS:
                raise ManifestError(f"{where}.servers: unknown server {s!r} (known: {', '.join(sorted(ms.MCP_SERVERS))})")
            out[s] = _strlist({"t": tools}, "t", f"{where}.servers.{s}", re.compile(r"^[A-Za-z0-9_.-]{1,64}$"))
            if not out[s]:
                raise ManifestError(f"{where}.servers.{s}: at least one tool")
            for t in out[s]:
                if t not in ms.MCP_SERVERS[s]["read_tools"] and t not in ms.MCP_SERVERS[s].get("create_tools", {}):
                    raise ManifestError(f"{where}.servers.{s}: {t} is not one of its read tools (nor create-only)")
        return {"servers": out}
    from common import registry
    g = registry.gateway_route(name)
    if g is not None:
        # a gateway route of the site package: its own parameter schema
        return g.params(d, where)
    spec = registry.adapter(name)
    if spec is not None and spec.kind == "route":
        # an adapter route of the site package: its own parameter schema (the adapter refuses unknown keys itself)
        if not isinstance(d, dict):
            raise ManifestError(f"{where}: expected a table")
        return spec.params(d, where)
    raise ManifestError(f"{where}: unknown route {name}")


def _timer_fields(d: dict, where: str) -> dict:
    """on_calendar, persistent (default true, the design), accuracy_sec (default empty = systemd's 1min), and the
    monotonic pair on_boot_sec / on_unit_active_sec (a job that runs every few minutes, counted from its last
    start, as an hourly watch timer does). OnUnitActiveSec= alone never fires after an enable
    (the unit was never active), so it needs on_boot_sec too. Persistent= only applies to on_calendar."""
    on_cal = _strlist(d, "on_calendar", where, ONCAL_RE)
    persistent = _opt(d, "persistent", bool, True, where)
    accuracy = _opt(d, "accuracy_sec", str, "", where)
    if accuracy and not SPAN_RE.fullmatch(accuracy):
        raise ManifestError(f"{where}.accuracy_sec: a span like 1s, 15s or 1min")
    boot = _opt(d, "on_boot_sec", str, "", where)
    active = _opt(d, "on_unit_active_sec", str, "", where)
    for k, v in (("on_boot_sec", boot), ("on_unit_active_sec", active)):
        if v and not SPAN_RE.fullmatch(v):
            raise ManifestError(f"{where}.{k}: a span like 2min or 90s")
    if active and not boot:
        raise ManifestError(f"{where}.on_unit_active_sec: needs on_boot_sec (it never fires after an enable alone)")
    if active and _span_seconds(active) < 60:
        raise ManifestError(f"{where}.on_unit_active_sec: at least 1min")
    if "persistent" in d and not on_cal:
        raise ManifestError(f"{where}.persistent: persistent/accuracy_sec need on_calendar (Persistent= only applies to it)")
    if (accuracy or not persistent) and not (on_cal or boot) and where.endswith(".schedule"):
        raise ManifestError(f"{where}: persistent/accuracy_sec need on_calendar or on_boot_sec")
    return {"on_calendar": on_cal, "persistent": persistent, "accuracy_sec": accuracy,
            "on_boot_sec": boot, "on_unit_active_sec": active}


def _span_seconds(span: str) -> float:
    m = re.fullmatch(r"([0-9]+)(ms|s|min|h|d)", span)
    n, u = int(m.group(1)), m.group(2)
    return n * {"ms": 0.001, "s": 1, "min": 60, "h": 3600, "d": 86400}[u]


TOP_KEYS = {"schema", "class", "uid", "description", "command", "helpers", "enabled", "schedule", "token",
            "sandbox", "io", "routes", "adapters", "quota", "credentials", "environment", "stop_post", "service",
            "after_run", "agent"}
SANDBOX_KEYS = {"private_network", "ip_address_allow", "bind_read_only", "bind_read_write", "runtime_max_sec",
                "read_everything", "idle_priority", "forward", "hardening_opt_out", "code_roots"}
# The default hardening a manifest may drop, each only with a reason ([sandbox.hardening_opt_out]); the generator's
# base list (generate.HARDENING) can never be dropped. Kept equal to generate.EXTRA_HARDENING (a test).
HARDENING_OPT_OUTS = ("PrivateIPC", "MemoryDenyWriteExecute", "SystemCallFilterPrivileged", "SystemCallFilterResources",
                      "LimitCORE", "NoExecPaths", "IPAddressDeny")
OPT_OUT_REASON_MIN, OPT_OUT_REASON_MAX = 20, 300
SERVICE_KEYS = {"restart_sec", "heartbeat_sec", "start_limit_burst", "start_limit_interval_sec", "stop_timeout_sec",
                "recycle_grace_sec", "ingress"}
# long-running services: names of ingress listeners and egress forwarders (unit names i17-job-<class>-in-<name> / -fwd-<name>)
PORT_NAME_RE = re.compile(r"^[a-z][a-z0-9]{0,15}$")
ADDR_PORT_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([0-9]{1,5})$")
NAME_PORT_RE = re.compile(r"^((?:[a-z0-9-]+\.)+[a-z]{2,63}):([0-9]{1,5})$")
# a forwarder's allow list may never reach these (loopback, this-host, the other private ranges, link-local); a LAN
# target allows exactly its own address
NOT_FIXED_UPSTREAM = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10", "169.254.0.0/16", "::1/128",
    "fe80::/10", "fc00::/7"))
CIDR_RE = re.compile(r"^[0-9a-fA-F:.]+/[0-9]{1,3}$|^[0-9.]+$")


def _ingress(d, where: str) -> dict:
    """[service] ingress = {name = "127.0.0.1:8090", ...}: a host-side socket unit listens there and
    systemd-socket-proxyd (its own dynamic user) relays each connection to the class's Unix socket
    /run/i17-job-<class>/<name>.sock. The class itself keeps PrivateNetwork=yes: nothing on the host's loopback
    (an egress proxy, the review proxy, the adapters) is reachable from it, which an IPAddressAllow=127.0.0.1 exception would
    not give. Addresses: 127.0.0.1 or a VPN address (100.64.0.0/10)."""
    if not isinstance(d, dict) or len(d) > 4:
        raise ManifestError(f"{where}: a table name -> address, at most 4")
    for n, a in d.items():
        if not PORT_NAME_RE.fullmatch(n) or not isinstance(a, str):
            raise ManifestError(f"{where}: bad entry {n!r}")
        m = ADDR_PORT_RE.fullmatch(a)
        if not m or not 10 <= int(m.group(2)) <= 65535 or not config.site().ingress_ok(m.group(1)):
            raise ManifestError(f"{where}.{n}: 127.0.0.1:<port> or another address in [network] ingress_cidrs "
                                f"({', '.join(config.site().v('network', 'ingress_cidrs'))}) with a port")
    return dict(sorted(d.items()))


def _forward(d, where: str) -> dict:
    """[sandbox.forward.<name>] to = "host:port", allow = [CIDRs]: ONE fixed upstream the class reaches through the
    Unix socket /run/i17-fwd/<class>-<name>.sock (socket unit, SocketUser=job-<class>, 0600), relayed by
    systemd-socket-proxyd as a dynamic user whose IPAddressAllow= is `allow` (plus 127.0.0.53 for its own name
    lookup when `to` is a name). TLS stays end to end in the class (SNI and certificate = the host name)."""
    if not isinstance(d, dict) or len(d) > 4:
        raise ManifestError(f"{where}: a table of forwarders, at most 4")
    out = {}
    for n, f in d.items():
        w = f"{where}.{n}"
        if not PORT_NAME_RE.fullmatch(n) or not isinstance(f, dict):
            raise ManifestError(f"{w}: bad forwarder")
        _check_keys(f, {"to", "allow"}, w)
        to = _req(f, "to", str, w)
        lan = ADDR_PORT_RE.fullmatch(to)
        named = NAME_PORT_RE.fullmatch(to)
        m = lan if lan and config.site().lan_ok(lan.group(1)) else named
        if not m or not 10 <= int(m.group(2)) <= 65535:
            raise ManifestError(f"{w}.to: <LAN address in [network] lan_cidrs>:<port> or <exact host name>:<port>")
        lan_addr = m.group(1) if m is lan else None
        allow = _strlist(f, "allow", w, CIDR_RE)
        if not allow or len(allow) > 32:
            raise ManifestError(f"{w}.allow: 1..32 addresses or CIDRs")
        if lan_addr and allow != [lan_addr]:
            raise ManifestError(f"{w}.allow: a LAN target allows exactly its own address")
        for a in allow:
            try:
                net = ipaddress.ip_network(a, strict=False)
            except ValueError:
                raise ManifestError(f"{w}.allow: {a} is not an address or CIDR") from None
            if net.prefixlen == 0 or any(net.version == bad.version and net.overlaps(bad) for bad in NOT_FIXED_UPSTREAM):
                raise ManifestError(f"{w}.allow: {a} is not a fixed upstream")
            if net.prefixlen < (16 if net.version == 4 else 29):
                raise ManifestError(f"{w}.allow: {a} is too wide")
        out[n] = {"to": to, "allow": allow, "name": lan_addr is None}
    return dict(sorted(out.items()))


def _service(d, w: str) -> dict | None:
    """[service] makes the class an always-on unit (Restart=always, RestartMode=direct, no timer). The bridge
    recycles it (clean exit 0, then a restart with a fresh run token) before its refresh chain reaches
    token.max_lifetime_seconds; RuntimeMaxSec = that + 15 min is only the backstop. heartbeat_sec: the job touches
    $I17_HEARTBEAT at least this often while healthy (the install's health probe and gw doctor read it)."""
    if d is None:
        return None
    where = f"{w}.service"
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    _check_keys(d, SERVICE_KEYS, where)
    out = {"restart_sec": _opt(d, "restart_sec", int, 30, where),
           "heartbeat_sec": _req(d, "heartbeat_sec", int, where),
           "start_limit_burst": _opt(d, "start_limit_burst", int, 5, where),
           "start_limit_interval_sec": _opt(d, "start_limit_interval_sec", int, 900, where),
           "stop_timeout_sec": _opt(d, "stop_timeout_sec", int, 30, where),
           # how long the bridge's recycle waits after SIGTERM before SIGKILL: a job finishing a command (a bot)
           # asks for more; it stays well inside the recycle margin (20 min before the chain ends)
           "recycle_grace_sec": _opt(d, "recycle_grace_sec", int, 25, where)}
    if not 5 <= out["restart_sec"] <= 600:
        raise ManifestError(f"{where}.restart_sec: 5..600")
    if not 30 <= out["heartbeat_sec"] <= 3600:
        raise ManifestError(f"{where}.heartbeat_sec: 30..3600")
    if not 1 <= out["start_limit_burst"] <= 20:
        raise ManifestError(f"{where}.start_limit_burst: 1..20")
    if not 60 <= out["start_limit_interval_sec"] <= 86400:
        raise ManifestError(f"{where}.start_limit_interval_sec: 60..86400")
    if out["start_limit_burst"] * out["restart_sec"] >= out["start_limit_interval_sec"]:
        raise ManifestError(f"{where}: start_limit_burst x restart_sec must stay under start_limit_interval_sec, or a "
                            "crash loop never reaches the limit (and never alerts)")
    if not 5 <= out["stop_timeout_sec"] <= 300:
        raise ManifestError(f"{where}.stop_timeout_sec: 5..300")
    if not 5 <= out["recycle_grace_sec"] <= 900:
        raise ManifestError(f"{where}.recycle_grace_sec: 5..900")
    out["ingress"] = _ingress(d.get("ingress", {}), f"{where}.ingress")
    return out


def _no_control_chars(v: Any, path: str) -> None:
    """No string anywhere in a manifest may hold a control character: every value can end up in a
    generated unit file, where a newline would start a new directive (e.g. "\nExecStartPost=...")."""
    if isinstance(v, str):
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
            raise ManifestError(f"{path}: control character (newline, tab, ...) not allowed")
    elif isinstance(v, dict):
        for k, x in v.items():
            _no_control_chars(k, f"{path} key")
            _no_control_chars(x, f"{path}.{k}")
    elif isinstance(v, list):
        for i, x in enumerate(v):
            _no_control_chars(x, f"{path}[{i}]")


def _under_code_prefix(path: str) -> bool:
    """path names a file under the root-owned framework tree, as written and once every link is resolved."""
    prefix = _v('READ_EVERYTHING_CODE_PREFIX')
    # the framework folder itself is a link to the installed version (<fw>.d/<version>): compare resolved with resolved
    real_prefix = os.path.realpath(prefix.rstrip("/")) + "/"
    return (path.startswith("/") and os.path.normpath(path) == path and path.startswith(prefix)
            and os.path.realpath(path).startswith(real_prefix))


def _check_framework_code(argv, where: str) -> None:
    """A class with a privileged capability runs root-owned framework code in one of two shapes:
    [<python>, "-I", <script under the framework tree>, args...] or [<executable under the framework tree>, args...].
    The script is the program Python runs, never a later argument: -c, -m and other options before it are refused,
    and a path with "..", "." or a link out of the tree is refused."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ManifestError(f"{where}: a non-empty list of strings")
    prefix = _v('READ_EVERYTHING_CODE_PREFIX')
    if argv[0] == _v('PY'):
        if len(argv) < 3 or argv[1] != "-I" or not _under_code_prefix(argv[2]):
            raise ManifestError(f"{where}: expected [{_v('PY')}, -I, <script under {prefix}>, ...] "
                                f"(root-owned framework code), not {argv[:3]}")
    elif not _under_code_prefix(argv[0]):
        raise ManifestError(f"{where}: expected root-owned framework code under {prefix}, not {argv[0]}")


HERMES_TOOLSETS = {"memory", "session_search", "todo"}


def _hermes_agent(d: dict, where: str, *, routes: dict) -> dict:
    _check_keys(d, {"engine", "python", "profile", "model", "toolsets", "dispatch_users"}, where)
    python = _req(d, "python", str, where)
    if not ABS_PATH_RE.fullmatch(python) or not python.startswith("/usr/local/") or os.path.normpath(python) != python:
        raise ManifestError(f"{where}.python: use the absolute path to a root-installed Hermes Python under /usr/local")
    profile = _req(d, "profile", str, where)
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", profile) or profile == "default":
        raise ManifestError(f"{where}.profile: use a named Hermes profile, not default")
    model = _req(d, "model", str, where)
    if set(routes) != {"ollama"} or model not in routes["ollama"]["models"]:
        raise ManifestError(f"{where}.model: choose a model explicitly granted in [routes.ollama]; no other routes")
    toolsets = _strlist(d, "toolsets", where)
    if set(toolsets) - HERMES_TOOLSETS:
        raise ManifestError(f"{where}.toolsets: choose only from {', '.join(sorted(HERMES_TOOLSETS))}")
    users = _strlist(d, "dispatch_users", where, READER_RE)
    if not users or len(users) > 8 or "root" in users:
        raise ManifestError(f"{where}.dispatch_users: name 1..8 unprivileged Unix users")
    return {"engine": "hermes", "python": python, "profile": profile, "model": model,
            "toolsets": sorted(set(toolsets)), "dispatch_users": sorted(set(users))}


def _agent_runner() -> list[str]:
    return [_v('PY'), "-I", _v('READ_EVERYTHING_CODE_PREFIX') + "tools/agent_job.py"]


def _agent(d, w: str, *, command, binds_ro, rms, routes, publishes) -> dict:
    where = f"{w}.agent"
    if not isinstance(d, dict):
        raise ManifestError(f"{where}: expected a table")
    _check_keys(d, {"engine", "brief", "time_limit_sec", "model", "notify"}, where)
    engine = _req(d, "engine", str, where)
    if engine not in ("claude", "codex"):
        raise ManifestError(f'{where}.engine: use "claude", "codex" or "hermes"')
    brief = _req(d, "brief", str, where)
    if not ABS_PATH_RE.fullmatch(brief) or brief.startswith("//") or os.path.normpath(brief) != brief:
        raise ManifestError(f"{where}.brief: use an absolute, normalized file path")
    bound = any(brief == b.rstrip("/") or brief.startswith(b.rstrip("/") + "/") for b in binds_ro)
    under_home = brief == _v('AGENT_HOME') or brief.startswith(_v('AGENT_HOME') + "/")
    if not bound and (under_home or not (brief.startswith("/usr/local/") or _under_code_prefix(brief))):
        raise ManifestError(f"{where}.brief: put the file under the framework tree, /usr/local, or a "
                            "sandbox.bind_read_only path (operator home requires a read-only bind)")
    limit = _req(d, "time_limit_sec", int, where)
    if limit < 60 or limit + 120 > rms:
        raise ManifestError(f"{where}.time_limit_sec: at least 60 and at least 120 below sandbox.runtime_max_sec")
    model = _opt(d, "model", str, "", where)
    if model and not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", model):
        raise ManifestError(f"{where}.model: use 1–64 letters, digits, or . _ : - (or leave empty)")
    notify = _opt(d, "notify", bool, False, where)
    route = "anthropic" if engine == "claude" else "openai"
    if route not in routes:
        raise ManifestError(f"{where}.engine: {engine} needs [routes.{route}]")
    if engine == "codex" and "anthropic" in routes:
        raise ManifestError(f"{where}.engine: remove [routes.anthropic] for a codex agent")
    if notify and "telegram" not in routes:
        raise ManifestError(f"{where}.notify: add [routes.telegram] or set notify = false")
    if not publishes:
        raise ManifestError(f"{where}: set io.publishes = true for the report")
    runner = _agent_runner()
    if command != runner:
        raise ManifestError(f"{w}.command: an agent job must use exactly {runner}")
    return {"engine": engine, "brief": brief, "time_limit_sec": limit, "model": model, "notify": notify}


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def _release_path(value: str, where: str, roots: list[str], store: str, run: str, private_store: str) -> str | None:
    if not value.startswith("/"):
        return None
    # Check both spellings so //, /./ and .. cannot bypass the release path rules.
    normal = os.path.normpath("/" + value.lstrip("/"))
    if not any(_within(p, base) for p in (value, normal) for base in (store, private_store)):
        return normal
    if normal != value:
        raise ManifestError(f"{where}: release path {value!r} is not normalized")
    if not _within(value, run):
        raise ManifestError(f"{where}: use the stable release path {run}, not a store path")
    rel = value[len(run) + 1:]
    if not CODE_ROOT_RE.fullmatch(rel) or not any(_within(rel, root) for root in roots):
        raise ManifestError(f"{where}: {value!r} is not a path inside sandbox.code_roots")
    return normal


def _check_release_paths(m: Manifest, w: str, custom_unit: bool) -> None:
    s = config.site()
    layout = paths.table(s)
    store, run, private_store = (layout[key] for key in ("JOBS_STORE", "JOBS_RUN", "JOBS_PRIVATE_STORE"))
    enabled = s.v("jobs_store", "enabled")
    if m.code_roots:
        if not enabled:
            raise ManifestError(f"{w}.sandbox.code_roots: requires [jobs_store] enabled = true")
        if m.read_everything or custom_unit:
            raise ManifestError(f"{w}.sandbox.code_roots: requires a standard job sandbox without read_everything")
        if "test" not in m.helpers:
            raise ManifestError(f"{w}.sandbox.code_roots: requires an explicit helpers.test command")
        private_parts = s.v("jobs_store", "private_parts")
        for root in m.code_roots:
            part = root.partition("/")[0]
            if part in private_parts:
                if part != m.job_class:
                    raise ManifestError(f"{w}.sandbox.code_roots: private part {part!r} belongs to another class")
                m.private_code = part

    home = s.operator_home.rstrip("/")
    legacy = ()
    if m.code_roots:
        legacy = (home + "/jobs", *(p.rstrip("/") for p in s.v("operator", "job_code_dirs") if p.rstrip("/") != home))
    for bind in (*m.bind_read_only, *m.bind_read_write):
        path = bind.rstrip("/")
        if any(_within(path, base) or (enabled and _within(base, path)) for base in (store, private_store)):
            raise ManifestError(f"{w}.sandbox: {bind}: the release store is bound by the generator, never by a manifest")
        if any(_within(path, base) or _within(base, path) for base in legacy):
            raise ManifestError(f"{w}.sandbox: {bind}: a job with code_roots cannot bind legacy job code")

    commands = [("command", m.command), *((f"helpers.{name}", argv) for name, argv in m.helpers.items())]
    if m.stop_post:
        commands.append(("stop_post", m.stop_post))
    for field, argv in commands:
        where = f"{w}.{field}"
        for value in argv:
            normal = _release_path(value, where, m.code_roots, store, run, private_store)
            if normal is not None and any(_within(normal, base) for base in legacy):
                raise ManifestError(f"{where}: {value}: a job with code_roots cannot use legacy job code")
        if m.code_roots and any(a.startswith("/") and _within(os.path.normpath("/" + a.lstrip("/")), home)
                                for a in entry_point(argv)):
            raise ManifestError(f"{where}: a job with code_roots cannot run code from the operator's home")
    if m.agent and "brief" in m.agent:
        where = f"{w}.agent.brief"
        brief = m.agent["brief"]
        _release_path(brief, where, m.code_roots, store, run, private_store)
        if any(_within(brief, base) for base in legacy):
            raise ManifestError(f"{where}: a job with code_roots cannot use legacy job code")
    current = layout["JOBS_CURRENT"] + "/"
    for key, value in m.environment.items():
        where = f"{w}.environment.{key}"
        if value.startswith(current):
            rel = value[len(current):]
            if not enabled or custom_unit:
                raise ManifestError(f"{where}: release data requires an enabled jobs store and a standard job sandbox")
            if "test" not in m.helpers:
                raise ManifestError(f"{where}: release data requires an explicit helpers.test command")
            if not CODE_ROOT_RE.fullmatch(rel) or rel.partition("/")[0] in s.v("jobs_store", "private_parts"):
                raise ManifestError(f"{where}: expected a normalized public release data path")
        else:
            _release_path(value, where, m.code_roots, store, run, private_store)


# helper names that would collide with a unit the framework makes itself: <prefix>-job-<class>-shell.service is the
# transient unit `jobctl shell` creates (the mint accepts it). "test" stays a helper name: it is the TEST unit.
RESERVED_HELPERS = frozenset({"shell"})


def parse(data: dict, source: str = "") -> Manifest:
    w = source or "manifest"
    _no_control_chars(data, w)
    from common import registry
    exts = registry.extensions()
    _check_keys(data, TOP_KEYS.union(*[set(getattr(e, "manifest_keys", ())) for e in exts]), w)
    if data.get("schema") != 1:
        raise ManifestError(f"{w}: schema = 1 required")
    cls = _req(data, "class", str, w)
    if not CLASS_RE.fullmatch(cls):
        raise ManifestError(f"{w}: class {cls!r} must match {CLASS_RE.pattern}")
    uid = _req(data, "uid", int, w)
    if not _v('UID_MIN') <= uid <= _v('UID_MAX'):
        raise ManifestError(f"{w}: uid {uid} outside {_v('UID_MIN')}-{_v('UID_MAX')}")
    command = data.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
        raise ManifestError(f"{w}: command must be a non-empty list of strings")
    if not command[0].startswith("/"):
        raise ManifestError(f"{w}: command[0] must be an absolute path")
    if command[0].startswith("/home/"):
        raise ManifestError(f"{w}: command must not run from /home (jobs read /srv/jobs, /usr/local)")
    helpers_in = data.get("helpers", {})
    if not isinstance(helpers_in, dict):
        raise ManifestError(f"{w}.helpers: table of name -> command list")
    helpers = {}
    for hname, hcmd in helpers_in.items():
        if not HELPER_RE.fullmatch(hname):
            raise ManifestError(f"{w}.helpers: bad name {hname!r}")
        if hname in RESERVED_HELPERS:
            raise ManifestError(f"{w}.helpers: {hname!r} is reserved (the unit name of `jobctl shell`)")
        if not isinstance(hcmd, list) or not hcmd or not all(isinstance(c, str) for c in hcmd) \
                or not hcmd[0].startswith("/") or hcmd[0].startswith("/home/"):
            raise ManifestError(f"{w}.helpers.{hname}: absolute command list outside /home")
        helpers[hname] = list(hcmd)

    sched = data.get("schedule", {})
    if not isinstance(sched, dict):
        raise ManifestError(f"{w}.schedule: expected a table")
    _check_keys(sched, {"on_calendar", "persistent", "accuracy_sec", "on_boot_sec", "on_unit_active_sec", "helpers",
                        "path_changed", "queue_trigger"}, f"{w}.schedule")
    # the Claude classes: a helper started by a .path unit whenever a file waits in the class's OWN queue (e.g. a helper
    # that handles a chat service's reaction events); checked against io.consumes_queue below
    queue_trigger = _opt(sched, "queue_trigger", str, "", f"{w}.schedule")
    path_changed = _strlist(sched, "path_changed", f"{w}.schedule", ABS_PATH_RE)
    if len(path_changed) > 4:
        raise ManifestError(f"{w}.schedule.path_changed: at most 4")
    for p in path_changed:
        if os.path.normpath(p) != p or not p.startswith(PATH_TRIGGER_PREFIX) or p.count("/") < 4:
            raise ManifestError(f"{w}.schedule.path_changed: {p} is not a file under {PATH_TRIGGER_PREFIX}<class>/")
    sched = {k: v for k, v in sched.items() if k not in ("path_changed", "queue_trigger")}
    tf = _timer_fields(sched, f"{w}.schedule")
    on_cal, persistent, accuracy = tf["on_calendar"], tf["persistent"], tf["accuracy_sec"]
    hs_in = sched.get("helpers", {})
    if not isinstance(hs_in, dict):
        raise ManifestError(f"{w}.schedule.helpers: table of helper name -> schedule")
    helper_schedules = {}
    for hname, hs in hs_in.items():
        where = f"{w}.schedule.helpers.{hname}"
        if hname not in helpers:
            raise ManifestError(f"{where}: no helper {hname!r} in [helpers]")
        if hname == "test":
            raise ManifestError(f"{where}: the TEST helper runs by hand only, never on a timer")
        if not isinstance(hs, dict):
            raise ManifestError(f"{where}: expected a table")
        _check_keys(hs, {"on_calendar", "persistent", "accuracy_sec", "on_boot_sec", "on_unit_active_sec"}, where)
        htf = _timer_fields(hs, where)
        if not htf["on_calendar"] and not htf["on_boot_sec"]:
            raise ManifestError(f"{where}: at least one on_calendar entry, or on_boot_sec")
        helper_schedules[hname] = htf

    tok = data.get("token", {})
    _check_keys(tok, {"ttl_seconds", "max_lifetime_seconds", "test_without"}, f"{w}.token")
    test_without = _strlist(tok, "test_without", f"{w}.token", default=())
    ttl = _opt(tok, "ttl_seconds", int, 900, f"{w}.token")
    if not 60 <= ttl <= 3600:
        raise ManifestError(f"{w}.token.ttl_seconds: 60-3600")
    mlt = _opt(tok, "max_lifetime_seconds", int, 8 * 3600, f"{w}.token")
    if not ttl <= mlt <= 24 * 3600:
        raise ManifestError(f"{w}.token.max_lifetime_seconds: ttl..86400")

    sb = data.get("sandbox", {})
    _check_keys(sb, SANDBOX_KEYS.union(*[set(getattr(e, "sandbox_keys", ())) for e in exts]), f"{w}.sandbox")
    code_roots = _strlist(sb, "code_roots", f"{w}.sandbox", CODE_ROOT_RE)
    if len(code_roots) > CODE_ROOTS_MAX:
        raise ManifestError(f"{w}.sandbox.code_roots: at most {CODE_ROOTS_MAX} paths")
    opt_in = sb.get("hardening_opt_out", {})
    if not isinstance(opt_in, dict):
        raise ManifestError(f"{w}.sandbox.hardening_opt_out: a table of name = \"reason\"")
    hardening_opt_out = {}
    for k, why in opt_in.items():
        if k not in HARDENING_OPT_OUTS:
            raise ManifestError(f"{w}.sandbox.hardening_opt_out: {k!r} cannot be dropped (only {', '.join(HARDENING_OPT_OUTS)})")
        if not isinstance(why, str) or not OPT_OUT_REASON_MIN <= len(why.strip()) <= OPT_OUT_REASON_MAX:
            raise ManifestError(f"{w}.sandbox.hardening_opt_out.{k}: needs a reason of {OPT_OUT_REASON_MIN} to "
                                f"{OPT_OUT_REASON_MAX} characters")
        hardening_opt_out[k] = why.strip()
    forward = _forward(sb.get("forward", {}), f"{w}.sandbox.forward")
    private_network = _opt(sb, "private_network", bool, True, f"{w}.sandbox")
    ip_allow = _strlist(sb, "ip_address_allow", f"{w}.sandbox", re.compile(r"^[0-9a-fA-F:.]+(/[0-9]{1,3})?$|^localhost$"))
    if private_network and ip_allow:
        raise ManifestError(f"{w}.sandbox: ip_address_allow only applies with private_network = false")
    if not private_network and not ip_allow:
        raise ManifestError(f"{w}.sandbox: private_network = false needs an exact ip_address_allow list")
    binds_ro = _strlist(sb, "bind_read_only", f"{w}.sandbox", ABS_PATH_RE)
    binds_rw = _strlist(sb, "bind_read_write", f"{w}.sandbox", ABS_PATH_RE)
    for p in binds_ro + binds_rw:
        norm = os.path.normpath(p)
        if norm != p.rstrip("/") or ".." in p.split("/"):
            raise ManifestError(f"{w}.sandbox: path {p!r} is not normalized")
        if any(norm == f or norm.startswith(f + "/") for f in _v('FORBIDDEN_BIND_PREFIXES')):
            raise ManifestError(f"{w}.sandbox: {p} may never be bound into a job")
        if norm in _v('STATE_BINDS').get(cls, ()):
            continue      # a state folder this class owns outside /var/lib ([classes] state_binds)
        if not any(norm.startswith(a) for a in _v('ALLOWED_BIND_PREFIXES') + _v('JOB_CODE_DIRS')):
            raise ManifestError(f"{w}.sandbox: {p} is outside /srv/pub, /srv/queue, /usr/local and the class code "
                                f"folders ({', '.join(d.rstrip('/') for d in _v('JOB_CODE_DIRS'))})")
    for p in binds_rw:
        if p.startswith("/usr/local") or any(p.startswith(d) or p == d.rstrip("/") for d in _v('JOB_CODE_DIRS')
                                             if d.rstrip("/") != _v('AGENT_HOME')):
            raise ManifestError(f"{w}.sandbox: {p} must not be writable by a job")
        if p == _v('AGENT_HOME') or p.startswith(_v('AGENT_HOME') + "/"):
            raise ManifestError(f"{w}.sandbox: {p}: a job never writes the operator's home (bind it read-only)")
    # Job code read from the operator's home (migration: the operator's job tree/<job> bound read-only at the same path, ProtectHome=tmpfs
    # hides the rest): every such path in a command must lie inside a read-only bind, or the unit fails at start.
    for argv in [list(command)] + list(helpers.values()):
        for a in argv[1:]:
            if a.startswith(_v('AGENT_HOME') + "/") and not any(a == b or a.startswith(b + "/") for b in binds_ro):
                raise ManifestError(f"{w}: {a} is in the operator's home but not inside a sandbox.bind_read_only path")
    rms = _opt(sb, "runtime_max_sec", int, 3600, f"{w}.sandbox")
    read_everything = _opt(sb, "read_everything", bool, False, f"{w}.sandbox")
    idle_priority = _opt(sb, "idle_priority", bool, False, f"{w}.sandbox")

    io = data.get("io", {})
    _check_keys(io, {"reads_pub", "publishes", "pub_readers", "consumes_queue", "submits_to", "journal_units",
                     "unit_results"}, f"{w}.io")
    # the adapters: the last result of another user's systemd USER units (unit names and ok/failed only, no output),
    # summarized by i17-jread from the user manager's own journal lines. Only the operator's units exist to read.
    unit_results = _strlist(io, "unit_results", f"{w}.io", READER_RE)
    for u in unit_results:
        if u not in _v('UNIT_RESULT_USERS'):
            raise ManifestError(f"{w}.io.unit_results: {u} (only {', '.join(_v('UNIT_RESULT_USERS'))})")
    # journal reads through i17-jread;
    # install/jread_policy.py turns them into the class user's entry in /etc/i17/jread.json
    journal_units = _strlist(io, "journal_units", f"{w}.io", JOURNAL_UNIT_RE)
    if len(journal_units) > 16:
        raise ManifestError(f"{w}.io.journal_units: at most 16")
    if cls == HEAL_AGENT_CLASS and (journal_units or unit_results):
        raise ManifestError(f"{w}.io: heal-agent journal reads come from the healer's scope")
    reads_pub = _strlist(io, "reads_pub", f"{w}.io", CLASS_RE)
    submits = _strlist(io, "submits_to", f"{w}.io", CLASS_RE)
    publishes = _opt(io, "publishes", bool, False, f"{w}.io")
    # Non-job readers of /srv/pub/<class> get a named ACL entry (read and traverse; default ACL for new files),
    # because a group added to the operator reaches its user units only when its user manager restarts. Job readers
    # use reads_pub (group pub-<class>), never this.
    pub_readers = _strlist(io, "pub_readers", f"{w}.io", READER_RE)
    if pub_readers and not publishes:
        raise ManifestError(f"{w}.io.pub_readers: needs publishes = true")
    for r in pub_readers:
        if r.startswith("job-") or r == "root":
            raise ManifestError(f"{w}.io.pub_readers: {r} (job classes use reads_pub; root reads anyway)")

    routes_in = data.get("routes", {})
    if not isinstance(routes_in, dict):
        raise ManifestError(f"{w}.routes: expected a table")
    routes = {}
    for name, d in routes_in.items():
        if name not in registry.routes():
            raise ManifestError(f"{w}.routes: unknown route {name!r} (known: {', '.join(registry.routes())})")
        routes[name] = _route(name, d, f"{w}.routes.{name}")
    agent = None
    hermes = isinstance(data.get("agent"), dict) and data["agent"].get("engine") == "hermes"
    service = _service(data.get("service"), w)
    if "agent" in data:
        if not private_network or forward:
            raise ManifestError(f"{w}.sandbox: [agent] needs private_network = true and no forwarders (gateway only)")
        if hermes:
            if command != _agent_runner() or helpers != {"test": _agent_runner() + ["--test"]}:
                raise ManifestError(f"{w}: Hermes needs exactly the agent job runner and its --test helper")
            if not service or service["ingress"] or "schedule" in data:
                raise ManifestError(f"{w}: Hermes needs [service] without TCP ingress or a schedule")
            for key in ("stop_post", "after_run", "adapters", "credentials", "environment"):
                if key in data:
                    raise ManifestError(f"{w}.{key}: not allowed for a Hermes agent job")
            if reads_pub or publishes or submits or io.get("consumes_queue") or journal_units or unit_results or binds_rw:
                raise ManifestError(f"{w}: Hermes uses only its private state and optional read-only inputs")
            if read_everything or hardening_opt_out:
                raise ManifestError(f"{w}.sandbox: Hermes requires the standard job sandbox without opt-outs")
            agent = _hermes_agent(data["agent"], f"{w}.agent", routes=routes)
        else:
            for key in ("service", "stop_post", "after_run"):
                if key in data:
                    raise ManifestError(f"{w}.{key}: remove it for an [agent] one-shot job")
            if "queue_trigger" in data.get("schedule", {}):
                raise ManifestError(f"{w}.schedule.queue_trigger: remove it for an [agent] one-shot job")
            agent = _agent(data["agent"], w, command=command, binds_ro=binds_ro, rms=rms, routes=routes,
                           publishes=publishes)
    adapters = _strlist(data, "adapters", w)
    for a in adapters:
        if a in registry.route_adapters():
            raise ManifestError(f"{w}.adapters: {a} is a built route now: name it as [routes.{a}] with its verbs")
        if a not in registry.stub_adapters():
            raise ManifestError(f"{w}.adapters: unknown adapter {a!r}")

    q = data.get("quota", {})
    _check_keys(q, {"requests_per_minute", "max_connections", "llm_tokens_per_hour"}, f"{w}.quota")
    creds = data.get("credentials", {})
    _check_keys(creds, {"raw"}, f"{w}.credentials")
    raw = _strlist(creds, "raw", f"{w}.credentials")
    rotation = config.site().v("credentials", "rotating")
    rotating = ""
    for c in raw:
        if c not in _v('RAW_CREDENTIALS'):
            raise ManifestError(f"{w}.credentials.raw: {c!r} is not in [credentials] raw of site.toml")
        if c in rotation:
            if rotation[c] != cls:
                raise ManifestError(f"{w}.credentials.raw: {c!r} is a rotating credential of class {rotation[c]} only")
            if rotating:
                raise ManifestError(f"{w}.credentials.raw: at most one rotating credential per class")
            rotating = c
    if rotating:
        for what, argv in [("command", command)] + [(f"helpers.{h}", c) for h, c in helpers.items()]:
            _check_framework_code(argv, f"{w}.{what}")
        if data.get("stop_post"):
            raise ManifestError(f"{w}.stop_post: not allowed with a rotating credential")
    if read_everything:
        # the design: only job-backup, never on the job network, only with its own restic credential,
        # and only running root-owned framework code (helpers too).
        if cls not in _v('READ_EVERYTHING_CLASSES'):
            raise ManifestError(f"{w}.sandbox.read_everything: only class(es) {', '.join(_v('READ_EVERYTHING_CLASSES'))}")
        if private_network:
            raise ManifestError(f"{w}.sandbox.read_everything: needs private_network = false (restic server)")
        if "restic" not in raw:
            raise ManifestError(f"{w}.sandbox.read_everything: needs credentials.raw = [\"restic\"]")
        if binds_ro or binds_rw:
            raise ManifestError(f"{w}.sandbox.read_everything: no binds (it reads in place, read-only)")
        # every command the unit runs with CAP_DAC_READ_SEARCH: the main command, the helpers and ExecStopPost=
        stop_post_in = data.get("stop_post", [])
        for what, argv in [("command", list(command))] + [(f"helpers.{h}", c) for h, c in helpers.items()] + \
                ([("stop_post", stop_post_in)] if stop_post_in else []):
            _check_framework_code(argv, f"{w}.{what}")
    # a class that reaches Anthropic carries its OWN setup-token (pass-through: the gateway never
    # adds one), and a class with a setup-token has no use for it without the route.
    if "anthropic" in routes and "claude-token" not in raw:
        raise ManifestError(f"{w}: routes.anthropic needs credentials.raw = [\"claude-token\"] (the class's own setup-token)")
    if "claude-token" in raw and "anthropic" not in routes:
        raise ManifestError(f"{w}: credentials.raw claude-token without routes.anthropic")
    stop_post = data.get("stop_post", [])
    if stop_post:
        if not isinstance(stop_post, list) or not all(isinstance(c, str) for c in stop_post) \
                or not stop_post[0].startswith("/") or stop_post[0].startswith("/home/"):
            raise ManifestError(f"{w}.stop_post: absolute command list outside /home")
        for a in stop_post[1:]:
            if a.startswith(_v('AGENT_HOME') + "/") and not any(a == b or a.startswith(b + "/") for b in binds_ro):
                raise ManifestError(f"{w}.stop_post: {a} is in the operator's home but not inside a sandbox.bind_read_only path")
    after_run = _opt(data, "after_run", str, "", w)
    if after_run:
        if after_run not in helpers or after_run == "test":
            raise ManifestError(f"{w}.after_run: {after_run!r} is not a helper of this class (nor test)")
        if stop_post:
            raise ManifestError(f"{w}.after_run: one step after a run; drop stop_post")
        if after_run == queue_trigger:
            raise ManifestError(f"{w}.after_run: helper {after_run} is the queue trigger")
    if rotating and service and service["ingress"]:
        raise ManifestError(f"{w}.service.ingress: not allowed with the private rotating directory")
    if path_changed and service is not None:
        raise ManifestError(f"{w}.schedule.path_changed: not for a [service] class")
    # plugins of the site package (e.g. a full-screen browser class kind): each parses its own tables and refuses what its kind
    # cannot hold; `parts` says which capabilities the manifest asks for
    ext: dict = {}
    ctx = {"data": data, "cls": cls, "uid": uid, "command": command, "helpers": helpers, "sandbox": sb,
           "private_network": private_network, "where": w, "parts": {
               "routes": routes, "adapters": adapters, "raw": raw, "forward": forward,
               "schedule": on_cal or tf["on_boot_sec"] or path_changed or helper_schedules, "service": service,
               "binds": binds_ro or binds_rw, "stop_post": stop_post,
               "io": reads_pub or submits or publishes or io.get("consumes_queue") or journal_units or unit_results}}
    for e in exts:
        v = e.parse(ctx)
        if v is not None:
            ext[e.name] = v
    exclusive = [e.name for e in exts if e.name in ext and getattr(e, "class_kind", False)]
    if agent and (exclusive or any(getattr(e, "own_unit", False) for e in exts if e.name in ext)):
        raise ManifestError(f"{w}.agent: use the standard job unit, not a site class kind")
    if (forward or (service and service["ingress"])) and not private_network:
        raise ManifestError(f"{w}: forwarders and ingress are for PrivateNetwork classes")
    if service is not None:
        if on_cal or tf["on_boot_sec"]:
            raise ManifestError(f"{w}: a [service] class runs always; it has no schedule")
        if stop_post:
            raise ManifestError(f"{w}.stop_post: not for a [service] class")
        if after_run:
            raise ManifestError(f"{w}.after_run: not for a [service] class")
        if mlt < 3600:
            raise ManifestError(f"{w}.token.max_lifetime_seconds: a [service] class recycles at this age; at least 3600")
    env = data.get("environment", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        raise ManifestError(f"{w}.environment: table of strings")
    for k in env:
        if not re.fullmatch(r"^[A-Z][A-Z0-9_]{0,63}$", k):
            raise ManifestError(f"{w}.environment: bad name {k}")
        ep = config.site().env_prefix
        if k in (f"{ep}_HEARTBEAT", f"{ep}_GW", f"{ep}_GATE_SOCKET", f"{ep}_INGRESS_DIR") or k.startswith(f"{ep}_FORWARD_") or k in ("HOME", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "CLAUDE_CONFIG_DIR",
                 "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "NODE_OPTIONS") or k.startswith("XDG_"):
            raise ManifestError(f"{w}.environment: {k} is set by the generator or forbidden")
        if rotating and (k == f"{ep}_ROTATING_DIR" or k.startswith("LD_") or
                         k in ("GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "INVOCATION_ID")):
            raise ManifestError(f"{w}.environment: {k} is reserved for a class with a root stop hook")
        if agent and (k.startswith(f"{ep}_AGENT_") or k in {
            f"{ep}_{suffix}" for suffix in ("CLASS", "PUB_DIR", "CLAUDE_BIN", "CLAUDE_SETTINGS", "CODEX_BIN")
        } or k == "STATE_DIRECTORY"):
            raise ManifestError(f"{w}.environment: {k} is set by the agent job unit")

    for rname in test_without:
        if rname not in routes:
            raise ManifestError(f"{w}.token.test_without: {rname} is not a route of this class")
    if queue_trigger:
        if queue_trigger != "@main" and (queue_trigger not in helpers or queue_trigger == "test"):
            raise ManifestError(f"{w}.schedule.queue_trigger: expected '@main' or a helper other than test")
        if queue_trigger == "@main" and path_changed:
            raise ManifestError(f"{w}.schedule: queue_trigger = '@main' and path_changed use the same path unit")
        if queue_trigger in helper_schedules:
            raise ManifestError(f"{w}.schedule.queue_trigger: helper {queue_trigger} also has a timer")
        if not _opt(io, "consumes_queue", bool, False, f"{w}.io"):
            raise ManifestError(f"{w}.schedule.queue_trigger: needs io.consumes_queue = true (its own queue)")
        if service is not None or exclusive:
            raise ManifestError(f"{w}.schedule.queue_trigger: not for a [service] or [{(exclusive or ['service'])[0]}] class")
    if "anthropic" in routes and "MemoryDenyWriteExecute" not in hardening_opt_out:
        # measured: Claude Code maps writable+executable memory at startup (its JIT); the unit would kill it.
        # Said here, not silently dropped, so the opt-out is visible in the manifest and in --check.
        raise ManifestError(f"{w}: routes.anthropic runs Claude Code (a JIT runtime): add [sandbox.hardening_opt_out] "
                            f"MemoryDenyWriteExecute = \"<reason>\"")
    if "IPAddressDeny" in hardening_opt_out and not private_network:
        raise ManifestError(f"{w}.sandbox.hardening_opt_out.IPAddressDeny: only PrivateNetwork classes get the "
                            f"loopback-only rule (this class keeps its ip_address_allow list)")
    if "anthropic" in routes and routes["anthropic"].get("edit_tool") and cls not in _v('EDIT_TOOL_CLASSES'):
        raise ManifestError(f"{w}.routes.anthropic.edit_tool: only class(es) {', '.join(_v('EDIT_TOOL_CLASSES'))}")
    if "slack-socket" in routes and cls != config.site().v("slack_socket", "class"):
        raise ManifestError(f"{w}.routes.slack-socket: only the class named in [slack_socket] class receives the events")
    if "slack-socket" in routes and not _opt(io, "consumes_queue", bool, False, f"{w}.io"):
        raise ManifestError(f"{w}.routes.slack-socket: needs io.consumes_queue = true (the events land in its queue)")
    m = Manifest(
        job_class=cls, uid=uid, description=_opt(data, "description", str, "", w), command=list(command),
        helpers=helpers, on_calendar=on_cal, persistent=persistent, accuracy_sec=accuracy,
        on_boot_sec=tf["on_boot_sec"], on_unit_active_sec=tf["on_unit_active_sec"],
        helper_schedules=helper_schedules, enabled=_opt(data, "enabled", bool, True, w), ttl=ttl,
        max_lifetime=mlt, runtime_max_sec=rms, private_network=private_network, ip_address_allow=ip_allow,
        read_everything=read_everything, idle_priority=idle_priority,
        bind_read_only=binds_ro, bind_read_write=binds_rw, reads_pub=reads_pub,
        publishes=publishes, pub_readers=pub_readers, journal_units=journal_units, unit_results=unit_results,
        consumes_queue=_opt(io, "consumes_queue", bool, False, f"{w}.io"), submits_to=submits, routes=routes,
        adapters=adapters, requests_per_minute=_opt(q, "requests_per_minute", int, 30, f"{w}.quota"),
        max_connections=_opt(q, "max_connections", int, 4, f"{w}.quota"),
        llm_tokens_per_hour=_opt(q, "llm_tokens_per_hour", int, 0, f"{w}.quota"), raw_credentials=raw,
        environment=dict(env), stop_post=list(stop_post), service=service, forward=forward, source=source, raw=data,
        ext=ext, path_changed=path_changed, test_without=list(test_without),
        queue_trigger=queue_trigger, after_run=after_run, hardening_opt_out=hardening_opt_out,
        agent=agent, code_roots=code_roots,
        rotating_credential=rotating,
    )
    custom_unit = own_unit(m)
    if rotating and custom_unit:
        raise ManifestError(f"{w}.credentials.raw: a rotating credential needs the standard job unit")
    _check_release_paths(m, w, custom_unit)
    if not custom_unit:
        _check_entry_points(m, w)
    return m


def own_unit(m: "Manifest") -> bool:
    """A class whose plugin writes its whole unit with its own short hardening list and no mount namespace (an
    always-on display; plugin.Plugin.own_unit)."""
    if not m.ext:
        return False
    from common import registry
    return any(getattr(e, "own_unit", False) for e in registry.extensions() if e.name in m.ext)


INTERPRETER_RE = re.compile(r"^(python[0-9.]*|bash|sh|dash|zsh|node|nodejs|bun|deno|perl|ruby|env)$")


def entry_point(argv: list[str]) -> tuple[str, ...]:
    """The part of a command that decides what runs: the executable alone, or for an interpreter (python, bash,
    node, env, ...) every argument up to and including its script (the first absolute path), or the whole command
    when it names no script (python -c, node -e)."""
    if not INTERPRETER_RE.fullmatch(os.path.basename(argv[0])):
        return (argv[0],)
    for i, a in enumerate(argv[1:], 1):
        if a.startswith("/"):
            return tuple(argv[:i + 1])
    return tuple(argv)


def _check_entry_points(m: "Manifest", w: str) -> None:
    """The install TEST must prove the class can start under NoExecPaths=. (1) No command the unit executes (the
    main command, a helper, stop_post; the bridge execs the same argv[0]) lives under a path NoExecPaths= covers:
    execve there fails. (2) The TEST helper runs the class's own entry point, so the TEST unit (which gets the main
    unit's hardening lines, NoExecPaths= included) loads the same program and code."""
    from manifest import generate
    if "NoExecPaths" not in m.hardening_opt_out:
        noexec = generate.writable_paths(m)
        runs = [("command", m.command)] + [(f"helpers.{h}", c) for h, c in m.helpers.items()] + \
            ([("stop_post", m.stop_post)] if m.stop_post else [])
        for what, argv in runs:
            exe = os.path.normpath(argv[0])      # the spelling the kernel resolves (//, /./, ..); links: the TEST
            hit = next((p for p in noexec if exe == p or exe.startswith(p.rstrip("/") + "/")), None)
            if hit:
                raise ManifestError(f"{w}.{what}: {argv[0]} is under {hit}, which NoExecPaths= makes non-executable "
                                    f"for this class (install it under /usr/local or /srv/jobs, read-only)")
    want = entry_point(m.command)
    if "test" in m.helpers and tuple(m.helpers["test"][:len(want)]) != want:
        raise ManifestError(f"{w}.helpers.test: runs {' '.join(m.helpers['test'])}, the class runs "
                            f"{' '.join(want)}: the TEST must start with the class's own entry point "
                            f"(with a test flag) so it proves that entry point runs under the unit's hardening")


def load(path: str) -> Manifest:
    with open(path, "rb") as f:
        data = tomllib.load(f)
    m = parse(data, source=path)
    base = os.path.basename(path)
    if base.endswith(".toml") and base not in ("job.toml", f"{m.job_class}.toml"):
        raise ManifestError(f"{path}: file name must be job.toml or {m.job_class}.toml")
    return m


def _toml_string(value: str) -> str:
    # TOML basic strings use JSON's escapes, and also require DEL to be escaped.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", r"\u007f")


def _toml_value(value: Any) -> str:
    # The values come from tomllib, including any nested tables owned by plugins.
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (date, time)):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(map(_toml_value, value)) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_toml_string(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    return str(value)  # TOML integers and floats (including inf and nan)


def installed_manifest(m: Manifest) -> str:
    """Render the bundle's manifest with the Telegram destination already validated by load()."""
    routes = m.raw.get("routes", {})
    telegram = routes.get("telegram", {})
    if "target" not in telegram:
        with open(m.source, encoding="utf-8") as f:
            return f.read()

    pinned = {k: v for k, v in telegram.items() if k != "target"}
    grant = m.routes["telegram"]
    pinned.update(chat_id=grant["chat_id"], topic=grant["topic"])
    data = dict(m.raw, routes=dict(routes, telegram=pinned))

    # Re-render data, not matching source lines: a route can also be an inline table or use dotted keys.
    lines = [f"{_toml_string(k)} = {_toml_value(v)}" for k, v in data.items() if not isinstance(v, dict)]
    for key, table in data.items():
        if isinstance(table, dict):
            lines.extend(("", f"[{_toml_string(key)}]"))
            lines.extend(f"{_toml_string(k)} = {_toml_value(v)}" for k, v in table.items())
    return "\n".join(lines) + "\n"


def load_dir(path: str) -> dict[str, Manifest]:
    """Load /etc/i17/jobs/*.toml (or jobs/*/job.toml). Duplicate class, uid or unit = error."""
    out: dict[str, Manifest] = {}
    files = []
    if not os.path.isdir(path):
        return out
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if name.endswith(".toml") and os.path.isfile(p):
            files.append(p)
        elif os.path.isfile(os.path.join(p, "job.toml")):
            files.append(os.path.join(p, "job.toml"))
    uids: dict[int, str] = {}
    for p in files:
        m = load(p)
        if m.job_class in out:
            raise ManifestError(f"duplicate class {m.job_class}")
        if m.uid in uids:
            raise ManifestError(f"uid {m.uid} used by {uids[m.uid]} and {m.job_class}")
        uids[m.uid] = m.job_class
        out[m.job_class] = m
    check_units(out)
    return out


def check_units(manifests: dict[str, Manifest]) -> None:
    """Every unit name (the units, timers and the `jobctl shell` unit) belongs to one class only. Class "daily" with
    helper "score-x" and class "daily-score" with helper "x" both name <prefix>-job-daily-score-x.service; the mint would
    refuse to start on that ("claimed twice"), for every class, so an install checks it before writing anything."""
    owner: dict[str, str] = {}
    for m in manifests.values():
        names = m.units + [m.shell_unit] + m.timers + [u for u in (m.path_unit, m.queue_path_unit) if u]
        for u in names:
            if owner.get(u, m.job_class) != m.job_class:
                raise ManifestError(f"unit {u} is named by both class {owner[u]} and class {m.job_class}")
            owner[u] = m.job_class


class ManifestIndex:
    """unit -> manifest lookup for the mint."""

    def __init__(self, manifests: dict[str, Manifest]):
        self.by_class = manifests
        self.by_unit: dict[str, Manifest] = {}
        check_units(manifests)
        for m in manifests.values():
            for u in m.units + [m.shell_unit]:
                if u in self.by_unit:
                    raise ManifestError(f"unit {u} claimed twice")
                self.by_unit[u] = m

    @classmethod
    def from_dir(cls, path: str) -> "ManifestIndex":
        return cls(load_dir(path))

    def for_unit(self, unit: str) -> Manifest | None:
        return self.by_unit.get(unit)
