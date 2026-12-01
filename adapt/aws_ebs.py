"""The AWS login adapter `aws-ebs`: fixed EBS verbs with an AWS identity the caller never holds, plus a forced-command
SSH verb per listed host (grow the filesystem, read its free space).

Why an adapter: growing a cloud data volume takes three rights (read the volume, snapshot it, modify its size) and one
host command (extend the filesystem). Handing a session those rights means an AWS role and a shell key it can use for
anything they allow. Here the service holds both, and a caller can only ask for a fixed verb on a NAME the site config
lists. Every rule IAM cannot express (only bigger, at most the cap, size only, not during a window, not while a
modification runs, only after a recent snapshot) is checked here before any AWS write. See docs/aws-ebs.md.

Its own service (`<prefix>-aws-ebs.service`), own user, own sealed credentials, own state, one door:
  the Unix socket (--socket, mode 0666): the caller is named by the KERNEL (SO_PEERCRED) and its uid must be in the
  config's caller_uids, the same check the gate makes on its own socket. No job class reaches this adapter: no
  manifest may grant the route (the gate has no builder for it), so the operator's session is the only caller.

Identity (IAM Roles Anywhere): the AWS signing helper's `credential-process` with the site's certificate (public,
root-owned) and the private key from $CREDENTIALS_DIRECTORY (systemd LoadCredentialEncrypted=). With a TPM key
(`identity.tpm_key`) the key file is a TSS2 blob only this host's TPM can use. Sessions last at most one hour
(`identity.session_seconds`, 900..3600) and are cached in memory only, until five minutes before they end.

AWS calls: the EC2 Query API over HTTPS (ec2.<region>.amazonaws.com, the system's CA store), signed with Signature
Version 4 (common/aws_sigv4.py). The actions used: DescribeVolumes, DescribeVolumesModifications, DescribeSnapshots,
CreateSnapshot (with TagSpecification) and ModifyVolume (VolumeId and Size, nothing else). Nothing else is ever sent.

Hosts: ssh with the sealed key (used as a file, never read here) and strict host keys from the config's known_hosts.
The adapter sends `df <volume id>` or `resize <volume id> <GiB> <not-after>`, the id of the one volume the config
ties to the host. The host's authorized_keys line FORCES a gate that accepts exactly those strings for its own volume
id, derives the device path from that id (/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_<id without the dash>),
checks that the device reports that NVMe serial and that the mount is ext4 on it; the resize names that serial path
and the checked size, and does not start after its not-after time. So the adapter and the gate cannot mean two
different volumes, and the filesystem never grows past the size the adapter checked.

Every write (snapshot, grow, resize) is logged as one JSON line: verb, caller uid, volume or host name, the AWS id and
the result. Never a credential, a session token, a key path's contents or a response body: an AWS error reaches the
caller and the journal as its error code only (a fixed shape), never its message text.

Writes refuse while the host clock is not known to be NTP-synchronised (timedatectl NTPSynchronized=yes, nothing
else counts), and every window check runs again immediately before the HTTPS send or the ssh dispatch it guards, with
a margin that covers the request's own timeout. The process makes itself
non-dumpable and sets a zero core limit at start, so a crash cannot write the cached session to disk.
"""

from __future__ import annotations

import argparse
import calendar
import ctypes
import datetime as _dt
import http.client
import json
import math
import os
import queue
import re
import resource
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import aws_sigv4  # noqa: E402
from common import ebs_verbs as ev  # noqa: E402
from common.log import Log  # noqa: E402

EC2_VERSION = "2016-11-15"
MAX_BODY = 16384
AWS_BODY_CAP = 4 * 1024 * 1024
SSH = "/usr/bin/ssh"
HOST_OUT_CAP = 65536
AWS_TIMEOUT_S = 30         # one HTTPS request to EC2
SESSION_MARGIN_S = 300
MIN_GROW_GAP_S = 21600     # AWS: a volume can be modified again only after about six hours
BUSY_STATES = ("modifying", "optimizing")
DONE_STATES = ("optimizing", "completed")
# EBS types whose IOPS and throughput do not follow the size: a size-only grow leaves their performance as it is.
# gp2 (IOPS 3 per GiB), st1 and sc1 (throughput per TiB) and anything unknown change with the size: refused unless the
# volume's config says allow_performance_change_with_size.
SIZE_FIXED_PERF_TYPES = ("gp3", "io1", "io2")
GIB = 1024 ** 3
CLOCK_MARGIN_S = 120       # a window counts as open this long after its end, against a clock a little fast
DISPATCH_MARGIN_S = 60     # the last window check looks this far ahead, and each write must START within it:
HTTPS_START_S = DISPATCH_MARGIN_S - AWS_TIMEOUT_S   # an AWS write is refused unsent unless its request starts this
                           # soon after the last check (connect and TLS included); its own write is bounded by the
                           # 30 s socket timeout. A host resize carries a not-after time the gate checks itself.
TIMEDATECTL = "/usr/bin/timedatectl"
MAX_CONN = 8               # open requests at once (allowed callers only; others are refused before a thread starts)
CONN_TIMEOUT_S = 30        # per read or write on an accepted connection
REQUEST_DEADLINE_S = 30    # the whole request (headers and body) must arrive within this, however it trickles
GATE_REFUSED = 125         # the host gate's exit when the mount is not ext4 on the volume it was asked for
GATE_LATE = 123            # the host gate's exit when a resize arrives after its not-after time (nothing ran)
SNAP_PAGE = 500            # DescribeSnapshots MaxResults per page
SNAP_PAGES = 20            # at most this many pages; more matching snapshots refuse (502) rather than guess

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
VOL_RE = re.compile(r"^vol-[0-9a-f]{8,17}$")
SNAP_RE = re.compile(r"^snap-[0-9a-f]{8,17}$")
CRED_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")
ABS_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HOSTADDR_RE = re.compile(r"^([0-9]{1,3}(\.[0-9]{1,3}){3}|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$")
AWS_CODE_RE = re.compile(r"^[A-Za-z0-9.]{1,64}$")
TAG_KEY_RE = re.compile(r"^(?!aws:)[A-Za-z0-9 _.:/=+@-]{1,128}$")
TAG_VAL_RE = re.compile(r"^[A-Za-z0-9 _.:/=+@-]{0,256}$")
DAILY_RE = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])$")
ISO_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
AWS_TIME_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(Z|\+00:00)$")
WHY_RE = re.compile(r"^[^\x00-\x1f]{1,120}$")


class ConfigError(Exception):
    pass


class Fail(Exception):
    """An answer for the caller: status and a message with no secret and no upstream body."""

    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


# ------------------------------------------------------------------ config

def _iso(s: str) -> float:
    return float(calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")))


def _int(v, lo: int, hi: int, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise ConfigError(f"{what}: a whole number {lo}..{hi}")
    return v


def _keys(d, need: set, what: str, optional: set = frozenset()) -> None:
    if not isinstance(d, dict):
        raise ConfigError(f"{what}: an object")
    have = set(d) - {"comment"}
    if need - have or have - need - set(optional):
        raise ConfigError(f"{what}: keys must be {sorted(need)}" + (f" (+ {sorted(optional)})" if optional else ""))


def _re(v, rx: re.Pattern, what: str) -> str:
    if not isinstance(v, str) or not rx.fullmatch(v):
        raise ConfigError(f"{what}: does not match {rx.pattern}")
    return v


def _windows(ws, what: str) -> list[dict]:
    if not isinstance(ws, list) or len(ws) > 20:
        raise ConfigError(f"{what}: a list of at most 20 windows")
    out = []
    for i, w in enumerate(ws):
        wi = f"{what}[{i}]"
        if isinstance(w, dict) and "daily_utc" in w:
            _keys(w, {"daily_utc", "why"}, wi)
            m = DAILY_RE.fullmatch(w["daily_utc"]) if isinstance(w["daily_utc"], str) else None
            if not m:
                raise ConfigError(f"{wi}.daily_utc: HH:MM-HH:MM (UTC)")
            s, e = int(m[1]) * 60 + int(m[2]), int(m[3]) * 60 + int(m[4])
            if s == e:
                raise ConfigError(f"{wi}.daily_utc: start and end are the same")
            out.append({"daily": (s, e), "label": w["daily_utc"] + " UTC daily", "why": _re(w["why"], WHY_RE, f"{wi}.why")})
        else:
            _keys(w, {"from", "to", "why"}, wi)
            f, t = _re(w["from"], ISO_RE, f"{wi}.from"), _re(w["to"], ISO_RE, f"{wi}.to")
            if _iso(f) >= _iso(t):
                raise ConfigError(f"{wi}: from must be before to")
            out.append({"once": (_iso(f), _iso(t)), "label": f"{f} to {t}", "why": _re(w["why"], WHY_RE, f"{wi}.why")})
    return out


def load_config(path: str) -> dict:
    """The adapter's root-owned site config, validated strictly (a typo must never widen what a caller can reach)."""
    with open(path) as f:
        c = json.load(f)
    _keys(c, {"caller_uids", "region", "account_id", "identity", "volumes", "hosts"}, "config")
    uids = c["caller_uids"]
    if not isinstance(uids, list) or not uids or not all(
            isinstance(u, int) and not isinstance(u, bool) and 1 <= u < 2 ** 31 for u in uids) \
            or len(set(uids)) != len(uids):
        raise ConfigError("caller_uids: uids 1.., no duplicates, never root")
    region = _re(c["region"], REGION_RE, "region")
    acct = _re(c["account_id"], ACCOUNT_RE, "account_id")
    i = c["identity"]
    _keys(i, {"signing_helper", "certificate", "private_key_credential", "tpm_key", "trust_anchor_arn", "profile_arn",
              "role_arn", "session_seconds"}, "identity")
    ident = {
        "signing_helper": _re(i["signing_helper"], ABS_RE, "identity.signing_helper"),
        "certificate": _re(i["certificate"], ABS_RE, "identity.certificate"),
        "private_key_credential": _re(i["private_key_credential"], CRED_RE, "identity.private_key_credential"),
        "trust_anchor_arn": _re(i["trust_anchor_arn"], re.compile(
            rf"^arn:aws:rolesanywhere:{re.escape(region)}:{acct}:trust-anchor/{UUID}$"), "identity.trust_anchor_arn"),
        "profile_arn": _re(i["profile_arn"], re.compile(
            rf"^arn:aws:rolesanywhere:{re.escape(region)}:{acct}:profile/{UUID}$"), "identity.profile_arn"),
        "role_arn": _re(i["role_arn"], re.compile(rf"^arn:aws:iam::{acct}:role/[A-Za-z0-9+=,.@_-]{{1,64}}$"),
                        "identity.role_arn"),
        "session_seconds": _int(i["session_seconds"], 900, 3600, "identity.session_seconds"),
    }
    if not isinstance(i["tpm_key"], bool):
        raise ConfigError("identity.tpm_key: true or false")
    ident["tpm_key"] = i["tpm_key"]
    hosts = {}
    for n, h in enumerate(c["hosts"] if isinstance(c["hosts"], list) else [None]):
        w = f"hosts[{n}]"
        # No command strings and no device here: the adapter sends `df <volume id>` or `resize <volume id> ...` for the
        # one volume tied to the host, and the host's gate finds the device by that id (docs/aws-ebs.md, Hosts).
        _keys(h, {"name", "user", "address", "port", "key_credential", "known_hosts"}, w)
        name = _re(h["name"], ev.NAME_RE, f"{w}.name")
        if name in hosts:
            raise ConfigError(f"{w}: name {name} listed twice")
        hosts[name] = {"name": name, "user": _re(h["user"], USER_RE, f"{w}.user"),
                       "address": _re(h["address"], HOSTADDR_RE, f"{w}.address"),
                       "port": _int(h["port"], 1, 65535, f"{w}.port"),
                       "key_credential": _re(h["key_credential"], CRED_RE, f"{w}.key_credential"),
                       "known_hosts": _re(h["known_hosts"], ABS_RE, f"{w}.known_hosts")}
    vols, ids = {}, set()
    for n, v in enumerate(c["volumes"] if isinstance(c["volumes"], list) else [None]):
        w = f"volumes[{n}]"
        _keys(v, {"name", "volume_id", "max_gib", "min_gap_s", "window_lead_s", "windows", "snapshot", "host"}, w,
              optional={"allow_performance_change_with_size"})
        name = _re(v["name"], ev.NAME_RE, f"{w}.name")
        vid = _re(v["volume_id"], VOL_RE, f"{w}.volume_id")
        if name in vols or vid in ids:
            raise ConfigError(f"{w}: a name or volume id listed twice")
        s = v["snapshot"]
        _keys(s, {"tags", "required_within_s", "min_gap_s"}, f"{w}.snapshot")
        tags = s["tags"]
        if not isinstance(tags, dict) or not 1 <= len(tags) <= 10:
            raise ConfigError(f"{w}.snapshot.tags: 1..10 tags (they mark the adapter's snapshots)")
        for k, val in tags.items():
            _re(k, TAG_KEY_RE, f"{w}.snapshot.tags key")
            _re(val, TAG_VAL_RE, f"{w}.snapshot.tags[{k}]")
        host = v["host"]
        if host is not None and not isinstance(host, str):
            raise ConfigError(f"{w}.host: a listed host name or null")
        perf = v.get("allow_performance_change_with_size", False)
        if not isinstance(perf, bool):
            raise ConfigError(f"{w}.allow_performance_change_with_size: true or false")
        if host is not None and host not in hosts:
            raise ConfigError(f"{w}.host: {host!r} is not a listed host (or null)")
        if host is not None and any(x["host"] == host for x in vols.values()):
            raise ConfigError(f"{w}.host: host {host} already belongs to another volume")
        vols[name] = {"name": name, "volume_id": vid, "max_gib": _int(v["max_gib"], 1, ev.MAX_GIB, f"{w}.max_gib"),
                      "min_gap_s": _int(v["min_gap_s"], MIN_GROW_GAP_S, 30 * 86400, f"{w}.min_gap_s"),
                      "window_lead_s": _int(v["window_lead_s"], 0, 86400, f"{w}.window_lead_s"),
                      "windows": _windows(v["windows"], f"{w}.windows"),
                      "snapshot": {"tags": dict(tags),
                                   "required_within_s": _int(s["required_within_s"], 0, 7 * 86400,
                                                             f"{w}.snapshot.required_within_s"),
                                   "min_gap_s": _int(s["min_gap_s"], 600, 30 * 86400, f"{w}.snapshot.min_gap_s")},
                      "host": host, "allow_performance_change_with_size": perf}
        ids.add(vid)
    if not vols:
        raise ConfigError("volumes: at least one")
    for name in hosts:
        if not any(x["host"] == name for x in vols.values()):
            raise ConfigError(f"hosts: {name} belongs to no volume (its commands name the volume's id)")
    return {"caller_uids": list(uids), "region": region, "account_id": acct, "identity": ident, "volumes": vols,
            "hosts": hosts}


def window_block(windows: list[dict], lead_s: int, t: float, tail_s: int = 0) -> dict | None:
    """The first window that is open at t, starts within lead_s after t, or ended less than tail_s before t; None
    when none is."""
    for w in windows:
        if "once" in w:
            a, b = w["once"]
            if a - lead_s <= t < b + tail_s:
                return w
            continue
        s, e = w["daily"]
        day0 = int(t // 86400) * 86400
        for d in (-86400, 0, 86400):
            a = day0 + d + s * 60
            b = day0 + d + (e if e > s else e + 1440) * 60
            if a - lead_s <= t < b + tail_s:
                return w
    return None


def clock_synchronised(run=subprocess.run) -> str | None:
    """None when the host clock is known to be NTP-synchronised, else why not. Only timedatectl's
    NTPSynchronized=yes counts: timedated reads the kernel's own state (the kernel marks the clock unsynchronised once
    its error estimate passes 16 s), which the adapter cannot read itself because its unit blocks the @clock calls.
    A flag file's age says when the last sync was, not how far the clock has moved since, so it is not used. No
    answer counts as not synchronised (the writes refuse; reads still work)."""
    try:
        r = run([TIMEDATECTL, "show", "-p", "NTPSynchronized", "--value"], capture_output=True, text=True, timeout=10,
                stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired):
        return "timedatectl did not answer"
    ans = (r.stdout or "").strip()
    if r.returncode == 0 and ans == "yes":
        return None
    if r.returncode == 0 and ans == "no":
        return "timedatectl says NTPSynchronized=no"
    return f"timedatectl exited {r.returncode} without a yes"


def no_core_dumps() -> None:
    """The process holds an AWS session in memory: no core file, and not dumpable (prctl PR_SET_DUMPABLE 0, which
    also keeps other processes of the same uid from ptrace and /proc/<pid>/mem)."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:   # PR_SET_DUMPABLE
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0)")


# ------------------------------------------------------------------ the identity

class RolesAnywhere:
    """One-hour AWS sessions from the signing helper's credential-process. Cached in memory only."""

    def __init__(self, ident: dict, region: str, creds_dir: str | None, run=subprocess.run, now=time.time):
        self.ident, self.region, self.creds_dir, self.run, self.now = ident, region, creds_dir, run, now
        self._cached: dict | None = None
        self._lock = threading.Lock()

    def key_path(self) -> str | None:
        if not self.creds_dir:
            return None
        p = os.path.join(self.creds_dir, self.ident["private_key_credential"])
        return p if os.path.exists(p) else None

    def ready(self) -> str | None:
        if not os.path.exists(self.ident["signing_helper"]):
            return "no signing helper"
        if not os.path.exists(self.ident["certificate"]):
            return "no certificate"
        if not self.key_path():
            return f"{self.ident['private_key_credential']} not sealed for the adapter"
        return None

    def credentials(self) -> dict:
        with self._lock:
            c = self._cached
            if c and c["_exp"] - SESSION_MARGIN_S > self.now():
                return c
            why = self.ready()
            if why:
                raise Fail(503, f"aws identity: {why}")
            i = self.ident
            argv = [i["signing_helper"], "credential-process", "--certificate", i["certificate"],
                    "--private-key", self.key_path(), "--trust-anchor-arn", i["trust_anchor_arn"],
                    "--profile-arn", i["profile_arn"], "--role-arn", i["role_arn"], "--region", self.region,
                    "--session-duration", str(i["session_seconds"])]
            if i["tpm_key"]:
                argv.append("--no-tpm-key-password")
            try:
                r = self.run(argv, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            except subprocess.TimeoutExpired:
                raise Fail(504, "aws identity: the signing helper did not answer within 60 s") from None
            except OSError:
                raise Fail(503, "aws identity: the signing helper did not start") from None
            if r.returncode != 0:
                raise Fail(502, f"aws identity: the signing helper exited {r.returncode} (journal of the adapter "
                                "has no detail on purpose; run the TEST)")
            try:
                d = json.loads(r.stdout or "")
                exp = aws_time(d["Expiration"])
                if exp is None:
                    raise ValueError("expiration")
                c = {"AccessKeyId": d["AccessKeyId"], "SecretAccessKey": d["SecretAccessKey"],
                     "SessionToken": d["SessionToken"], "_exp": exp}
            except (ValueError, KeyError, TypeError):
                raise Fail(502, "aws identity: the signing helper's answer was not understood") from None
            if d.get("Version") != 1 or not all(isinstance(c[k], str) and c[k] for k in
                                                 ("AccessKeyId", "SecretAccessKey", "SessionToken")):
                raise Fail(502, "aws identity: the signing helper's answer was not understood")
            self._cached = c
            return c


# ------------------------------------------------------------------ EC2 Query API

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(el, name):
    for c in list(el) if el is not None else []:
        if _local(c.tag) == name:
            return c
    return None


def _text(el, name, default=None):
    c = _child(el, name)
    return c.text if c is not None and c.text is not None else default


def _items(el, name):
    s = _child(el, name)
    return [c for c in list(s) if _local(c.tag) == "item"] if s is not None else []


def _num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def https_transport(url: str, headers: dict, body: bytes, timeout: float = AWS_TIMEOUT_S, ready=None):
    """One POST. `ready`, when given, runs after the connection (DNS, TCP, TLS) is up and before a byte of the request
    is written; it raises to stop the call with nothing sent (a write's start deadline)."""
    u = urllib.parse.urlsplit(url)
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ssl.create_default_context())
    try:
        c.connect()
        if ready is not None:
            ready()
        c.request("POST", u.path or "/", body=body, headers=headers)
        r = c.getresponse()
        return r.status, r.read(AWS_BODY_CAP + 1)
    finally:
        c.close()


class EC2:
    def __init__(self, identity: RolesAnywhere, region: str, transport=https_transport, now=None):
        self.identity, self.region, self.transport = identity, region, transport
        self.url = f"https://ec2.{region}.amazonaws.com/"
        self.now = now

    def call(self, action: str, params: dict, before_send=None):
        """One signed EC2 Query call. `before_send`, when given, runs after everything that can take time (the
        session, the request body) and immediately before the request is signed and sent; it raises Fail to stop
        the call (a write's last window check and its saved attempt). Nothing reached EC2 when it raises. It returns
        a `ready` check that the transport runs once connected, before the request is written (NotSent stops it)."""
        creds = self.identity.credentials()
        body = urllib.parse.urlencode({"Action": action, "Version": EC2_VERSION, **params}).encode()
        ready = before_send() if before_send is not None else None
        when = _dt.datetime.fromtimestamp(self.now(), _dt.timezone.utc) if self.now else None
        h = aws_sigv4.sign("POST", self.url, {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
                           body, creds, self.region, "ec2", when)
        try:
            status, raw = self.transport(self.url, h, body, ready=ready)
        except (OSError, http.client.HTTPException, ssl.SSLError):
            raise Fail(502, f"aws: no answer from EC2 to {action} (it may or may not have acted)") from None
        if status != 200:
            # The status decides first: a 4xx is a refusal whatever its body is (empty, not XML, too large).
            code = ""
            try:
                if len(raw) <= AWS_BODY_CAP:
                    for e in ET.fromstring(raw).iter():
                        if _local(e.tag) == "Error":
                            code = _text(e, "Code", "")
                            break
            except ET.ParseError:
                pass
            raise AwsError(status, code)   # the code only: the Message text never leaves this function
        if len(raw) > AWS_BODY_CAP:
            raise Fail(502, f"aws: {action} answer too large")
        try:
            return ET.fromstring(raw)
        except ET.ParseError:
            raise Fail(502, f"aws: {action} answer is not XML (HTTP {status})") from None


class NotSent(Fail):
    """A write stopped before its request was written: EC2 never saw it."""


class AwsError(Fail):
    """An EC2 error answer, carried as its code only. The code must have the shape of an AWS error code, else it is
    'unknown'; the message text is never kept (it is upstream text and may echo request details)."""

    def __init__(self, http_status: int, code: str):
        code = code if isinstance(code, str) and AWS_CODE_RE.fullmatch(code) else "unknown"
        st = 403 if code in ("UnauthorizedOperation", "AccessDenied", "AuthFailure") else \
            404 if code.endswith(".NotFound") else 409 if code in ("IncorrectModificationState",
                                                                   "VolumeModificationRateExceeded") else 502
        note = " (the role does not allow this)" if code == "UnauthorizedOperation" else ""
        super().__init__(st, f"aws: {code} (HTTP {int(http_status)}){note}")
        self.code, self.http_status = code, http_status

    def refused(self) -> bool:
        """EC2 answered 4xx: the request was refused, so the write did not happen."""
        return 400 <= self.http_status < 500


def project_volume(it) -> dict:
    return {"volume_id": _text(it, "volumeId"), "size_gib": _num(_text(it, "size")),
            "type": _text(it, "volumeType"), "iops": _num(_text(it, "iops")),
            "throughput": _num(_text(it, "throughput")), "state": _text(it, "status"),
            "zone": _text(it, "availabilityZone"), "encrypted": _text(it, "encrypted") == "true",
            "multi_attach": _text(it, "multiAttachEnabled") == "true",
            "attachments": [{"instance_id": _text(a, "instanceId"), "device": _text(a, "device"),
                             "state": _text(a, "status")} for a in _items(it, "attachmentSet")]}


def project_modification(it) -> dict:
    return {"state": _text(it, "modificationState"), "progress": _num(_text(it, "progress")),
            "status_message": (_text(it, "statusMessage") or "")[:200] or None,
            "original": {"size_gib": _num(_text(it, "originalSize")), "type": _text(it, "originalVolumeType"),
                         "iops": _num(_text(it, "originalIops")), "throughput": _num(_text(it, "originalThroughput"))},
            "target": {"size_gib": _num(_text(it, "targetSize")), "type": _text(it, "targetVolumeType"),
                       "iops": _num(_text(it, "targetIops")), "throughput": _num(_text(it, "targetThroughput"))},
            "start_time": _text(it, "startTime"), "end_time": _text(it, "endTime"),
            "id": _text(it, "startTime")}   # EC2 gives a modification no id; its start time names it here


def project_snapshot(it) -> dict:
    return {"snapshot_id": _text(it, "snapshotId"), "state": _text(it, "status"),
            "progress": _text(it, "progress"), "start_time": _text(it, "startTime"),
            "size_gib": _num(_text(it, "volumeSize")),
            "tags": {_text(t, "key"): _text(t, "value", "") for t in _items(it, "tagSet")}}


def aws_time(s: str | None) -> float | None:
    if not isinstance(s, str):
        return None
    m = AWS_TIME_RE.fullmatch(s)
    return _iso(m[1] + "Z") if m else None


# ------------------------------------------------------------------ hosts

def parse_df(text: str) -> dict:
    """The gate's df answer: `df -B1 <mount>` (two lines) and `device-bytes <n>`, the size of the volume's device as
    the host's kernel sees it (the gate has checked that the mount is ext4 on that device)."""
    lines = [x for x in (text or "").splitlines() if x.strip()]
    if len(lines) != 3 or not lines[0].startswith("Filesystem"):
        raise Fail(502, "host: df answer not understood (forced command missing or an older gate?)")
    f = lines[1].split()
    if len(f) != 6 or not all(x.isdigit() for x in f[1:4]) or not re.fullmatch(r"[0-9]{1,3}%|-", f[4]):
        raise Fail(502, "host: df answer not understood")
    d = re.fullmatch(r"device-bytes ([0-9]{1,20})", lines[2].strip())
    if not d:
        raise Fail(502, "host: df answer has no device size (an older gate?)")
    size, used, avail = int(f[1]), int(f[2]), int(f[3])
    return {"filesystem": f[0][:128], "mount": f[5][:256], "size_bytes": size, "used_bytes": used,
            "avail_bytes": avail, "free_pct": round(100.0 * avail / size, 2) if size else None,
            "device_bytes": int(d[1])}


class Hosts:
    def __init__(self, hosts: dict, creds_dir: str | None, ssh: str = SSH, run=subprocess.run):
        self.hosts, self.creds_dir, self.ssh, self.run = hosts, creds_dir, ssh, run
        self.lock = threading.Lock()   # one ssh at a time

    def ready(self, name: str) -> str | None:
        h = self.hosts[name]
        key = os.path.join(self.creds_dir or "/nonexistent", h["key_credential"])
        if not self.creds_dir or not os.path.exists(key):
            return f"{h['key_credential']} not sealed for the adapter"
        if not os.path.exists(h["known_hosts"]):
            return f"no host key file for {name}"
        return None

    def command(self, name: str, command, timeout: int, guard=None) -> tuple[int, str, str]:
        """Run one command string on the host (`df <volume id>` or `resize <volume id> <GiB> <not-after>`: the gate
        accepts nothing else). `guard`, when given, runs while the ssh lock is held, immediately before the dispatch:
        it raises Fail to stop the command (a window opened while this call waited). `command` may be a function: it
        is called after the guard, so a not-after time in it counts from the last check. Returns the exit code,
        stdout and stderr (resize2fs writes its messages to stderr)."""
        why = self.ready(name)
        if why:
            raise Fail(503, f"host {name}: {why}")
        h = self.hosts[name]
        with self.lock:
            if guard is not None:
                guard()
            cmd = command() if callable(command) else command
            argv = [self.ssh, "-F", "/dev/null", "-i", os.path.join(self.creds_dir, h["key_credential"]),
                    "-p", str(h["port"]), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={h['known_hosts']}",
                    "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR",
                    "-T", f"{h['user']}@{h['address']}", cmd]
            try:
                r = self.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            except subprocess.TimeoutExpired:
                raise Fail(504, f"host {name}: no answer within {timeout} s") from None
        out, err = (r.stdout or "")[:HOST_OUT_CAP], (r.stderr or "")[:HOST_OUT_CAP]
        if r.returncode == 255 and not out:
            raise Fail(502, f"host {name}: unreachable over ssh")
        return r.returncode, out, err


# ------------------------------------------------------------------ state (rate limits survive restarts)

class State:
    """The adapter's own records, per volume. Fails closed: a missing file is a fresh start, but a file that cannot be
    read or parsed, or holds any value that is not exactly what this version writes, or a write that cannot be saved,
    refuses the write (503).

    Per volume:
      snapshot      the time of the last CreateSnapshot attempt (saved before the call; rate limit only)
      grow_attempt  the time of the last ModifyVolume attempt (saved before the call; rate limit only)
      grow          the modification EC2 STARTED for this adapter, from ModifyVolume's own answer after a successful
                    call: {"start_time", "target_gib", "original_gib"}. host_resize needs this record (or an explicit
                    adopt); an attempt alone never satisfies it.
    """

    TIME_KEYS = ("snapshot", "grow_attempt")

    def __init__(self, path: str):
        self.path = path

    @staticmethod
    def _bad_constant(name):
        raise ValueError(f"{name} is not a value")

    @classmethod
    def _valid_volume(cls, v) -> bool:
        if not isinstance(v, dict) or set(v) - {*cls.TIME_KEYS, "grow"}:
            return False
        for k in cls.TIME_KEYS:
            if k in v:
                t = v[k]
                if not isinstance(t, (int, float)) or isinstance(t, bool) or not math.isfinite(t) or t < 0:
                    return False
        if "grow" in v:
            g = v["grow"]
            if not isinstance(g, dict) or set(g) != {"start_time", "target_gib", "original_gib"} \
                    or aws_time(g["start_time"]) is None:
                return False
            for k in ("target_gib", "original_gib"):
                n = g[k]
                if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= ev.MAX_GIB:
                    return False
            if g["target_gib"] <= g["original_gib"]:
                return False
        return True

    def read(self) -> dict:
        try:
            with open(self.path) as f:
                d = json.load(f, parse_constant=self._bad_constant)   # NaN and Infinity are refused
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise Fail(503, "the adapter's state file cannot be read: writes are refused until it is fixed") from None
        vols = d.get("volumes", {}) if isinstance(d, dict) else None
        if not isinstance(d, dict) or set(d) - {"volumes"} or not isinstance(vols, dict) \
                or not all(isinstance(k, str) and self._valid_volume(v) for k, v in vols.items()):
            raise Fail(503, "the adapter's state file is not understood: writes are refused until it is fixed")
        return d

    def update(self, volume: str, fields: dict) -> dict:
        """Set fields of one volume (None removes one); durable before this returns (the file and its directory are
        fsynced). The previous values come back, for restore()."""
        d = self.read()
        cur = d.setdefault("volumes", {}).setdefault(volume, {})
        prev = {k: cur.get(k) for k in fields}
        for k, val in fields.items():
            if val is None:
                cur.pop(k, None)
            else:
                cur[k] = val
        if not self._valid_volume(cur):
            raise Fail(500, "the adapter tried to save a record it would not read back")
        tmp = None
        try:
            dirpath = os.path.dirname(self.path) or "."
            fd, tmp = tempfile.mkstemp(dir=dirpath, prefix=".state-")
            with os.fdopen(fd, "w") as f:
                json.dump(d, f, allow_nan=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            tmp = None
            dfd = os.open(dirpath, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)   # the rename itself survives a power loss
            finally:
                os.close(dfd)
        except OSError:
            raise Fail(503, "the adapter's state file cannot be written: the write is refused") from None
        finally:
            if tmp is not None:   # a failed write leaves no temporary file behind
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return prev

    def restore(self, volume: str, prev: dict) -> None:
        self.update(volume, prev)

    def last(self, volume: str, key: str) -> float | None:
        return self.read().get("volumes", {}).get(volume, {}).get(key)

    def grow_record(self, volume: str) -> dict | None:
        return self.read().get("volumes", {}).get(volume, {}).get("grow")


# ------------------------------------------------------------------ the adapter

class EBS:
    def __init__(self, cfg: dict, ec2: EC2, hosts: Hosts, state: State, log: Log, now=time.time, clock_ok=None):
        self.cfg, self.ec2, self.hosts, self.state, self.log, self.now = cfg, ec2, hosts, state, log, now
        self.clock_ok = clock_ok or clock_synchronised   # None = synchronised, else why not
        self.lock = threading.Lock()   # one write at a time
        self.allow = {"verbs": list(ev.VERBS), "volumes": sorted(cfg["volumes"]), "hosts": sorted(cfg["hosts"])}

    def dispatch(self, verb: str, caller: str, body: bytes):
        try:
            args = json.loads(body or b"{}")
            args = ev.validate(verb, args, self.allow)
        except ValueError:
            raise Fail(400, "body is not JSON") from None
        except ev.VerbError as e:
            raise Fail(e.status, e.msg) from None
        if verb == "ebs_volumes":
            return {"volumes": [{"name": v["name"], "volume_id": v["volume_id"], "max_gib": v["max_gib"],
                                 "host": v["host"]} for v in self.cfg["volumes"].values()],
                    "hosts": sorted(self.cfg["hosts"]), "region": self.cfg["region"],
                    "identity": self.ec2.identity.ready() or "ready",
                    "clock": self.clock_ok() or "synchronised"}
        if verb == "ebs_describe":
            return self.describe(self.cfg["volumes"][args["volume"]])
        if verb == "ebs_status":
            return self.status(self.cfg["volumes"][args["volume"]])
        if verb == "host_df":
            return self.host_df(args["host"])
        with self.lock:
            if verb == "ebs_snapshot":
                v = self.cfg["volumes"][args["volume"]]
                return self._logged(verb, caller, {"volume": v["name"], "volume_id": v["volume_id"]}, self.snapshot, v)
            if verb == "ebs_grow":
                v = self.cfg["volumes"][args["volume"]]
                return self._logged(verb, caller, {"volume": v["name"], "volume_id": v["volume_id"],
                                                   "size_gib": args["size_gib"]}, self.grow, v, args["size_gib"])
            adopt = args.get("adopt_modification")
            target = {"host": args["host"], **({"adopt_modification": adopt} if adopt else {})}
            return self._logged(verb, caller, target, self.host_resize, args["host"], adopt)

    def _logged(self, verb, caller, target, fn, *a):
        try:
            out = fn(*a)
        except Fail as e:
            self.log.event("write", verb=verb, caller=caller, **target,
                           result="refused" if e.status < 500 else "failed", status=e.status, reason=e.msg)
            e.logged = True   # the door does not journal it a second time
            raise
        self.log.event("write", verb=verb, caller=caller, **target, result="done",
                       **{k: out[k] for k in ("snapshot_id", "modification_state", "modification_id", "rc",
                                              "already") if k in out})
        return out

    # -------------------------------------------------------------- reads

    def _volume(self, v: dict) -> dict:
        root = self.ec2.call("DescribeVolumes", {"VolumeId.1": v["volume_id"]})
        items = _items(root, "volumeSet")
        if len(items) != 1:
            raise Fail(404, f"volume {v['name']} not found in {self.cfg['region']}")
        out = project_volume(items[0])
        if out["volume_id"] != v["volume_id"]:
            raise Fail(502, "aws: DescribeVolumes answered another volume")
        return out

    def _modifications(self, v: dict) -> list[dict]:
        try:
            root = self.ec2.call("DescribeVolumesModifications", {"VolumeId.1": v["volume_id"]})
        except AwsError as e:
            if e.code == "InvalidVolumeModification.NotFound":
                return []
            raise
        mods = [project_modification(it) for it in _items(root, "volumeModificationSet")]
        return sorted(mods, key=lambda m: aws_time(m["start_time"]) or 0, reverse=True)

    def _snapshots(self, v: dict) -> list[dict]:
        params = {"Owner.1": "self", "Filter.1.Name": "volume-id", "Filter.1.Value.1": v["volume_id"]}
        for n, (k, val) in enumerate(sorted(v["snapshot"]["tags"].items()), start=2):
            params[f"Filter.{n}.Name"] = f"tag:{k}"
            params[f"Filter.{n}.Value.1"] = val
        snaps, token = [], None
        for _ in range(SNAP_PAGES):
            page = {**params, "MaxResults": str(SNAP_PAGE), **({"NextToken": token} if token else {})}
            root = self.ec2.call("DescribeSnapshots", page)
            snaps += [project_snapshot(it) for it in _items(root, "snapshotSet")]
            token = _text(root, "nextToken")
            if not token:
                break
        else:
            raise Fail(502, f"aws: more than {SNAP_PAGE * SNAP_PAGES} snapshots of {v['name']} carry the adapter's "
                            "tags; remove old ones (the newest cannot be known from a partial listing)")
        snaps = [s for s in snaps if all(s["tags"].get(k) == val for k, val in v["snapshot"]["tags"].items())]
        return sorted(snaps, key=lambda s: aws_time(s["start_time"]) or 0, reverse=True)[:10]

    def describe(self, v: dict) -> dict:
        out = self._volume(v)
        out["name"], out["max_gib"] = v["name"], v["max_gib"]
        return out

    def _window(self, v: dict, ahead: int = 0, t: float | None = None) -> dict | None:
        w = window_block(v["windows"], v["window_lead_s"] + ahead, self.now() if t is None else t, CLOCK_MARGIN_S)
        return {"window": w["label"], "why": w["why"]} if w else None

    def _guard(self, v: dict, ahead: int = 0) -> float:
        """Before every write, and again immediately before the HTTPS send or ssh dispatch (then with `ahead`, a
        margin that covers the request's own timeout): the clock must be known to be synchronised and no window may
        be open or near. Returns the one time the window check used: it cleared [t, t + ahead] (no window or its
        lead starts in it), so a deadline of t + ahead, never later, is inside what was checked."""
        why = self.clock_ok()
        if why:
            raise Fail(503, f"refused: the clock is not known to be NTP-synchronised ({why})")
        t = self.now()
        w = self._window(v, ahead, t)
        if w:
            raise Fail(409, f"refused: inside or {(v['window_lead_s'] + ahead) // 60} min before window {w['window']} "
                            f"({w['why']})")
        return t

    @staticmethod
    def _in_policy(v: dict, orig: dict, target: dict) -> bool:
        """A size-only change: the same, known type; IOPS and throughput exactly as they were (a value AWS gives on
        one side only is not 'unchanged'), unless the type ties them to the size and the config allows that."""
        if orig["type"] is None or target["type"] != orig["type"]:
            return False
        if v["allow_performance_change_with_size"] and orig["type"] not in SIZE_FIXED_PERF_TYPES:
            return True
        return target["iops"] == orig["iops"] and target["throughput"] == orig["throughput"]

    def _recent_snapshot(self, v: dict, snaps: list[dict]) -> dict | None:
        need = v["snapshot"]["required_within_s"]
        if not need:
            return {"not_required": True}
        for s in snaps:
            t = aws_time(s["start_time"])
            if s["state"] in ("pending", "completed") and t is not None and self.now() - t <= need:
                return s
        return None

    def status(self, v: dict) -> dict:
        vol = self._volume(v)
        mods = self._modifications(v)
        snaps = self._snapshots(v)
        why = self._grow_blockers(v, vol, mods, snaps)
        try:
            rec = self.state.grow_record(v["name"])
        except Fail as e:
            rec = e.msg
        return {"name": v["name"], "volume": vol, "modifications": mods[:5], "snapshots": snaps,
                "window": self._window(v), "grow_allowed_now": not why, "grow_blocked_by": why,
                "max_gib": v["max_gib"], "adapter_grow": rec}

    def _grow_blockers(self, v, vol, mods, snaps) -> list[str]:
        why = []
        w = self._window(v)
        if w:
            why.append(f"window {w['window']} ({w['why']}), lead {v['window_lead_s'] // 60} min")
        busy = [m for m in mods if m["state"] in BUSY_STATES]
        if busy:
            why.append(f"a modification is {busy[0]['state']} ({busy[0]['progress']}%)")
        last = max([aws_time(m["start_time"]) or 0 for m in mods] + [self.state.last(v["name"], "grow_attempt") or 0])
        if last and self.now() - last < v["min_gap_s"]:
            left = int(v["min_gap_s"] - (self.now() - last))
            why.append(f"the last modification started {int(self.now() - last) // 60} min ago; the next is allowed "
                       f"in {left // 3600} h {left % 3600 // 60} min")
        if self._recent_snapshot(v, snaps) is None:
            why.append(f"no snapshot with the adapter's tags started in the last "
                       f"{v['snapshot']['required_within_s'] // 3600} h (ebs_snapshot first)")
        if vol["state"] not in ("in-use", "available"):
            why.append(f"the volume is {vol['state']}")
        return why

    def _volume_of(self, host: str) -> dict:
        v = next((x for x in self.cfg["volumes"].values() if x["host"] == host), None)
        if v is None:
            raise Fail(403, f"host {host} belongs to no listed volume")
        return v

    def _df(self, host: str, v: dict) -> dict:
        """The gate's df for the volume: it refuses (125) unless the mount is ext4 on that volume's device."""
        rc, out, _ = self.hosts.command(host, f"df {v['volume_id']}", 60)
        if rc == GATE_REFUSED:
            raise Fail(409, f"host {host}: the gate refused: its mount is not ext4 on {v['volume_id']} (nothing ran)")
        if rc != 0:
            raise Fail(502, f"host {host}: df exited {rc}")
        return parse_df(out)

    def host_df(self, host: str) -> dict:
        v = self._volume_of(host)
        return {"host": host, "volume": v["name"], **self._df(host, v)}

    # -------------------------------------------------------------- writes

    def _aws_write(self, v: dict, action: str, params: dict, attempt_key: str, recheck=None):
        """The AWS write. The attempt's time is saved (rate limit) and the window checked LAST, immediately before
        the send, with a margin that covers the request; `recheck` (the grow's snapshot age) runs there too. The
        request must then start within HTTPS_START_S of the time that check used, and `recheck` must still pass once
        the connection is up, or it is not sent. EC2's 4xx means it refused: the attempt
        is put back. Anything else keeps it (EC2 may have acted)."""
        prev = None

        def before_send():
            nonlocal prev
            prev = self.state.update(v["name"], {attempt_key: self.now()})   # durable before the send
            try:
                checked = self._guard(v, DISPATCH_MARGIN_S)
                if recheck is not None:
                    recheck()
            except Fail as e:
                self._put_back(v, prev, e)   # nothing was sent
                raise

            def ready():   # the start deadline is the LAST thing before the request is written
                if recheck is not None:
                    try:
                        recheck()
                    except Fail as e:
                        raise NotSent(e.status, e.msg + " (nothing was sent)") from None
                if self.now() - checked > HTTPS_START_S:
                    raise NotSent(503, f"refused: the {action} request did not start within {HTTPS_START_S} s of its "
                                       "last window check (nothing was sent; try again)")
            return ready

        try:
            return self.ec2.call(action, params, before_send=before_send)
        except NotSent as e:
            if prev is not None:
                self._put_back(v, prev, e)
            raise
        except AwsError as e:
            if e.refused() and prev is not None:
                self._put_back(v, prev, e)
            raise

    def _put_back(self, v: dict, prev: dict, err: Fail) -> None:
        """Restore the attempt record; if that write fails, the caller still gets the original answer (EC2's code or
        the window), with a note that the rate limit stays spent."""
        try:
            self.state.restore(v["name"], prev)
        except Fail:
            err.msg += "; the adapter could not put its rate-limit record back (the limit stays spent)"
            err.args = (err.msg,)

    def snapshot(self, v: dict) -> dict:
        self._guard(v)
        last = self.state.last(v["name"], "snapshot")
        if last is not None and self.now() - last < v["snapshot"]["min_gap_s"]:
            raise Fail(429, f"a snapshot of {v['name']} was started {int(self.now() - last) // 60} min ago; "
                            f"at most one per {v['snapshot']['min_gap_s'] // 60} min")
        self._volume(v)   # the volume must exist before anything is created
        busy = [m for m in self._modifications(v) if m["state"] in BUSY_STATES]
        if busy:
            raise Fail(409, f"refused: a modification of {v['name']} is {busy[0]['state']}")
        params = {"VolumeId": v["volume_id"],
                  "Description": f"aws-ebs adapter: {v['name']}",
                  "TagSpecification.1.ResourceType": "snapshot"}
        for n, (k, val) in enumerate(sorted(v["snapshot"]["tags"].items()), start=1):
            params[f"TagSpecification.1.Tag.{n}.Key"] = k
            params[f"TagSpecification.1.Tag.{n}.Value"] = val
        root = self._aws_write(v, "CreateSnapshot", params, "snapshot")
        sid = _text(root, "snapshotId")
        if not isinstance(sid, str) or not SNAP_RE.fullmatch(sid):
            raise Fail(502, "aws: CreateSnapshot answer has no snapshot id")
        return {"name": v["name"], "snapshot_id": sid, "state": _text(root, "status"),
                "start_time": _text(root, "startTime"), "tags": dict(v["snapshot"]["tags"])}

    def grow(self, v: dict, size: int) -> dict:
        if size > v["max_gib"]:
            raise Fail(403, f"{size} GiB is above the cap for {v['name']} ({v['max_gib']} GiB)")
        self._guard(v)
        vol = self._volume(v)
        if vol["size_gib"] is None or size <= vol["size_gib"]:
            raise Fail(409, f"{size} GiB is not larger than the current {vol['size_gib']} GiB (grow only)")
        if vol["type"] not in SIZE_FIXED_PERF_TYPES and not v["allow_performance_change_with_size"]:
            raise Fail(409, f"refused: {v['name']} is {vol['type']}, whose IOPS or throughput follow the size, so a "
                            "size-only grow changes its performance (the config can allow it: "
                            "allow_performance_change_with_size)")
        mods = self._modifications(v)
        snaps = self._snapshots(v) if v["snapshot"]["required_within_s"] else []   # read only when one is required
        why = self._grow_blockers(v, vol, mods, snaps)
        if why:
            raise Fail(409, "refused: " + "; ".join(why))
        def snapshot_still_recent():
            if self._recent_snapshot(v, snaps) is None:
                raise Fail(409, f"refused: no snapshot with the adapter's tags started in the last "
                                f"{v['snapshot']['required_within_s'] // 3600} h any more (ebs_snapshot first)")
        root = self._aws_write(v, "ModifyVolume", {"VolumeId": v["volume_id"], "Size": str(size)}, "grow_attempt",
                               recheck=snapshot_still_recent)
        m = project_modification(_child(root, "volumeModification"))
        t, o = m["target"], m["original"]["size_gib"]
        if not (t["size_gib"] == size and self._in_policy(v, vol, t)):
            raise Fail(502, f"the modification did not read back as size {size} GiB with type, IOPS and throughput "
                            f"unchanged: target {t} (no grow record saved: host_resize will refuse it)")
        if aws_time(m["start_time"]) is None or o is None or not o < size:
            raise Fail(502, f"the modification started, but EC2's answer has no start time or original size "
                            f"(start {m['start_time']!r}, original {o!r}): no grow record saved, so host_resize "
                            "will refuse it; see ebs_status")
        rec = {"start_time": m["start_time"], "target_gib": size, "original_gib": o}
        try:
            self.state.update(v["name"], {"grow": rec})   # from EC2's own answer, after it accepted the call
        except Fail:
            raise Fail(502, f"the modification STARTED ({o} to {size} GiB, id {m['start_time']}), but the adapter "
                            "could not save its record: host_resize will refuse it until the state file is fixed "
                            "(then, at the cap, --adopt-modification)") from None
        return {"name": v["name"], "volume_id": v["volume_id"], "from_gib": vol["size_gib"], "to_gib": size,
                "modification_state": m["state"], "modification_id": m["start_time"], "type": t["type"],
                "iops": t["iops"], "throughput": t["throughput"],
                "next": "the filesystem can be grown (host_resize) once the state is optimizing or completed"}

    def host_resize(self, host: str, adopt: str | None = None) -> dict:
        """Grow the host's filesystem, only on evidence: the newest modification of THIS volume is the one this
        adapter started (its record, made from ModifyVolume's own answer: same start time, target and original
        size), or one the operator adopts explicitly (a completed grow to the cap); it is an in-policy grow that
        reached optimizing or completed, and the volume reports its target size; the host's device has that size.
        The gate resizes the device found by this volume's id. After it, the filesystem must have grown."""
        v = self._volume_of(host)
        self._guard(v)
        vol = self._volume(v)
        mods = self._modifications(v)
        if not mods:
            raise Fail(409, f"refused: no modification of {v['name']} on record; host_resize follows this adapter's "
                            "ebs_grow")
        m = mods[0]
        t, o = m["target"]["size_gib"], m["original"]["size_gib"]
        if m["state"] not in DONE_STATES:
            raise Fail(409, f"the volume's modification is {m['state']}: resize after it reaches optimizing")
        if t is None or t != vol["size_gib"]:
            raise Fail(409, f"the volume reports {vol['size_gib']} GiB, the modification {t}")
        if t > v["max_gib"]:
            raise Fail(409, f"refused: the modification's {t} GiB is above the cap ({v['max_gib']} GiB)")
        if o is None or t <= o:
            raise Fail(409, f"refused: the newest modification is not a known grow (original {o}, target {t} GiB)")
        if not self._in_policy(v, m["original"], m["target"]):
            raise Fail(409, "refused: the newest modification changed type, IOPS or throughput (not a size-only grow)")
        start = aws_time(m["start_time"])
        if start is None:
            raise Fail(409, "refused: the newest modification has no start time")
        rec = self.state.grow_record(v["name"])   # read (and validated) on every path: a broken file refuses adopt too
        if adopt is None:
            if rec is None or aws_time(rec["start_time"]) != start or rec["target_gib"] != t \
                    or rec["original_gib"] != o:
                raise Fail(409, f"refused: the newest modification of {v['name']} (id {m['start_time']}, {o} to {t} "
                                "GiB) is not one this adapter started. A completed grow to the cap can be adopted "
                                "on purpose: host_resize with adopt_modification set to that id")
        else:
            if aws_time(adopt) != start:
                raise Fail(409, f"refused: the newest modification of {v['name']} is {m['start_time']}, not {adopt}")
            if m["state"] != "completed" or t != v["max_gib"]:
                raise Fail(409, f"refused: only a completed grow to the cap ({v['max_gib']} GiB) is adopted; this one "
                                f"is {m['state']} to {t} GiB (below the cap, grow again through the adapter)")
        before = self._df(host, v)
        if before["device_bytes"] != t * GIB:
            raise Fail(409, f"host {host}: the device is {before['device_bytes']} bytes, the volume {t} GiB: the host "
                            "does not see the new size yet (wait, then resize again)")
        if adopt is not None and before["size_bytes"] >= before["device_bytes"]:
            raise Fail(409, f"refused: the filesystem on {host} is not smaller than its device (nothing to adopt)")
        # The size is the validated target t, never "whatever the device is"; the not-after time is the time the last
        # window check used plus the margin it cleared, and the gate refuses (123) a resize that reaches it later.
        checked = []
        rc, out, err = self.hosts.command(
            host, lambda: f"resize {v['volume_id']} {t} {int(checked[-1]) + DISPATCH_MARGIN_S}", 1800,
            guard=lambda: checked.append(self._guard(v, DISPATCH_MARGIN_S)))
        if rc == GATE_REFUSED:
            raise Fail(409, f"host {host}: the gate refused: its mount is not ext4 on {v['volume_id']} (nothing ran)")
        if rc == GATE_LATE:
            raise Fail(409, f"host {host}: the resize reached the gate after its not-after time (nothing ran; "
                            "try again)")
        if rc != 0:
            detail = (err.strip().splitlines() or out.strip().splitlines() or [""])[-1][:200]
            raise Fail(502, f"host {host}: resize exited {rc}: {detail}")
        lines = [x.strip()[:200] for x in (err + "\n" + out).splitlines() if x.strip()][-4:]
        try:
            after = self._df(host, v)
        except Fail as e:
            raise Fail(502, f"host {host}: resize exited 0 but the check after it failed ({e.msg}); "
                            "look with host_df") from None
        res = {"host": host, "rc": rc, "output": lines, "df": after, "before_bytes": before["size_bytes"],
               "volume_gib": t, "modification_id": m["start_time"]}
        gain = after["size_bytes"] - before["size_bytes"]
        if after["size_bytes"] > t * GIB:
            raise Fail(502, f"host {host}: the filesystem is {after['size_bytes']} bytes, more than the {t} GiB it was "
                            "resized to; look with host_df")
        if gain <= 0 and any(x.endswith("Nothing to do!") for x in lines):
            # resize2fs read the same device size the gate reported (t GiB): the filesystem already fills it
            return {**res, "already": "the filesystem already fills the device (resize2fs: nothing to do)"}
        if gain < (t - o) * GIB // 2:
            raise Fail(502, f"host {host}: resize exited 0 but the filesystem grew by {max(gain, 0) // GIB} GiB, under "
                            f"half of the volume's growth ({t - o} GiB); look with host_df")
        return res


# ------------------------------------------------------------------ the door

def peer_uid(conn) -> int | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", raw)[1]
    except OSError:
        return None


def make_handler(ebs: EBS, timeout: float = CONN_TIMEOUT_S, deadline: float = REQUEST_DEADLINE_S):
    class H(BaseHTTPRequestHandler):
        """One request per connection. The whole request (headers and body) must arrive within `deadline`, however
        slowly it trickles in: a timer shuts the connection down at the deadline unless the request was read by
        then. `timeout` still bounds each single read or write."""
        server_version = "aws-ebs"
        sys_version = ""

        def setup(self):
            super().setup()
            self._dl_lock = threading.Lock()
            self._read_done = self._expired = False
            self._dl = threading.Timer(deadline, self._expire)
            self._dl.daemon = True
            self._dl.start()

        def _expire(self):
            with self._dl_lock:
                if self._read_done:
                    return
                self._expired = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def _request_read(self) -> bool:
            """The request is in: stop the deadline. False when the deadline came first (nothing is done then)."""
            self._dl.cancel()
            with self._dl_lock:
                if self._expired:
                    return False
                self._read_done = True
                return True

        def finish(self):
            self._dl.cancel()
            super().finish()

        def _send(self, code: int, obj):
            body = json.dumps(obj, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _caller(self) -> str:
            uid = peer_uid(self.connection)   # the server checked it before this thread started; checked again
            if uid is None:
                raise Fail(403, "no peer credentials")
            if uid not in ebs.cfg["caller_uids"]:
                raise Fail(403, f"uid {uid} may not use this adapter")
            return f"uid:{uid}"

        def do_POST(self):
            parts = self.path.split("/")
            if len(parts) != 3 or parts[1] != ev.ROUTE:
                return self._send(404, {"error": "unknown route", "hop": "adapter"})
            verb = parts[2]
            try:
                n = int(self.headers.get("content-length") or "0")
            except ValueError:
                n = -1
            if not 0 <= n <= MAX_BODY:
                return self._send(413, {"error": "body length", "hop": "adapter"})
            body = self.rfile.read(n)
            if not self._request_read() or len(body) != n:
                self.close_connection = True
                return
            caller = "?"
            try:
                caller = self._caller()
                out = ebs.dispatch(verb, caller, body)
            except Fail as e:
                if not getattr(e, "logged", False):   # a write's own line already says it
                    ebs.log.event("refuse" if e.status < 500 else "fail", caller=caller, verb=verb[:40],
                                  status=e.status, reason=e.msg)
                return self._send(e.status, {"error": e.msg, "hop": "adapter"})
            except Exception as e:  # noqa: BLE001 - never leave the caller waiting
                ebs.log.event("error", caller=caller, verb=verb[:40], err=type(e).__name__)
                return self._send(500, {"error": "internal error", "hop": "adapter"})
            self._send(200, out)

        def do_GET(self):
            if self._request_read():
                self._send(405, {"error": "POST only", "hop": "adapter"})

        do_PUT = do_DELETE = do_PATCH = do_GET

        def log_message(self, *a):
            pass

    H.timeout = timeout   # StreamRequestHandler sets it on each read and write: a silent caller is dropped
    return H


class _UnixHTTP(ThreadingMixIn, UnixStreamServer):
    """The door. The peer uid is checked in the accept loop, before a thread starts or a byte is read: another uid gets
    a fixed 403 and the connection is closed. Allowed callers get at most max_conn open requests; one more gets 503.
    The accept loop never waits on the journal: its refusals go through a bounded queue that a thread of its own
    writes out (when the queue is full a line is dropped and the count rides on the next line)."""

    daemon_threads = True
    request_queue_size = 64
    NOTE_QUEUE = 256

    def __init__(self, path, handler, uids, log, max_conn: int = MAX_CONN):
        self._uids, self._log = uids, log
        self._slots = threading.BoundedSemaphore(max_conn)
        self._notes: queue.Queue = queue.Queue(maxsize=self.NOTE_QUEUE)
        self._dropped = 0
        self._stopping = threading.Event()
        self._drainer = threading.Thread(target=self._drain, daemon=True, name="aws-ebs-door-journal")
        self._drainer.start()
        try:
            super().__init__(path, handler)
        except BaseException:
            self._stop_drain()   # a failed bind leaves no journal thread behind
            raise

    def _note(self, **fields) -> None:
        """Journal a refusal from the accept loop without waiting (only the accept loop calls this)."""
        if self._dropped:
            fields["dropped_before"] = self._dropped
        try:
            self._notes.put_nowait(fields)
            self._dropped = 0
        except queue.Full:
            self._dropped += 1

    def _drain(self) -> None:
        while True:
            f = self._notes.get()
            if self._stopping.is_set():
                return
            self._log.event("refuse", **f)

    def _stop_drain(self) -> None:
        """Stop the journal thread: it ends at its next item (a wake-up is queued when there is room; a thread
        blocked on the journal ends once that write returns)."""
        self._stopping.set()
        try:
            self._notes.put_nowait({})
        except queue.Full:
            pass
        if self._drainer is not threading.current_thread():
            self._drainer.join(timeout=1)

    def server_close(self) -> None:
        super().server_close()
        self._stop_drain()

    def handle_error(self, request, client_address) -> None:
        pass   # a dropped connection is not an error worth a traceback in the journal

    def get_request(self):
        req, _ = super().get_request()
        return req, ("agent-socket", 0)

    @staticmethod
    def _answer_and_close(req, code: int, msg: str) -> None:
        body = json.dumps({"error": msg, "hop": "adapter"}, separators=(",", ":")).encode()
        head = (f"HTTP/1.0 {code} {'Forbidden' if code == 403 else 'Service Unavailable'}\r\n"
                f"content-type: application/json\r\ncontent-length: {len(body)}\r\nconnection: close\r\n\r\n")
        try:
            req.setblocking(False)   # never wait on a caller from the accept loop
            req.send(head.encode() + body)
            for _ in range(4):   # drop what the caller already sent, so the close is an end, not a reset
                if not req.recv(MAX_BODY + 4096):
                    break
        except OSError:
            pass

    def verify_request(self, request, client_address) -> bool:
        uid = peer_uid(request)
        if uid is None or uid not in self._uids():
            self._answer_and_close(request, 403, f"uid {uid} may not use this adapter")
            self._note(caller=f"uid:{uid}", status=403, reason="peer uid not allowed")
            return False
        if not self._slots.acquire(blocking=False):
            self._answer_and_close(request, 503, "busy: too many open requests")
            self._note(caller=f"uid:{uid}", status=503, reason="too many open requests")
            return False
        return True

    def process_request(self, request, client_address):
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve_unix(ebs: EBS, path: str, mode: int = 0o666, max_conn: int = MAX_CONN,
               conn_timeout: float = CONN_TIMEOUT_S, request_deadline: float = REQUEST_DEADLINE_S) -> _UnixHTTP:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    srv = _UnixHTTP(path, make_handler(ebs, conn_timeout, request_deadline), lambda: ebs.cfg["caller_uids"], ebs.log,
                    max_conn)
    os.chmod(path, mode)   # anyone may connect; the peer uid decides before anything else happens
    return srv


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aws-ebs")
    ap.add_argument("--config", required=True)
    ap.add_argument("--socket", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--name", default="aws-ebs", help="service name in log lines")
    ap.add_argument("--creds-dir", default=os.environ.get("CREDENTIALS_DIRECTORY", ""))
    a = ap.parse_args(argv)
    log = Log(a.name)
    try:
        no_core_dumps()
    except (OSError, ValueError) as e:
        log.event("stop", reason=f"cannot turn core dumps off: {e}")
        return 71
    try:
        cfg = load_config(a.config)
    except (OSError, ValueError, TypeError, ConfigError) as e:
        log.event("stop", reason=f"config {a.config}: {e}")
        return 78
    ident = RolesAnywhere(cfg["identity"], cfg["region"], a.creds_dir or None)
    ebs = EBS(cfg, EC2(ident, cfg["region"]), Hosts(cfg["hosts"], a.creds_dir or None), State(a.state), log)
    log.event("start", socket=a.socket, region=cfg["region"], volumes=sorted(cfg["volumes"]),
              hosts={h: (ebs.hosts.ready(h) or "ready") for h in cfg["hosts"]}, identity=ident.ready() or "ready",
              caller_uids=cfg["caller_uids"])
    srv = serve_unix(ebs, a.socket)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
