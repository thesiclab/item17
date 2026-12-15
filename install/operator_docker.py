"""Site-derived rootless Docker unit policy and subordinate UID accounting."""
from __future__ import annotations

import ipaddress
import os
import pwd
import re
import stat
from collections import Counter

from common import config, paths

VERSION = "28.5.2"
BRIDGE_SUBNET = "172.17.0.0/16"
_BRIDGE = ipaddress.IPv4Network(BRIDGE_SUBNET)
BRIDGE_CIDR = f"{_BRIDGE.network_address + 1}/{_BRIDGE.prefixlen}"
SLIRP_GATEWAY_CIDR = "10.0.2.2/32"
SLIRP_GATEWAY = SLIRP_GATEWAY_CIDR.split("/", 1)[0]
DNS_ADDRESS = "127.0.0.53"
UNIT_MAX_BYTES = 16 * 1024
UID_MAX = 2**32 - 2

_UNIT_KEYS = {
    "Unit": "Description Documentation Requires After Wants StartLimitIntervalSec StartLimitBurst".split(),
    "Service": ("User Group Slice Delegate RuntimeDirectory RuntimeDirectoryMode IPAddressDeny IPAddressAllow "
                "ExecStartPre ExecStart Type NotifyAccess KillMode TasksMax Environment InaccessiblePaths "
                "Restart RestartSec").split(),
    "Install": ["WantedBy"],
}
_SLICE_KEYS = {"Unit": ["Description", "Documentation"], "Slice": []}


def ip_allow(s: config.Site) -> list[str]:
    host = s.v("egress", "proxy").split(":", 1)[0]
    addresses = [f"{host}/32", SLIRP_GATEWAY_CIDR, BRIDGE_SUBNET]
    if host != "127.0.0.1":
        addresses.append("127.0.0.1/32")  # the host-side source socket initially targets the slirp loopback alias
    if s.v("egress", "allow_dns"):
        addresses.append(f"{DNS_ADDRESS}/32")
    return list(dict.fromkeys(addresses))


def environment(s: config.Site) -> dict[str, str]:
    n = paths.table(s)
    # The daemon is inside RootlessKit's netns; its own loopback is not the host's.
    port = s.v("egress", "proxy").rsplit(":", 1)[1]
    proxy = f"http://{SLIRP_GATEWAY}:{port}"
    return {
        "XDG_RUNTIME_DIR": n["DOCKER_RUNTIME_DIR"],
        "HOME": s.operator_home,
        "PATH": f'{n["DOCKER_LIB"]}/bin:/usr/sbin:/usr/bin:/sbin:/bin',
        "DOCKERD_ROOTLESS_ROOTLESSKIT_NET": "slirp4netns",
        "DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER": "builtin",
        "DOCKERD_ROOTLESS_ROOTLESSKIT_DISABLE_HOST_LOOPBACK": "false",
        "HTTP_PROXY": proxy,
        "HTTPS_PROXY": proxy,
    }


def _at(root: str, path: str) -> str:
    return os.path.join(root, path.lstrip("/"))


def docker_installed(root: str = "/", *, s: config.Site | None = None) -> bool:
    return os.path.lexists(_at(root, paths.table(s)["DOCKER_SLICE_FILE"]))


def _parse(text: str, name: str, allowed: dict) -> tuple[dict, list[str]]:
    sections: dict[str, dict[str, list[str]]] = {}
    findings = []
    section = None
    for no, raw in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        line = raw.strip(" \t")
        why = ""
        if "\x00" in raw or any(c.isspace() and c not in " \t" for c in raw):
            why = "NUL or whitespace other than space or tab"
        elif line.endswith("\\"):
            why = "a continuation line"
        elif not line or line.startswith(("#", ";")):
            continue
        elif "\\" in line or "%" in line:
            why = "a backslash escape or systemd specifier"
        elif line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            if section not in allowed:
                why = "a section this file must not have"
                section = None
            elif section in sections:
                why = "a repeated section"
            else:
                sections[section] = {}
        else:
            key, eq, val = line.partition("=")
            key, val = key.strip(" \t"), val.strip(" \t")
            if not eq or section is None:
                why = "not a directive inside an allowed section"
            elif key not in allowed[section]:
                why = f"{key!r} is not an allowed directive"
            elif not val:
                why = "empty directive value"
            else:
                sections[section].setdefault(key, []).append(val)
        if why:
            findings.append(f"{name}: line {no}: {why}")
    return sections, findings


def _words(values):
    # _parse has already refused non-ASCII whitespace.
    return (word for value in values for word in value.split())


def _unit_policy(s: config.Site, text: str) -> list[str]:
    n = paths.table(s)
    name = n["DOCKER_UNIT"]
    parsed, bad = _parse(text, name, _UNIT_KEYS)
    unit, service = parsed.get("Unit", {}), parsed.get("Service", {})
    pins = {
        "StartLimitIntervalSec": "120", "StartLimitBurst": "3",
        "User": s.operator, "Group": s.operator, "Slice": n["DOCKER_SLICE"], "Delegate": "yes",
        "RuntimeDirectory": os.path.basename(n["DOCKER_RUNTIME_DIR"]), "RuntimeDirectoryMode": "0700",
        "IPAddressDeny": "any", "InaccessiblePaths": "-/run/docker.sock", "Restart": "on-failure", "RestartSec": "5",
        "ExecStartPre": f"+{s.python} -I {s.fw_lib}/install/egress/operator_egress.py require-docker",
    }
    for key, value in pins.items():
        section = unit if key.startswith("StartLimit") else service
        if section.get(key) != [value]:
            bad.append(f"{name}: needs exactly one pinned {key}=")
    starts = service.get("ExecStart", [])
    if len(starts) != 1 or not starts[0].startswith(n["DOCKER_LIB"] + "/bin/dockerd-rootless.sh ") or \
            starts[0].split() != [n["DOCKER_LIB"] + "/bin/dockerd-rootless.sh",
                                  f'--config-file={n["DOCKER_ETC"]}/daemon.json']:
        bad.append(f"{name}: ExecStart= is not the pinned launcher and config argument")
    for key in ("Requires", "After"):
        if n["EGRESS_LOADER"] not in _words(unit.get(key, ())):
            bad.append(f"{name}: {key}= must name {n['EGRESS_LOADER']}")
    if not s.v("egress", "proxy"):
        bad.append(f"{name}: a Docker installation requires egress.proxy")
        return bad
    if Counter(_words(service.get("IPAddressAllow", ()))) != Counter(ip_allow(s)):
        bad.append(f"{name}: IPAddressAllow= is not the pinned allowlist")
    if Counter(_words(service.get("Environment", ()))) != Counter(f"{k}={v}" for k, v in environment(s).items()):
        bad.append(f"{name}: Environment= is not the pinned environment")
    return bad


def _metadata(st: os.stat_result) -> list[str]:
    if not stat.S_ISREG(st.st_mode):
        return ["not a regular file"]
    bad = []
    if (st.st_uid, st.st_gid) != (0, 0):
        bad.append("not owned by root:root")
    if st.st_mode & 0o022:
        bad.append("group or other may write")
    if st.st_nlink != 1:
        bad.append("not exactly one hard link")
    return bad


def _read_unit(path: str, lstat) -> tuple[str | None, list[str]]:
    try:
        before = lstat(path)
        bad = _metadata(before)
        if bad:
            return None, bad
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                return None, ["changed while opening"]
            bad = _metadata(after) if lstat is os.lstat else []
            if bad:
                return None, bad
            if after.st_size > UNIT_MAX_BYTES:
                return None, ["over the 16 KiB limit"]
            data = stream.read(UNIT_MAX_BYTES + 1)
        if len(data) > UNIT_MAX_BYTES:
            return None, ["over the 16 KiB limit"]
        return data.decode("utf-8"), []
    except OSError as exc:
        return None, [f"cannot read safely ({type(exc).__name__})"]
    except UnicodeDecodeError:
        return None, ["not UTF-8"]


def docker_files_findings(root: str = "/", lstat=None, *, s: config.Site | None = None) -> list[str]:
    """Audit both unit files and their systemd search paths; an entirely absent install is clean."""
    from manifest import newjob

    s = s or config.site()
    n = paths.table(s)
    files = (n["DOCKER_UNIT_FILE"], n["DOCKER_SLICE_FILE"])
    present = [os.path.lexists(_at(root, path)) for path in files]
    bad = []
    if present[0] != present[1]:
        bad.append("half a Docker install: expected both the unit and the slice")
    search = (*newjob.UNIT_DIRS_ABOVE_ETC, *newjob.UNIT_DIRS_BELOW_ETC)
    for path, exists in zip(files, present):
        name = os.path.basename(path)
        for folder in search:
            if os.path.lexists(_at(root, f"{folder}/{name}")):
                bad.append(f"{folder}/{name}: another unit file of the same name")
        for folder in (*search, newjob.SYSTEM_UNIT_DIR.rstrip("/")):
            for i, drop in enumerate(newjob.dropin_dirs(name)):
                if i and (not any(present) or folder in newjob.PACKAGE_UNIT_DIRS):
                    continue
                rel = f"{folder}/{drop}"
                try:
                    if any(p.endswith(".conf") for p in os.listdir(_at(root, rel))):
                        bad.append(f"{rel}: drop-in for {name}")
                except FileNotFoundError:
                    pass
                except NotADirectoryError:
                    pass
                except OSError as exc:
                    bad.append(f"{rel}: cannot list drop-ins ({type(exc).__name__})")
        if not exists:
            continue
        text, errors = _read_unit(_at(root, path), lstat or os.lstat)
        bad.extend(f"{name}: {error}" for error in errors)
        if text is not None:
            if path == files[0]:
                bad.extend(_unit_policy(s, text))
            else:
                sections, errors = _parse(text, name, _SLICE_KEYS)
                bad.extend(errors)
                if "Slice" not in sections:
                    bad.append(f"{name}: missing [Slice] header")
    return bad


def merge_ranges(ranges) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    return merged


def _digits(value: str) -> int | None:
    if not value.isascii() or not value.isdecimal():
        return None
    significant = value.lstrip("0")
    return int(significant or "0") if len(significant) <= 18 else 10**18


def operator_subuid_ranges(root: str = "/", user: str | None = None, path: str = "/etc/subuid", *,
                           uid: int | None = None) -> tuple[list[tuple[int, int]], list[str]]:
    """Keep the granted intervals even when they are unsafe; report problems separately."""
    user = user or config.site().operator
    owners = {user}
    rows = []
    problems = []
    try:
        with open(_at(root, path), encoding="utf-8", errors="replace") as stream:
            for line_no, line in enumerate(stream, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                fields = line.split(":")
                if len(fields) == 3 and fields[0]:
                    lo, count = map(_digits, fields[1:])
                    if lo is not None and count is not None:
                        rows.append((fields[0], lo, count, line_no))
                        if max(lo, count) < 10**18:
                            continue
                problems.append(f"subuid line {line_no}: not a bounded name:first:count")
    except FileNotFoundError:
        return [], []
    except OSError:
        return [], [f"{path}: cannot be read"]
    if not rows:
        return [], problems
    passwd = set()
    try:
        with open(_at(root, "/etc/passwd"), encoding="utf-8", errors="replace") as stream:
            for line in stream:
                fields = line.split(":", 3)
                n = _digits(fields[2]) if len(fields) == 4 else None
                if n is not None:
                    passwd.add(n)
                    if uid is None and fields[0] == user:
                        uid = n
    except OSError:
        problems.append("the passwd file cannot be read: subordinate ranges cannot be verified")
    if uid is None and root in ("", "/"):
        try:
            uid = pwd.getpwnam(user).pw_uid
        except KeyError:
            pass
    if uid is not None:
        owners.add(str(uid))
    others = merge_ranges((lo, lo + count - 1) for owner, lo, count, _ in rows if owner not in owners and count)
    ranges = []
    for owner, lo, count, line_no in rows:
        if owner not in owners:
            continue
        hi = lo + count - 1
        if count and lo <= UID_MAX:
            ranges.append((lo, min(hi, UID_MAX)))
        if max(lo, count) >= 10**18:
            continue  # already reported above; an overlarge count still restricts the remaining UID space
        if lo < 100000:
            why = "first uid below 100000"
        elif not 1 <= count <= 2**24:
            why = "count outside 1..16777216"
        elif hi > UID_MAX:
            why = "range exceeds the Linux UID limit"
        elif any(lo <= n <= hi for n in passwd):
            why = "covers a uid in /etc/passwd"
        elif any(lo <= end and hi >= start for start, end in others):
            why = "overlaps another user's subuid range"
        else:
            continue
        problems.append(f"subuid line {line_no} (operator): {why}")
    return merge_ranges(ranges), problems
