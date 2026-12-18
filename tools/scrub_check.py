"""scrub-check: find private values in a tree before it goes public.

Two passes over every file's contents AND every path name:

1. Deny list (optional, private; its path is an argument, never stored in the repo). One entry per line:
       <category> TAB <kind> TAB <term>
   kind is `word` (whole word, case-insensitive), `sub` (substring, case-insensitive) or `re` (a Python regex,
   case-insensitive). Lines starting with # are comments.
2. Shape pass (built in, public): every domain not on the allowlist below (public suffixes and the usual private
   ones: .local, .home, .corp, .lan, .internal, .home.arpa ...), every public IPv4 outside RFC 5737, every
   private-range host address (a network address in CIDR form is fine), every IPv6 address that is global, unique
   local (fc00::/7, overlay networks included) or site-local (::1, link-local, multicast and 2001:db8::/32 are
   fine; only the whole fc00::/7 may be written as a network), every MAC address (colon, dash, dotted or bare
   12-digit form), every Telegram-style `-100...` chat id and chat-workspace member id (C/U/W/G/B/D + 8-10 upper-case
   letters and digits), every e-mail address, and every link
   into a claude.ai account's code sessions (the session trailer of a commit must not go public). A
   structural rule checks that every literal topic, message_thread_id, chat_id or uid in the tree comes from the
   documented fake set.

Allow file (optional, repeatable): one accepted hit per line,
       <path glob> TAB <line number, lo-hi range or *> TAB <term> TAB <reason>
   A term of `*` accepts any SHAPE or structural hit on those lines, never a deny-list hit or a session link.
   A binary requires its exact path, line 0 and a term of `sha256:<digest>` for the reviewed bytes; globs don't apply.
Include manifest (optional): one path glob per line; any file outside it is a hit.
--text FILE scans a single text (a commit message, release notes, a PR body) with the same rules.

Exit status: 0 = no hits, 1 = hits (each printed as path:line: [rule] term), 2 = usage error.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import ipaddress
import os
import re
import sys

# ---- the documented fake set (docs/contributing: use these in tests and examples) ----
FAKE_CHAT_IDS = {"-1001234567890"}
FAKE_TOPICS = {0, 101, 102, 103, 104, 105, 106, 107, 108, 109}
FAKE_UID_RANGES = [(-1, 999), (1000, 1000), (1500, 1500), (20000, 29999), (30000, 30999), (65534, 65534)]   # system users, the
#   first login uid, the default job block and the test block; any other login uid is a real one
FAKE_MACS = {"00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"}   # RFC 7042 documentation block

ALLOWED_DOMAINS = {
    "example.com", "example.net", "example.org", "example",
    "telegram.org", "anthropic.com", "claude.ai", "claude.com",
    "github.com", "githubusercontent.com", "agentgateway.dev",
    "python.org", "pypi.org", "apache.org", "spiffe.io", "ietf.org", "rfc-editor.org",
    "systemd.io", "freedesktop.org", "ubuntu.com", "debian.org", "fedoraproject.org", "kernel.org",
    "zabbix.com", "gitleaks.io", "semver.org", "keepachangelog.com",
    "contributor-covenant.org", "zenodo.org", "orcid.org", "schema.org", "w3.org", "mozilla.org",
}
# Public suffixes worth catching plus the usual private ones. Two-letter country codes that are also common file
# extensions or Python names (py, sh, md, in, so, js, ts, rs, pl, it, is, ...) are left out on purpose: they would flag
# every file name; a real host under them is still caught by the deny list.
TLDS = ("com", "net", "org", "io", "ai", "dev", "me", "app", "co", "us", "uk", "de", "ca", "au", "nz", "fr", "nl", "eu",
        "ch", "se", "fi", "dk", "es", "be", "jp", "cn", "ru", "br", "mx", "ie", "info", "biz", "online", "tech",
        "cloud", "gg", "tv", "xyz", "fm", "ly", "ws",
        "lan", "local", "localdomain", "home", "corp", "internal", "intranet", "private", "arpa", "ts.net")
# suffixes that are also common attribute names (self.home, cls.local): such a name counts only when its first label
# is not a usual code name and it is not followed by "(" (a call)
AMBIGUOUS_TLDS = {"home", "local", "private", "corp", "info", "online", "tech", "cloud"}
CODE_NAMES = {"self", "cls", "config", "site", "s", "sc", "rep", "os", "sys", "args", "a", "m", "r", "c", "p", "t", "x",
              "obj", "job", "svc", "ctx", "cfg", "st", "e", "d", "f", "o", "n", "u", "it", "this", "threading", "operator"}

DOMAIN_RE = re.compile(r"(?<![\w.@-])(?<!(?<!/)/)((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:%s))(?![\w-])"
                       % "|".join(re.escape(t) for t in TLDS), re.I)
IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(/\d{1,2})?(?![\d.]*\d)")
MAC_RE = re.compile(r"(?<![0-9a-f:])((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})(?![0-9a-f:])", re.I)
MAC_DOTTED_RE = re.compile(r"(?<![0-9a-f.])([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![0-9a-f.])", re.I)
# bare 12-digit form: only with digits AND letters a-f, in lower or upper case alone (a hash cut to 12 or an id in
# CamelCase is rare in that shape; a decimal number never matches)
MAC_BARE_RE = re.compile(r"(?<![0-9A-Za-z_])((?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{12}|"
                         r"(?=[0-9A-F]*[A-F])(?=[0-9A-F]*\d)[0-9A-F]{12})(?![0-9A-Za-z_])")
IPV6_RE = re.compile(r"(?<![0-9A-Za-z_:.])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(/\d{1,3})?(?![0-9A-Za-z_:]|\.\d)", re.I)
CHAT_RE = re.compile(r"(?<!\d)(-100\d{6,})(?!\d)")
MEMBER_ID_RE = re.compile(r"(?<![A-Za-z0-9])([CUWGBD](?=[A-Z0-9]*\d[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z][A-Z0-9]*[A-Z])"
                      r"[A-Z0-9]{8,10})(?![A-Za-z0-9])")
SESSION_RE = re.compile(r"(claude\.ai/code/session_[A-Za-z0-9_-]*)", re.I)
EMAIL_RE = re.compile(r"(?<![\w.+@-])([\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?![\w.-])", re.I)
PUBLIC_EMAILS = {"noreply@anthropic.com", "noreply@github.com"}   # commit trailers, not people
UNIT_SUFFIXES = (".service", ".timer", ".socket", ".scope", ".slice", ".target", ".path", ".mount")
STRUCT_RE = re.compile(r"""["']?\b(topic|topics|message_thread_id|chat_id|uid)\b["']?\s*(?:=|:)\s*"""
                       r"""(\[[^\]\n]*\]|"-?\d+"|'-?\d+'|-?\d+)""")

FIXED_OK_V4 = [ipaddress.ip_network(n) for n in
               ("127.0.0.0/8", "0.0.0.0/32", "255.255.255.255/32", "192.0.2.0/24", "198.51.100.0/24",
                "203.0.113.0/24", "169.254.0.0/16", "224.0.0.0/4")]
PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
ULA_V6 = ipaddress.ip_network("fc00::/7")
SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")
# NAT64, documentation, IPv4-compatible/mapped (::/96, a slice like x[::2] parses as one), multicast
WELL_KNOWN_V6 = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2001:db8::/32", "::/96",
                                                   "::ffff:0:0/96", "ff00::/8")]

SKIP_DIRS = {".git", "vendor", "__pycache__", "node_modules"}


def load_deny(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 3 or parts[1] not in ("word", "sub", "re"):
                raise SystemExit(f"scrub-check: {path}:{n}: want <category> TAB word|sub|re TAB <term>")
            cat, kind, term = parts
            if kind == "word":
                rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", re.I)
            elif kind == "sub":
                rx = re.compile(re.escape(term), re.I)
            else:
                rx = re.compile(term, re.I)
            out.append((cat, rx))
    return out


def load_allow(paths):
    out = []
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                line = line.rstrip("\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 3:
                    raise SystemExit(f"scrub-check: {path}:{n}: want <path glob> TAB <line|*> TAB <term> [TAB reason]")
                out.append((parts[0], parts[1], parts[2].lower()))
    return out


def load_include(path):
    with open(path, encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.lstrip().startswith("#")]


def domain_ok(d):
    d = d.lower().rstrip(".")
    labels = d.split(".")
    return any(".".join(labels[i:]) in ALLOWED_DOMAINS for i in range(len(labels)))


def ipv4_problem(addr, cidr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None                              # 999.1.2.3: not an address (a version string or similar)
    if any(ip in n for n in FIXED_OK_V4):
        return None
    if cidr:
        try:
            net = ipaddress.ip_network(addr + cidr, strict=True)
        except ValueError:
            return "host address in CIDR form"
        if any(net.subnet_of(p) or p.subnet_of(net) for p in PRIVATE_V4) or not net.is_global:
            return None                          # a private range written as a network: hardening needs these
        return "public network"
    if any(ip in n for n in PRIVATE_V4):
        return "private host address"
    return "public address outside RFC 5737"


def ipv6_problem(addr, cidr):
    if addr.count(":") < 2 or not re.search(r"[0-9a-f]", addr, re.I) and addr != "::":
        return None
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None                              # a time, a slice or a MAC: not an address
    if not isinstance(ip, ipaddress.IPv6Address) or any(ip in n for n in WELL_KNOWN_V6):
        return None
    if cidr:
        try:
            net = ipaddress.ip_network(addr + cidr, strict=False)
        except ValueError:
            return None
        if net == ULA_V6 or not (net.subnet_of(ULA_V6) or net.subnet_of(SITE_LOCAL_V6) or net.is_global):
            return None                          # the whole ULA block (hardening) or a non-routable block
        return "site-specific IPv6 network" if not net.is_global else "global IPv6 network"
    if ip in ULA_V6:
        return "unique local IPv6 address"
    if ip in SITE_LOCAL_V6:
        return "site-local IPv6 address"
    if ip.is_global:
        return "global IPv6 address"
    return None


def uid_ok(v):
    return any(lo <= v <= hi for lo, hi in FAKE_UID_RANGES)


def struct_problems(key, raw):
    nums = [int(x) for x in re.findall(r"-?\d+", raw)]
    bad = []
    for v in nums:
        if key in ("topic", "topics", "message_thread_id") and v not in FAKE_TOPICS:
            bad.append(str(v))
        elif key == "chat_id" and str(v) not in FAKE_CHAT_IDS and len(str(abs(v))) >= 6:
            bad.append(str(v))
        elif key == "uid" and not uid_ok(v):
            bad.append(str(v))
    return bad


def scan_line(text, deny):
    """Yield (rule, term) for every hit in one line."""
    for cat, rx in deny:
        for m in rx.finditer(text):
            yield f"deny:{cat}", m.group(0)
    for m in DOMAIN_RE.finditer(text):
        name = m.group(1)
        labels = name.lower().split(".")
        if labels[-1] in AMBIGUOUS_TLDS and (labels[0] in CODE_NAMES or text[m.end():m.end() + 1] == "("):
            continue
        if not domain_ok(name):
            yield "shape:domain", name
    for m in IPV4_RE.finditer(text):
        why = ipv4_problem(m.group(1), m.group(2))
        if why:
            yield f"shape:ipv4 ({why})", m.group(1) + (m.group(2) or "")
    for m in IPV6_RE.finditer(text):
        why = ipv6_problem(m.group(1), m.group(2))
        if why:
            yield f"shape:ipv6 ({why})", m.group(1) + (m.group(2) or "")
    for m in MAC_RE.finditer(text):
        if m.group(1).lower().replace("-", ":") not in FAKE_MACS:
            yield "shape:mac", m.group(1)
    for rx in (MAC_DOTTED_RE, MAC_BARE_RE):
        for m in rx.finditer(text):
            h = re.sub(r"[^0-9a-f]", "", m.group(1).lower())
            if ":".join(h[i:i + 2] for i in range(0, 12, 2)) not in FAKE_MACS:
                yield "shape:mac", m.group(1)
    for m in CHAT_RE.finditer(text):
        if m.group(1) not in FAKE_CHAT_IDS:
            yield "shape:chat-id", m.group(1)
    for m in MEMBER_ID_RE.finditer(text):
        yield "shape:member-id", m.group(1)
    for m in SESSION_RE.finditer(text):
        yield "shape:session-link", m.group(1)
    for m in EMAIL_RE.finditer(text):
        dom = m.group(1).rsplit("@", 1)[1]
        if dom.lower().endswith(UNIT_SUFFIXES) or m.group(1).split("@")[0].isupper():
            continue                             # a systemd template instance (foo@bar.service) or a template
            #                                      placeholder (@PREFIX@-fw.conf), not an address
        if m.group(1).lower() in PUBLIC_EMAILS:
            continue
        if dom.lower() not in ("example.com", "example.net", "example.org"):
            yield "shape:email", m.group(1)
    for m in STRUCT_RE.finditer(text):
        for v in struct_problems(m.group(1), m.group(2)):
            yield f"struct:{m.group(1)} (not in the fake set)", v


def allowed(allow, rel, lineno, term, rule=""):
    """True when an allow entry accepts this hit. A `*` term accepts shape and structural hits only: a deny-list hit
    is accepted only by an entry that names its exact term (so is a session link)."""
    t = term.lower()
    deny_hit = "deny:" in rule or rule == "shape:session-link"
    for glob, ln, aterm in allow:
        if not fnmatch.fnmatch(rel, glob):
            continue
        if not (aterm == t or (aterm == "*" and not deny_hit)):
            continue
        if ln == "*" or ln == str(lineno):
            return True
        if "-" in ln and ln.replace("-", "").isdigit():
            lo, hi = (int(x) for x in ln.split("-", 1))
            if lo <= lineno <= hi:
                return True
    return False


def scan_text(rel, text, deny, allow, hits):
    for n, line in enumerate(text.splitlines(), 1):
        for rule, term in scan_line(line, deny):
            if not allowed(allow, rel, n, term, rule):
                hits.append((rel, n, rule, term, line.strip()[:160]))


def walk(root):
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(d, name)
            yield os.path.relpath(full, root), full


def main(argv=None):
    ap = argparse.ArgumentParser(prog="scrub-check", description=__doc__.split("\n\n")[0])
    ap.add_argument("root", nargs="?", help="tree to scan")
    ap.add_argument("--deny", help="private deny list (category TAB kind TAB term)")
    ap.add_argument("--allow", action="append", default=[], help="allow file (repeatable)")
    ap.add_argument("--include", help="include manifest: files outside it are hits")
    ap.add_argument("--text", action="append", default=[], help="scan this text file too (repeatable)")
    ap.add_argument("--quiet", action="store_true", help="print the count only")
    a = ap.parse_args(argv)
    if not a.root and not a.text:
        ap.error("give a tree, --text FILE, or both")
    deny = load_deny(a.deny) if a.deny else []
    allow = load_allow(a.allow)
    include = load_include(a.include) if a.include else None
    hits = []
    if a.root:
        for rel, full in walk(a.root):
            for rule, term in scan_line(rel, deny):        # path names are scanned as well as contents
                if not allowed(allow, rel, 0, term, rule):
                    hits.append((rel, 0, "path " + rule, term, rel))
            if include is not None and not any(fnmatch.fnmatch(rel, g) for g in include):
                hits.append((rel, 0, "include:not-in-manifest", rel, ""))
            try:
                with open(full, "rb") as f:
                    data = f.read()
            except OSError as e:
                hits.append((rel, 0, "io", str(e), ""))
                continue
            if b"\0" in data:
                digest = hashlib.sha256(data).hexdigest()
                if (rel, "0", f"sha256:{digest}") not in allow:
                    hits.append((rel, 0, "binary", rel, ""))
                continue
            scan_text(rel, data.decode("utf-8", "replace"), deny, allow, hits)
    for t in a.text:
        with open(t, encoding="utf-8") as f:
            scan_text(f"<text:{os.path.basename(t)}>", f.read(), deny, allow, hits)
    if not a.quiet:
        for rel, n, rule, term, ctx in hits:
            print(f"{rel}:{n}: [{rule}] {term} :: {ctx}")
    print(f"scrub-check: {len(hits)} hit(s)", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
