"""Use the existing operator socket over SSH and the existing HTTPS passkey page."""

import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import warnings
import webbrowser
from dataclasses import dataclass

DESTINATION = re.compile(r"(?:[a-z_][a-z0-9_-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
ORIGIN = re.compile(r"https://(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
ENROLLMENT = re.compile(r"[A-Za-z0-9_-]{22}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
REQUEST = re.compile(r"q[0-9]{14}-[0-9a-f]{8}")
SSH_ENTRY = ('if [ -x "$HOME/.local/bin/item17" ]; then exec "$HOME/.local/bin/item17" remote-agent; fi; '
             'exec item17 remote-agent')
LIMIT = 64 << 10
OPS = {"reviews", "status", "sas/begin", "sas/off", "sas/status", "doors/list"}


def transport(destination, packet):
    if not DESTINATION.fullmatch(destination):
        raise ValueError("Enter an SSH hostname, alias or operator@host")
    result = subprocess.run(["/usr/bin/ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                             "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "--", destination, SSH_ENTRY],
                            input=(json.dumps(packet) + "\n").encode(), capture_output=True, timeout=60)
    if result.returncode or len(result.stdout) > LIMIT:
        raise ValueError("Cannot reach the remote Item 17 operator over SSH; check the known host key and login")
    try:
        return reply(json.loads(result.stdout))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("Invalid answer from the remote Item 17 operator") from None


def reply(document):
    if not isinstance(document, dict) or type(document.get("v")) is not int or document["v"] != 1:
        raise ValueError("Invalid answer from the remote Item 17 operator")
    if document.get("ok") is not True:
        reason = document.get("reason")
        if isinstance(reason, str) and re.fullmatch(r"[a-z_]{1,40}", reason):
            raise ValueError(f"Remote Item 17 refused: {reason}")
        raise ValueError("Remote Item 17 refused the request")
    return document


@dataclass(frozen=True)
class Pair:
    destination: str
    origin: str
    fingerprint: str

    def __post_init__(self):
        for value, pattern in ((self.destination, DESTINATION), (self.origin, ORIGIN), (self.fingerprint, FINGERPRINT)):
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise ValueError("Invalid remote Item 17 pairing")

    def exchange(self, op, body):
        return transport(self.destination, {"v": 1, "op": op, "body": body,
                                            "origin": self.origin, "fingerprint": self.fingerprint})


def pairing_path(home):
    from cli.installer import xdg
    return xdg(home, "XDG_CONFIG_HOME", ".config") / "remote.json"


def load(home):
    try:
        data = json.loads(pairing_path(home).read_text())
        return Pair(data["ssh"], data["origin"], data["fingerprint"])
    except FileNotFoundError:
        raise ValueError("No remote Item 17 host is paired; run item17 install --client hermes --remote") from None
    except (KeyError, TypeError, ValueError):
        raise ValueError("Invalid remote Item 17 pairing") from None


def identity(destination):
    doc = transport(destination, {"v": 1, "op": "identity", "body": {}})
    origin, keys = doc.get("origin"), doc.get("fingerprints")
    if (not isinstance(origin, str) or not ORIGIN.fullmatch(origin) or not isinstance(keys, list) or
            not all(isinstance(key, str) and FINGERPRINT.fullmatch(key) for key in keys)):
        raise ValueError("Invalid remote Item 17 pairing identity")
    return origin, frozenset(keys)


def _read_code():
    # Never fall back to an echoed read on a terminal that cannot hide input.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("One-time HTTPS enrollment link: ").strip()
        except (EOFError, getpass.GetPassWarning):
            raise ValueError("Pairing requires a private terminal for the enrollment link") from None


def _open(url):
    if not webbrowser.open(url, new=2):
        raise ValueError("Could not open the existing Item 17 approval page in a browser")


def pair(home):
    from cli.installer import ask, confirm, write_json, write_private, xdg
    print("Pair this client with a remote Item 17 host: reviews and Sas requests use your existing SSH login; "
          "approval and Deny still require the remote host's passkey page.", flush=True)
    if not confirm():
        return 3
    destination = ask("SSH destination (operator@host or existing SSH alias): ")
    origin, before = identity(destination)
    print("On the remote host, run item17 approvals enroll LABEL "
          "with a new label. Keep that terminal open.", flush=True)
    code = _read_code()
    if not code:
        return 3
    base = origin + "/e/"
    if not code.startswith(base) or not ENROLLMENT.fullmatch(code[len(base):]):
        raise ValueError("Enrollment link does not match the SSH host's approval origin")
    _open(code)
    print("Create the passkey in the browser. Confirm its displayed fingerprint in the remote host terminal first.",
          flush=True)
    short = ask("Fingerprint shown by the browser (8 hex digits): ").lower()
    if not re.fullmatch(r"[0-9a-f]{8}", short):
        raise ValueError("Enter the 8-digit browser fingerprint")
    after_origin, after = identity(destination)
    matching = [fingerprint for fingerprint in after - before if fingerprint.startswith(short)]
    if after_origin != origin or len(matching) != 1:
        raise ValueError("The host did not confirm this new passkey; no pairing was saved")
    path = pairing_path(home)
    undo = xdg(home, "XDG_STATE_HOME", ".local/state") / "undo-remote.sh"
    target = shlex.quote(str(path))
    restore = f"rm -f -- {target}"
    if path.exists():
        old = load(home)
        previous = json.dumps({"schema": 1, "ssh": old.destination, "origin": old.origin, "fingerprint": old.fingerprint})
        restore = f"printf '%s\\n' {shlex.quote(previous)} > {target}"
    write_private(undo, f"#!/bin/bash\n{restore}\n")
    write_json(path, {"schema": 1, "ssh": destination, "origin": origin, "fingerprint": matching[0]})
    print(f"Paired with {origin}. Local pairing undo: {undo}; revoke the passkey from the host if no longer needed.")
    return 0


def connection_for(root, home):
    if pairing_path(home).exists():
        return load(home)
    site, local_paths = operator_site(root)
    return Local(site, local_paths["APPROVE_SOCKET"])


@dataclass(frozen=True)
class Local:
    site: object
    socket_path: str

    @property
    def origin(self):
        return approval_origin(self.site)

    def exchange(self, op, body):
        return reply(_gate(self.socket_path, op, body))


def approvals(home, action, request=None, *, root=Path("/")):
    connection = connection_for(root, home)
    if action == "list":
        result = connection.exchange("reviews", {})
        cards = result.get("reviews")
        keys = ("id", "who", "operation", "tier")
        if not isinstance(cards, list) or not all(isinstance(c, dict) and
                all(isinstance(c.get(k), str) for k in keys) and REQUEST.fullmatch(c["id"]) for c in cards):
            raise ValueError("Invalid remote approval list")
        return {"schema": 1, "requests": [{k: card[k] for k in keys} for card in cards]}
    if not REQUEST.fullmatch(request):
        raise ValueError("Invalid approval request ID")
    result = connection.exchange("status", {"request": request})
    if result.get("request") != request or result.get("state") not in ("posted", "begun"):
        raise ValueError("This approval is no longer waiting for a passkey")
    return passkey(connection.origin, request, deny=action == "deny")


def passkey(origin, request, *, deny=False):
    if not isinstance(request, str) or not REQUEST.fullmatch(request):
        raise ValueError("Invalid remote approval request")
    return {"schema": 1, "request": request, "state": "awaiting_passkey",
            "url": f"{origin}/r/{request}" + ("#deny" if deny else "")}


def sas(home, action, *, root=Path("/")):
    connection = connection_for(root, home)
    if action == "on":
        origin = connection.origin  # require a working handoff before opening a request
        request = connection.exchange("sas/begin", {}).get("request")
        return passkey(origin, request)
    if action == "off":
        connection.exchange("sas/off", {})
    answer = connection.exchange("sas/status", {})
    on, until = answer.get("on"), answer.get("until")
    if type(on) is not bool or (type(until) is not int if on else until is not None):
        raise ValueError("Invalid remote Sas status")
    return {"schema": 1, "on": on, "until": until}


def display(document, as_json):
    if as_json:
        print(json.dumps(document))
    elif "url" in document:
        _open(document["url"])
        print("Finish with your passkey in the browser. The command has not approved anything yet.")
    elif "requests" in document:
        for card in document["requests"]:
            print(f"{card['id']} {ascii(card['who'])} {ascii(card['operation'])} [{ascii(card['tier'])}]")
        if not document["requests"]:
            print("No approvals waiting.")
    else:
        print(f"Sas Mode is {'on until ' + str(document['until']) if document['on'] else 'off'}.")


# Host side. SSH authenticates the operator before invoking this fixed command.
# No listener, new trust role, signing capability, or shell command is exposed.
def approval_origin(site):
    origin = "https://" + site.v("approve", "rp_id")
    if not site.v("approve", "web_user") or not ORIGIN.fullmatch(origin):
        raise ValueError("approval_page_not_configured")
    return origin


def _host_identity(site, site_paths):
    from common import approve_verify as av
    rp = site.v("approve", "rp_id")
    origin = approval_origin(site)
    try:
        raw = av.read_checked(site_paths["APPROVE_ETC"] + "/approvers.json", 0, av.APPROVERS_MAX)
    except av.FileCheck as error:
        if not error.missing:
            raise ValueError("approvers_unreadable") from None
        credentials = {}
    else:
        credentials = av.load_approvers(raw, rp)
    keys = sorted(hashlib.sha256(c.spki_der).hexdigest() for c in credentials.values() if c.kind != "desk")
    return origin, keys


def _gate(path, op, body):
    from adapt.approve_operator_wire import peer_uid
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(45)
        sock.connect(path)
        if peer_uid(sock) != 0:
            raise PermissionError("untrusted_approval_socket")
        sock.sendall((json.dumps({"v": 1, "op": op, "body": body}) + "\n").encode())
        with sock.makefile("rb") as stream:
            line = stream.readline(LIMIT + 1)
    if len(line) > LIMIT or not line.endswith(b"\n"):
        raise ValueError("invalid_approval_answer")
    return json.loads(line)


def host_request(packet, origin, fingerprints, exchange):
    if not isinstance(packet, dict) or type(packet.get("v")) is not int or packet["v"] != 1:
        raise ValueError("bad_request")
    op, body = packet.get("op"), packet.get("body")
    if op == "identity" and body == {} and set(packet) == {"v", "op", "body"}:
        return {"v": 1, "ok": True, "origin": origin, "fingerprints": fingerprints}
    if (set(packet) != {"v", "op", "body", "origin", "fingerprint"} or packet["origin"] != origin or
            packet["fingerprint"] not in fingerprints):
        raise ValueError("pairing_revoked")
    if not isinstance(op, str) or op not in OPS:
        raise ValueError("bad_operation")
    if op == "status":
        if (not isinstance(body, dict) or set(body) != {"request"} or not isinstance(body["request"], str) or
                not REQUEST.fullmatch(body["request"])):
            raise ValueError("bad_request")
    elif body != {}:
        raise ValueError("bad_request")
    return exchange(op, body)


def operator_site(root):
    import pwd
    from cli import layout
    from cli.installer import host_status
    from common import approve_verify as av, config, paths

    installed, _, _, prefix = host_status(root)
    if not installed or prefix not in layout.NATIVE_PROFILES:
        raise ValueError("item17_host_unavailable")
    source = str(root / "etc" / prefix / "site.toml")
    try:
        text = av.read_checked(source, 0, LIMIT).decode() if root == Path("/") else Path(source).read_text()
        site = config.loads(text, source)
        uid = os.getuid()
        if uid == 0 or pwd.getpwnam(site.operator).pw_uid != uid or site.prefix != prefix:
            raise ValueError("operator_only")
    except (av.Refused, config.SiteError, KeyError):
        raise ValueError("approval_service_unavailable") from None
    return site, paths.table(site)


def serve():
    from common import approve_verify as av
    try:
        site, site_paths = operator_site(Path("/"))
        raw = sys.stdin.buffer.readline(4097)
        if len(raw) > 4096 or not raw.endswith(b"\n"):
            raise ValueError("bad_request")
        origin, keys = _host_identity(site, site_paths)
        ans = host_request(json.loads(raw), origin, keys, lambda op, body: _gate(site_paths["APPROVE_SOCKET"], op, body))
    except ValueError as error:
        reason = str(error)
        ans = {"v": 1, "ok": False, "reason": reason if re.fullmatch(r"[a-z_]{1,40}", reason) else "bad_request"}
    except (OSError, KeyError, av.Refused):
        ans = {"v": 1, "ok": False, "reason": "approval_service_unavailable"}
    print(json.dumps(ans))
    return 0
