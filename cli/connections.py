"""Local operator view and public catalog enrollment."""

import json
from pathlib import Path
import re
import stat
import urllib.request
from urllib.parse import urlsplit

from bridge.providers import PORT
from cli import install_host
from common import doors

REVISION = "804224b1054275948080920d27f34b9cc6e1de65"
CATALOG = "https://raw.githubusercontent.com/thesiclab/item17-doors/" + REVISION + "/doors/"
FIELD = re.compile(r"\{\{(host|account|seal)\}\}")


def list_doors(root, prefix):
    directory = root / "etc" / prefix / "doors"
    store = root / "etc/credstore.encrypted" / f"{prefix}-agw"
    rows = []
    for path in sorted(directory.glob("*.json")):
        if not doors.NAME_RE.fullmatch(path.stem):
            continue
        row = {"name": path.stem, "service": None, "upstream_host": None, "status": "error", "template": None}
        try:
            if root == Path("/"):
                door = doors.load(path, installed=True)
            else:
                door = doors.loads(path.read_bytes(), installed=True)
                if door.name != path.stem:
                    raise ValueError("door filename mismatch")
            row.update(service=door.service, template=door.doc.get("template"),
                       upstream_host=None if door.upstream.startswith("unix:") else urlsplit(door.upstream).hostname)
            if mode := door.doc.get("api_mode"):
                suffix = "/v1" if mode == "chat_completions" else ""
                row.update(api_mode=mode, base_url=f"http://127.0.0.1:{PORT}/{door.name}{suffix}")
            credential = door.auth.credential
            if not credential:
                row["status"] = "ok"
            else:
                seal = store / credential
                try:
                    info = seal.lstat()
                except FileNotFoundError:
                    row["status"] = "missing credential"
                else:
                    if stat.S_ISREG(info.st_mode):
                        row["status"] = "ok"
        except (OSError, ValueError):
            pass
        rows.append(row)
    return {"schema": 1, "doors": rows}


def show(root, home):
    from cli import layout, remote
    from cli.installer import host_status
    if remote.pairing_path(home).exists():
        data = remote.load(home).exchange("doors/list", {})
    else:
        installed, _, _, prefix = host_status(root)
        if not installed or prefix not in layout.NATIVE_PROFILES:
            raise ValueError("This operation requires the public Item 17 host profile")
        try:
            data = remote.reply(remote._gate(f"/run/{prefix}-approve/approve.sock", "doors/list", {}))
        except (FileNotFoundError, ConnectionRefusedError):
            # An unconfigured approval page has no operator socket yet.
            return install_host.stage("door-list", [], profile=prefix)
    if data.get("schema") != 1 or not isinstance(data.get("doors"), list):
        raise ValueError("Invalid door inventory")
    print(json.dumps({"schema": 1, "doors": data["doors"]}))
    return 0


def template(name):
    if not doors.NAME_RE.fullmatch(name):
        raise ValueError("Invalid template name")
    url = CATALOG + name + "/door.json"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=15) as response:
        if response.geturl() != url:
            raise ValueError("Unexpected catalog redirect")
        raw = response.read(doors.FILE_MAX + 1)
    if len(raw) > doors.FILE_MAX:
        raise ValueError("Door template is too large")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get("door") != name:
        raise ValueError("Catalog template name mismatch")
    return doc


def fill(document, settings, ask):
    auth = document.get("auth", {})
    upstream = document.get("upstream")
    if not isinstance(upstream, str) or not isinstance(auth, dict):
        raise ValueError("Invalid catalog template")
    defaults = {"account": document.get("account", "")}
    credential = auth.get("credential")
    if credential is not None:
        defaults["seal"] = credential
    if "{{host}}" in upstream:
        defaults["host"] = ""
    supplied = {}
    for setting in settings:
        key, sep, value = setting.partition("=")
        if not sep or key not in defaults or key in supplied or not value:
            raise ValueError("--set needs a distinct template field and a nonempty value")
        supplied[key] = value
    for field, default in defaults.items():
        if field not in supplied:
            default = default if isinstance(default, str) and not FIELD.fullmatch(default) else ""
            hint = f" [{default}]" if default else ""
            supplied[field] = ask(f"{field}{hint}: ") or default
    document = {**document, "account": supplied["account"], "auth": {**auth}}
    if credential is not None:
        document["auth"]["credential"] = supplied["seal"]
    if "host" in supplied:
        host = supplied["host"]
        if not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", host):
            raise ValueError("host must be a hostname with an optional HTTPS port")
        document["upstream"] = upstream.replace("{{host}}", host)
    door = doors.parse(document)
    return doors.dumps(door)


def add(prefix, name, settings, ask):
    data = fill(template(name), settings, ask)
    return install_host.stage("door-add", [name], profile=prefix, payload=(data,))


def remove(prefix, name):
    if not doors.NAME_RE.fullmatch(name):
        raise ValueError("Invalid door name")
    return install_host.stage("door-remove", [name], profile=prefix)
