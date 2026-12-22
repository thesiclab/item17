"""Local operator view and public catalog enrollment."""

import json
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from bridge.providers import PORT
from cli import install_host
from common import doors

CATALOG = Path(__file__).resolve().parents[1] / "catalog"
FIELD = re.compile(r"\{\{(host|account|seal)\}\}")
LABELS = {"host": "HTTPS host", "account": "Account label", "seal": "Seal name", "credential": "Service credential"}
EXAMPLES = {"host": "api.example.org", "account": "My account", "seal": "provider-key"}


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


def template(name, catalog=None):
    if not doors.NAME_RE.fullmatch(name):
        raise ValueError("Invalid template name")
    try:
        with ((catalog or CATALOG) / "doors" / name / "door.json").open("rb") as stream:
            raw = stream.read(doors.FILE_MAX + 1)
    except FileNotFoundError:
        raise ValueError("The named template is not in this Item 17 release") from None
    if len(raw) > doors.FILE_MAX:
        raise ValueError("Door template is too large")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get("door") != name:
        raise ValueError("Catalog template name mismatch")
    return doc


def defaults_for(document):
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
    return defaults


def templates(catalog=None):
    catalog = catalog or CATALOG
    try:
        descriptions = json.loads((catalog / "catalog.json").read_bytes())
    except FileNotFoundError:
        raise ValueError("This installation does not have the bundled Item 17 door catalog") from None
    entries = []
    for name, description in sorted(descriptions.items()):
        document = template(name, catalog)
        fields = []
        defaults = defaults_for(document)
        for key, default in defaults.items():
            example = default if default and not FIELD.fullmatch(default) else EXAMPLES[key]
            fields.append({"key": key, "label": LABELS[key], "example": example, "secret": False})
        if "seal" in defaults:
            fields.append({"key": "credential", "label": LABELS["credential"], "example": None, "secret": True})
        entries.append({"name": name, "title": document["service"], "description": description, "fields": fields})
    return {"schema": 1, "templates": entries}


def fill(document, settings, ask):
    defaults = defaults_for(document)
    auth, upstream = document["auth"], document["upstream"]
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
    if "seal" in supplied:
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
    rc, _ = install_host.secret_stage("door-add", [name], profile=prefix, payload=(data,))
    return rc


def remove(prefix, name):
    if not doors.NAME_RE.fullmatch(name):
        raise ValueError("Invalid door name")
    return install_host.stage("door-remove", [name], profile=prefix)
