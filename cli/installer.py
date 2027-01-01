"""Install Item 17 and migrate operator credentials without printing their values."""

import argparse
import http.client
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import subprocess
import sys
import tempfile

from cli import install_host, key_scan, layout, notice

CLIENTS = ("trailcam", "hermes")
COMPONENTS = ("mint", "gate", "agentgateway", "credstore", "jobs")
VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+\Z")


def xdg(home, key, default):
    value = Path(os.environ.get(key, ""))
    return (value if value.is_absolute() else home / default) / "item17"


def write_private(path, text):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(text)
            out.flush()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def write_json(path, doc):
    write_private(path, json.dumps(doc) + "\n")


def warning(count=None):
    return {"schema": 1, "state": "not_scanned" if count is None else "unsecured" if count else "clear", "count": count}


def warning_path(home):
    return xdg(home, "XDG_STATE_HOME", ".local/state") / "unsecured-keys.json"


def read_warning(home):
    try:
        data = json.loads(warning_path(home).read_text())
        count = data.get("count")
        if (type(count) is int and count >= 0 or count is None) and data == warning(count):
            return warning(count)
    except (AttributeError, OSError, ValueError):
        pass
    return warning()


def host_status(root):
    # Detect each installed layout as a whole; components from different prefixes must never be combined.
    best = dict.fromkeys(COMPONENTS, False)
    for prefix in layout.installs(root):
        etc = root / "etc" / prefix
        units = root / "etc/systemd/system"
        signed_off = (etc / "stage1-signoff").is_file()
        seal_dir = root / "etc/credstore.encrypted" / (prefix + "-agw")
        try:
            sealed = seal_dir.is_dir()
        except FileNotFoundError:
            sealed = False
        except PermissionError:
            sealed = signed_off  # a root-only credstore parent is normal
        present = {
            "mint": (units / f"{prefix}-mint.service").is_file(),
            "gate": (units / f"{prefix}-gate.service").is_file(),
            "agentgateway": (units / f"{prefix}-agw.service").is_file(),
            "credstore": sealed,
            "jobs": (etc / "jobs").is_dir(),
        }
        if all(present.values()) and signed_off:
            try:
                candidate = (etc / "release-version").read_text().strip()
                version = candidate if VERSION.fullmatch(candidate) else None
            except (OSError, ValueError):
                version = None
            return True, version, present, prefix
        if sum(present.values()) > sum(best.values()):
            best = present
    return False, None, best, None


def status_document(root, home):
    installed, version, components, _ = host_status(root)
    return {"schema": 1, "installed": installed, "version": version,
            "components": components, "unsecured_keys": read_warning(home)}


def supported():
    if (sys.platform != "linux" or platform.machine() != "x86_64" or
            not Path("/run/systemd/system").is_dir() or Path("/proc/1/comm").read_text().strip() != "systemd"):
        raise ValueError("Item 17 host setup requires x86-64 Linux with systemd as PID 1")


def ask(prompt):
    with open("/dev/tty", "r") as reader, open("/dev/tty", "w") as writer:
        print(prompt, end="", file=writer, flush=True)
        return reader.readline().strip()


def confirm(prompt="Go ahead? [y/N] "):
    return ask(prompt).lower() == "y"


class Terminal:
    """Today's terminal questions. The setup page (cli/setup_page.py) answers the same calls in the browser."""
    output = None  # root-side lines stay on the terminal

    def say(self, text):
        print(text, flush=True)

    def connect(self, client, message):
        print(message, flush=True)
        return confirm()

    def refresh(self, version, prefix):
        print(f"Refresh the Item 17 host from {version} to this release; doors, keys and settings stay.", flush=True)
        return install_host.refresh(prefix)

    def resume(self):
        print("Resume Item 17 setup; host services will not be reinstalled.", flush=True)
        return True

    def check(self):
        supported()
        with open("/dev/tty", "rb"):
            pass  # fail before downloading the gateway if the plan cannot be confirmed
        return True

    def repair(self, prefix):
        raise ValueError("Existing Item 17 components are incomplete; repair or undo that installation first")

    def elevate(self, step, prefix, what="install"):
        return step(prefix)

    def keys(self, found):
        print_findings(found)
        return bool(found) and confirm("Move selected keys into Item 17 now? [y/N] ")

    def phone(self):
        if not confirm("Set up the Item 17 phone approval page now? [y/N] "):
            return None
        print("Use the trusted HTTPS hostname and private IPv4 address reachable from your phone.", flush=True)
        return ask("HTTPS hostname: "), ask("Private IPv4: ")

    def finish(self, rc):
        return rc


def sweep(home):
    try:
        found = key_scan.scan(home)
    except OSError:
        write_json(warning_path(home), warning())
        raise
    write_json(warning_path(home), warning(len(found)))
    return found


def display(finding):
    location = ascii(str(finding.path))
    if finding.line is not None:
        location += f":{finding.line}"
    return f"{location} [{finding.type}]"


def print_findings(found):
    for finding in found:
        print(display(finding))
    print(f"{len(found)} potential unsecured credential location(s).")


def client_record(home, client):
    return xdg(home, "XDG_CONFIG_HOME", ".config") / "clients" / f"{client}.json"


def configure_client(home, client, *, prompt, remote=False, io=None):
    path = client_record(home, client)
    local = {"schema": 1, "client": client}
    data = {**local, "remote": True} if remote else local
    try:
        previous = json.loads(path.read_text())
    except FileNotFoundError:
        previous = None
    else:
        if previous == data:
            return 0
        if client != "hermes" or previous not in (local, {**local, "remote": True}):
            raise ValueError("This client already has a different Item 17 registration")
    site = "a remote Item 17 host for approvals and Sas Mode" if remote else "this Item 17 installation"
    message = f"Connect {client} to {site}; no host services or credentials will change."
    if prompt:
        if not (io or Terminal()).connect(client, message):
            return 3
    else:
        print(message, flush=True)
    undo = xdg(home, "XDG_STATE_HOME", ".local/state") / f"undo-client-{client}.sh"
    target = shlex.quote(str(path))
    restore = f"rm -f -- {target}" if previous is None else f"printf '%s\\n' {shlex.quote(json.dumps(previous))} > {target}"
    write_private(undo, f"#!/bin/bash\n{restore}\n")
    write_json(path, data)
    print(f"Client undo saved to {undo}.")
    return 0


def configure_phone(hostname, listen, devices=(), *, profile, output=None, admin=None):
    if not hostname or not listen:
        raise ValueError("Enter the HTTPS hostname and its private IPv4 address")
    args = [f"--phone-hostname={hostname}", f"--listen={listen}", *(f"--device={d}" for d in devices)]
    rc = install_host.stage("phone", args, profile=profile, output=output, admin=admin)
    if rc == 0:
        print(f"Phone approval page: https://{hostname}. Enroll with item17 approvals enroll LABEL.")
    return rc


def partial_profile(root):
    """The name of an interrupted host install, if any (host_status() says not installed)."""
    lib = root / layout.LIB_ROOT.lstrip("/")
    for prefix in layout.installs(root):
        # Under an own name, only this installer's undo folder tells its install from a private build.
        marks = ((root / "etc" / prefix, lib / f"{prefix}-fw") if prefix in layout.NATIVE_PROFILES else
                 (lib / f"{prefix}-native-install",))
        if any(mark.exists() for mark in marks):
            return prefix
    return None


def owns_host(root, prefix):
    try:
        return (root / "etc" / prefix / "native-owner").read_text().strip() == pwd.getpwuid(os.getuid()).pw_name
    except FileNotFoundError:
        return False


def older_host(version, root, prefix):
    """True when this owner's host runs an older numbered release than this CLI."""
    try:
        new = json.loads((install_host.REPO.parent / "release.json").read_text())["version"]
    except (OSError, ValueError, KeyError):
        return False  # a checkout, not a release: never refresh from it
    numbers = lambda v: tuple(int(n) for n in v[1:].split("."))  # noqa: E731
    return (version is not None and VERSION.fullmatch(new) is not None
            and owns_host(root, prefix) and numbers(version) < numbers(new))


def install(root, home, client, remote=False, io=None):
    io = io or Terminal()
    return io.finish(_install(root, home, client, remote, io))


def _install(root, home, client, remote, io):
    if remote:
        from cli import remote as remote_client
        if remote_client.pairing_path(home).is_file():
            paired = remote_client.load(home)
            origin, keys = remote_client.identity(paired.destination)
            if paired.origin == origin and paired.fingerprint in keys:
                return configure_client(home, client, prompt=True, remote=True)
        rc = remote_client.pair(home)
        return rc or configure_client(home, client, prompt=False, remote=True)
    installed, version, present, prefix = host_status(root)
    completed = xdg(home, "XDG_STATE_HOME", ".local/state") / "setup-complete.json"
    if installed and older_host(version, root, prefix):
        rc = io.refresh(version, prefix)
        if rc:
            return rc
    if installed:
        try:
            onboarded = json.loads(completed.read_text()) == {"schema": 1}
        except (OSError, ValueError):
            onboarded = False
        if onboarded or version is None or not owns_host(root, prefix):
            if client:
                return configure_client(home, client, prompt=True, io=io)
            io.say("Item 17 is already installed.")
            return 0
        if not io.resume():
            return 3
    else:
        partial = partial_profile(root)
        if partial:
            rc = io.repair(partial)
            if rc:
                return rc
        elif any(present.values()) or layout.installs(root) != layout.NATIVE_PROFILES:
            raise ValueError("Existing Item 17 components are incomplete; repair or undo that installation first")
        if not io.check():
            return 3
        prefix = layout.DEFAULT_PROFILE
        rc = io.elevate(install_host.install, prefix)  # terminal: sudo; page: the system password window
        if rc:
            return rc
        completed.unlink(missing_ok=True)
    if client:
        configure_client(home, client, prompt=False)
    found = sweep(home)
    if io.keys(found):
        from cli import key_migrate
        rc = key_migrate.secure(home, found, profile=prefix)
        if rc not in (0, 3):
            return rc
    if not (root / f"etc/systemd/system/{prefix}-approve-web.socket").is_file():
        rc = 3
        answer = io.phone()
        if answer:
            rc = io.elevate(lambda p, **kw: configure_phone(*answer, profile=p, **kw), prefix, "phone")
            if rc not in (0, 3):
                return rc
        if rc == 3:
            print("Configure phone approval later: item17 approve-phone --hostname HOSTNAME --listen PRIVATE_IPV4")
    write_json(completed, {"schema": 1})
    return 0


def parser():
    cli = argparse.ArgumentParser(prog="item17", description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("status", "scan"):
        commands.add_parser(name, allow_abbrev=False).add_argument("--json", action="store_true")
    setup = commands.add_parser("install", allow_abbrev=False)
    setup.add_argument("--client", choices=CLIENTS)
    setup.add_argument("--remote", action="store_true", help="connect only the Hermes client to a remote host")
    where = setup.add_mutually_exclusive_group()
    where.add_argument("--page", action="store_true", help="set up in a page in your browser (default on a desktop)")
    where.add_argument("--no-browser", action="store_true",
                       help="serve the page for the program that started setup, without opening a browser")
    where.add_argument("--terminal", action="store_true", help="set up in this terminal")
    commands.add_parser("secure", allow_abbrev=False).add_argument("--undo", metavar="ID")
    phone = commands.add_parser("approve-phone", allow_abbrev=False)
    phone.add_argument("--hostname", required=True)
    phone.add_argument("--listen", required=True)
    phone.add_argument("--device", action="append", default=[])
    approvals = commands.add_parser("approvals", allow_abbrev=False)
    choices = approvals.add_subparsers(dest="operation", required=True)
    for verb in ("list", "approve", "deny"):
        command = choices.add_parser(verb, allow_abbrev=False)
        if verb != "list":
            command.add_argument("request")
        command.add_argument("--json", action="store_true")
    choices.add_parser("enroll", allow_abbrev=False).add_argument("label")
    sas = commands.add_parser("sas", allow_abbrev=False)
    sas.add_argument("operation", choices=("on", "off", "status"))
    sas.add_argument("--json", action="store_true")
    connections = commands.add_parser("doors", allow_abbrev=False).add_subparsers(dest="operation", required=True)
    for verb in ("list", "templates"):
        connections.add_parser(verb, allow_abbrev=False).add_argument("--json", action="store_true", required=True)
    add = connections.add_parser("add", allow_abbrev=False)
    add.add_argument("template")
    add.add_argument("--set", action="append", default=[])
    connections.add_parser("remove", allow_abbrev=False).add_argument("name")
    return cli


def main(argv=None, *, root=Path("/"), home=None):
    argv = sys.argv[1:] if argv is None else argv
    if list(argv) == ["remote-agent"]:
        from cli.remote import serve
        return serve()
    cli = parser()
    args = cli.parse_args(argv)
    if args.action == "install" and args.remote and args.client != "hermes":
        cli.error("--remote requires --client hermes")
    if args.action == "install" and args.remote and args.no_browser:
        cli.error("--remote pairs in the terminal; it cannot be used with --no-browser")
    home = home or Path.home()
    try:
        if args.action == "status":
            doc = status_document(root, home)
            if args.json:
                print(json.dumps(doc))
            else:
                installed = "installed" if doc["installed"] else "incomplete" if any(doc["components"].values()) else "not installed"
                print(f"Item 17: {installed}; credentials: {doc['unsecured_keys']['state']}")
            return 0
        if args.action == "doors" and args.operation == "templates":
            from cli.connections import templates
            print(json.dumps(templates()))
            return 0
        if os.geteuid() == 0:
            raise ValueError("Run Item 17 as the operating account, not as root")
        if args.action == "scan":
            found = sweep(home)
            if args.json:
                print(json.dumps({"schema": 1, "findings": [finding.json() for finding in found]}))
            else:
                print_findings(found)
            return 0
        if args.action in {"approvals", "sas"} and args.operation != "enroll":
            from cli import remote
            doc = (remote.approvals(home, args.operation, getattr(args, "request", None), root=root)
                   if args.action == "approvals" else remote.sas(home, args.operation, root=root))
            remote.display(doc, args.json)
            return 0
        if args.action == "doors" and args.operation == "list":
            from cli import connections
            return connections.show(root, home)
        if args.action == "install":
            notice.show()
            from cli import setup_page
            if setup_page.wanted(args):
                rc = setup_page.run(root, home, args.client, browser=not args.no_browser)
            else:
                rc = install(root, home, args.client, args.remote)
        else:
            installed, _, _, prefix = host_status(root)
            if not installed or not layout.native(root, prefix):
                raise ValueError("This operation requires the public Item 17 host profile")
            if args.action == "approve-phone":
                rc = configure_phone(args.hostname, args.listen, args.device, profile=prefix)
            elif args.action == "approvals":
                rc = install_host.stage("enroll", [args.label], profile=prefix)
            elif args.action == "doors":
                from cli import connections
                if args.operation == "add":
                    rc = connections.add(prefix, args.template, args.set, ask)
                else:
                    rc = connections.remove(prefix, args.name)
            else:
                from cli import key_migrate
                rc = (key_migrate.undo(home, args.undo, profile=prefix) if args.undo else
                      key_migrate.secure(home, sweep(home), profile=prefix))
        return rc if rc in (0, 3) else 1
    except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException) as error:
        # Never print arbitrary exception data originating in a file, subprocess, or response body.
        message = error.args[0] if type(error) is ValueError and len(error.args) == 1 else type(error).__name__
        print(f"Item 17: {message}", file=sys.stderr)
        return 1
