"""Render the installed native profile and check its local pipe without an upstream call."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentgateway import gen
from common import config, doors, paths
from manifest import schema


def gateway_config(manifests, catalog):
    text = gen.render(gen.generate(manifests, doors=catalog))
    return text, hashlib.sha256(text.encode()).hexdigest() + "\n"


def load_installed(root="", *, leaving=()):
    """The installed jobs, doors and seal names. Every door needs its seal, and every seal a door."""
    catalog = doors.load_dir(root + paths.DOORS_DIR, trusted=not root)
    manifests = schema.load_dir(root + paths.MANIFEST_DIR)
    names = sorted({door.auth.credential for door in catalog.values() if door.auth.credential})
    store = Path(doors.cred_dir(root))
    for name in names:
        path = store / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing named seal {name}")
    for path in store.iterdir():
        if path.name not in names and path.name not in leaving:
            raise ValueError(f"gateway seal without a door: {path.name}")
    return manifests, catalog, names


def render_installed(root="", *, leaving=()):
    manifests, catalog, names = load_installed(root, leaving=leaving)
    if root:
        text, record = gateway_config(manifests, catalog)
        output = Path(root + paths.AGW_CONFIG)
        output.write_text(text)
        Path(doors.record_path(str(output))).write_text(record)
    else:
        problems = gen.write_checked(manifests)
        if problems:
            raise ValueError("; ".join(problems))
    # The service validates with its own systemd-delivered credentials before it starts the gateway.
    folder = Path(f"{root}/etc/systemd/system/{paths.PREFIX}-agw.service.d")
    dropin = folder / "20-doors.conf"
    if names:
        folder.mkdir(mode=0o755, exist_ok=True)
        pending = folder / ".doors.pending"
        pending.write_text("[Service]\n" + "".join(
            f"LoadCredentialEncrypted={name}:{doors.cred_dir()}/{name}\n" for name in names))
        os.replace(pending, dropin)
    else:
        dropin.unlink(missing_ok=True)
        if folder.exists() and not any(folder.iterdir()):
            folder.rmdir()


def probe(path, method, target, status):
    conn = http.client.HTTPConnection("localhost", timeout=1)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            sock.connect(path)
            conn.sock = sock
            conn.request(method, target)
            return conn.getresponse().status == status
    finally:
        conn.close()


def pipe_test():
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mint:
                mint.settimeout(1)
                mint.connect(paths.REFRESH_SOCKET)
                mint.sendall(b'{"op":"refresh","token":"invalid"}\n')
                refused = "error" in json.loads(mint.recv(4096))
            if (refused and probe(paths.AGW_READY.removeprefix("unix:"), "GET", "/healthz/ready", 200)
                    and probe(paths.GATE_SOCKET, "GET", "/", 401)):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.1)
    raise SystemExit("pipe TEST failed: the gateway, mint or gate did not answer as expected")


def test_class(name):
    """Probe only declared reads this actual TEST unit is permitted to forward."""
    manifest = schema.load(os.path.join(paths.MANIFEST_DIR, f"{name}.toml"))
    catalog = doors.load_dir(paths.DOORS_DIR)
    grants = schema.door_context(manifest, manifest.test_unit, catalog)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
    from item17_client import gw

    os.environ[gw.GATE] = paths.GATE_SOCKET
    for name, grant in grants.items():
        door = catalog[name]
        test = door.test
        if test and any(row.tier == "free" and row.matches(test["method"], test["path"].partition("?")[0])
                        for row in door.allowed_rows(manifest.job_class, grant["rows"])):
            try:
                status, _, _ = gw.request(name, test["method"], test["path"])
            except (gw.Refused, OSError, ValueError) as exc:
                raise SystemExit(f"door {name} TEST not forwarded: {exc}") from None
            if status != test["expect"]:
                raise SystemExit(f"door {name} TEST returned HTTP {status}; expected {test['expect']}")


def check_installed(root, restored):
    """Refuse a set of jobs and doors in which a job's grant does not fit its door, or in which a door an undo puts
    back is one that `door add` would refuse now."""
    from cli.door import Host, Pipeline
    from cli.klass import check_grants
    manifests, catalog, _ = load_installed(root)
    for manifest in manifests.values():
        check_grants(manifest, catalog)
    for name in catalog.keys() & set(restored):
        Pipeline(Host(config.site(), root), "").check_upstream(catalog[name])


def check_site(path, operator):
    fw = Path(__file__).resolve().parents[1]
    from cli.layout import installer_changes, site_text
    current = config.load(path)
    baseline = fw / "install/native-site.toml"
    if baseline.exists():
        expected = config.load(baseline)
    else:
        expected = config.loads(site_text(fw, operator, current.prefix))
    return installer_changes(current, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("test")
    actions.add_parser("test-class").add_argument("name")
    render = actions.add_parser("render")
    render.add_argument("--root", default="")
    render.add_argument("--leaving", action="append", default=[], help="a seal that may be there without a door")
    installed = actions.add_parser("check-installed")
    installed.add_argument("--root", required=True)
    installed.add_argument("restored", nargs="*")
    test_doors = actions.add_parser("test-doors")
    test_doors.add_argument("--root", default="")
    test_doors.add_argument("names", nargs="+")
    seal = actions.add_parser("seal")
    seal.add_argument("--root", default="")
    seal.add_argument("--secret-fd", type=int)
    seal.add_argument("--source-undo", type=Path)
    seal.add_argument("--source-undo-fd", type=int)
    seal.add_argument("name")
    check = actions.add_parser("check-site")
    check.add_argument("site")
    check.add_argument("operator")
    args = parser.parse_args()
    if args.action == "render":
        render_installed(args.root, leaving=args.leaving)
    elif args.action == "test-class":
        test_class(args.name)
    elif args.action in ("check-installed", "test-doors", "seal"):
        from cli import door
        try:
            if args.action == "check-installed":
                check_installed(args.root, args.restored)
            elif args.action == "test-doors":
                catalog = doors.load_dir(doors.doors_dir(args.root), trusted=not args.root)
                for name in args.names:
                    door.test(door.Host(config.site(), args.root), catalog[name])
            else:
                door.seal(door.Host(config.site(), args.root), args.name, args.secret_fd,
                          args.source_undo, args.source_undo_fd)
        except (OSError, ValueError, subprocess.SubprocessError, schema.ManifestError) as exc:
            raise SystemExit(f"item17-native: {exc}") from None
    elif args.action == "check-site":
        if changed := check_site(args.site, args.operator):
            raise SystemExit(f"changed: {', '.join(changed)}")
    else:
        pipe_test()


if __name__ == "__main__":
    main()
