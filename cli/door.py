"""Seal, TEST, remove and restore doors. cli/klass.py installs them, alone or together with jobs."""
from __future__ import annotations

from contextlib import nullcontext
import getpass
import json
import os
import shlex
import shutil
import subprocess
import warnings
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from common import doors, paths, request_rules
from install import native_runtime
from manifest import schema

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
SECRET_MAX = 64 * 1024


class Host:
    def __init__(self, site, root: str = ""):
        self.site = site
        self.root = root

    def seal(self, name: str, value: bytes) -> None:
        path = Path(doors.cred_dir(self.root), name)
        if self.root:
            # A simulation represents the seal with its filename only, never a copy of the input secret.
            with path.open("xb") as f:
                f.write(b"simulated encrypted seal\n")
            path.chmod(0o600)
            return
        tpm = subprocess.run(["systemd-creds", "has-tpm2"], env=ENV, capture_output=True).returncode == 0
        key = "host+tpm2" if tpm else "host"
        subprocess.run(["systemd-creds", "encrypt", f"--with-key={key}", f"--name={name}", "-", str(path)],
                       input=value, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        path.chmod(0o600)

    def render(self, *, leaving: tuple[str, ...] = (), test_pipe=True) -> None:
        native_runtime.render_installed(self.root, leaving=leaving)
        if not self.root:
            p = self.site.prefix
            subprocess.run(["systemctl", "daemon-reload"], env=ENV, check=True)
            subprocess.run(["systemctl", "restart", f"{p}-agw.service", f"{p}-gate.service"], env=ENV, check=True)
            if test_pipe:
                subprocess.run([self.site.python, "-IB", f"{self.site.fw_lib}/install/native_runtime.py", "test"],
                               env=ENV, check=True)

    def call(self, door: doors.Door) -> int:
        test = door.test
        proc = subprocess.run(["runuser", "-u", self.site.operator, "--", f"{self.site.fw_lib}/tools/item17-door",
                               door.name, test["method"], test["path"]], cwd="/", env=ENV,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60)
        status = proc.stderr.splitlines()[0].split() if proc.stderr else []
        return int(status[1]) if len(status) == 2 and status[0] == b"HTTP" and status[1].isdigit() else 0


def read_secret(name: str, fd: int | None) -> bytes:
    """The credential from an inherited descriptor, or typed at the terminal without echo."""
    if fd is not None:
        with os.fdopen(fd, "rb", closefd=False) as f:
            value = f.read(SECRET_MAX + 3)
        value = value[:-2] if value.endswith(b"\r\n") else value.removesuffix(b"\n")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass(f"Credential for {name} (hidden): ").encode()
            except getpass.GetPassWarning:
                raise ValueError("Credential entry requires a terminal that can hide input") from None
    if len(value) > SECRET_MAX:
        raise ValueError("credential too large")
    if not value:
        raise ValueError("empty credential")
    return value


def seal(host: Host, name: str, secret_fd: int | None = None, source_undo: Path | None = None,
         source_fd: int | None = None) -> None:
    """Seal one credential. A key migration first seals the file the key came from, for its own undo."""
    value = b"" if host.root else read_secret(name, secret_fd)
    if source_undo is not None and not host.root:
        with os.fdopen(source_fd, "rb", closefd=False) as source:
            tpm = subprocess.run(["systemd-creds", "has-tpm2"], env=ENV, capture_output=True).returncode == 0
            key = "host+tpm2" if tpm else "host"
            tag = source_undo.stem.removeprefix("secure-")
            subprocess.run(["systemd-creds", "--quiet", f"--name=item17-undo-{tag}", f"--with-key={key}",
                            "encrypt", "-", str(source_undo)], stdin=source, env=ENV, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        source_undo.chmod(0o600)
    host.seal(name, value)


def test(host: Host, door: doors.Door) -> None:
    call = door.test
    if not call or not any(row.tier == "free" and row.matches(call["method"], call["path"].partition("?")[0])
                           for row in door.allowed_rows(None)):
        print(f"{door.name}: No test call for this door; the first real request is the test.")
        return
    if host.root:
        print(f"SIM (not run): door {door.name} TEST over the live pipe")
        return
    actual = host.call(door)
    if actual != call["expect"]:
        raise ValueError(f"door {door.name} TEST returned HTTP {actual}; expected {call['expect']}")
    print(f"PASS: door {door.name} TEST returned HTTP {actual}.")


class Pipeline:
    def __init__(self, host: Host, state: str):
        self.host = host
        self.site = host.site
        self.root = host.root
        self.state = Path(self.root + state)

    def catalog(self) -> dict[str, doors.Door]:
        return doors.load_dir(doors.doors_dir(self.root), trusted=not self.root)

    def _definition(self, name: str) -> Path:
        return Path(doors.doors_dir(self.root), name + ".json")

    def _seal(self, name: str) -> Path:
        return Path(doors.cred_dir(self.root), name)

    def check_upstream(self, door: doors.Door) -> None:
        url = urlsplit(door.upstream)
        if url.scheme == "http" and not self.site.lan_ok(url.hostname):
            raise ValueError(f"door {door.name}: plain http to {url.hostname} is only allowed when "
                             "[network] lan_cidrs in site.toml lists that address")

    def check_add(self, door: doors.Door) -> bool:
        if door.name in self.catalog():
            raise ValueError(f"door {door.name} already exists")
        self.check_upstream(door)
        credential = door.auth.credential
        return credential is not None and not self._seal(credential).exists()

    def check_remove(self, name: str) -> doors.Door:
        door = self.catalog().get(name)
        if door is None:
            raise ValueError(f"door {name} is not installed")
        for manifest in schema.load_dir(self.root + paths.MANIFEST_DIR).values():
            if name in manifest.routes:
                raise ValueError(f"door {name} is granted to class {manifest.job_class}; remove the class first")
        return door

    def plan(self, door: doors.Door, new_seal: bool, *, replaces: bool = False) -> None:
        print(f"{'Replace' if replaces else 'Add'} door {door.name}: {door.service} ({door.account}), {door.upstream}")
        if door.address:
            print(f"Address: always connect to {door.address}, without a name lookup. "
                  "The certificate must be for the upstream's name.")
        if door.upstream.startswith("http:"):
            print("Plain http: requests, answers and any credential cross the network unencrypted.")
        for row in door.rows:
            unchecked = row.rules is None and not set(row.methods) <= set(doors.READS)
            print(f"  {row.id}: {', '.join(row.methods)} {row.path} [{row.tier}]" +
                  (" (content not checked)" if unchecked else ""))
            if row.contains is not None:
                print(f"    only paths with one of: {', '.join(row.contains)}")
            if looser := door.overridden(row):
                print(f"    goes before {', '.join(r.id for r in looser)}: a request that fits both needs {row.tier}")
            if row.rules is not None:
                print(f"    rules: {json.dumps(row.rules)}")
                if request_rules.takes_answers(row.rules):
                    print("    callers may answer questions of the service about these tools")
        if "max_body_bytes" in door.doc:
            print(f"Uploads: up to {door.max_body} bytes per request (the usual limit is {doors.MAX_BODY}).")
        if "max_answer_bytes" in door.doc:
            print(f"Answers: up to {door.max_answer} bytes (the usual limit is {doors.MAX_BODY}).")
        if new_seal:
            print(f"Seal the credential as {door.auth.credential}; render and reload the gateway.")
        elif door.auth.credential:
            print(f"Use the existing seal {door.auth.credential}; render and reload the gateway.")
        else:
            print("No credential; render and reload the gateway.")
        if door.test:
            print(f"TEST {door.test['method']} {door.test['path']} (expect {door.test['expect']}).")

    def _undo(self, stem: str, operation: str, value: str) -> Path:
        out = self.state / (stem + ".sh")
        tool = f"{self.site.fw_lib}/tools/item17-native"
        argv = [tool, "door", operation, value, "--operator", self.site.operator, "--prefix", self.site.prefix]
        if self.root:
            argv[0] = self.root + tool
            argv += ["--simulate", "--root", self.root]
        with open(out, "x", opener=lambda path, flags: os.open(path, flags, 0o700)) as f:
            f.write(f"#!/bin/bash\nset -euo pipefail\ncd {shlex.quote(self.root + self.site.fw_lib)}\nexec {shlex.join(argv)}\n")
        return out

    def start_provider_relay(self):
        unit = f"{self.site.prefix}-provider-relay.service"
        subprocess.run(["systemctl", "start", unit], env=ENV, check=True)
        subprocess.run(["systemctl", "enable", unit], env=ENV, check=True)

    def remove(self, door: doors.Door) -> None:
        catalog = self.catalog()
        credential = door.auth.credential
        departing = bool(credential and not any(d.name != door.name and d.auth.credential == credential
                                                for d in catalog.values()))
        stem = f"undo-door-remove-{door.name}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}"
        record = self.state / stem
        record.mkdir(mode=0o700)
        (record / "door.json").write_bytes(doors.dumps(door))
        seal = self._seal(credential) if departing else None
        if seal and seal.is_file() and not seal.is_symlink():
            shutil.copyfile(seal, record / "seal")
            (record / "seal").chmod(0o600)
        undo = self._undo(stem, "restore", str(record))
        print(f"Undo (from a root terminal): bash {undo}")
        path = self._definition(door.name)
        path.unlink()
        try:
            self.host.render(leaving=(credential,) if departing else (), test_pipe=False)
            if seal:
                seal.unlink(missing_ok=True)
        except (OSError, ValueError, subprocess.SubprocessError, schema.ManifestError):
            with path.open("xb") as f:
                f.write(doors.dumps(door))
            self.host.render()
            raise
        print(f"Removed door {door.name}.")

    def restore(self, record: Path) -> None:
        from common import root_files
        if record.parent != self.state or not record.name.startswith("undo-door-remove-"):
            raise ValueError("Expected a saved door removal record")
        files = nullcontext((None, "door.json")) if self.root else root_files.parent(str(record / "door.json"))
        with files as (folder, name):
            def read(entry):
                return (record / entry).open("rb") if self.root else root_files.open_file(folder, entry)
            with read(name) as stream:
                door = doors.loads(stream.read(doors.FILE_MAX + 1), installed=True)
            new_seal = self.check_add(door)
            saved_seal = None
            if new_seal:
                with read("seal") as stream:
                    saved_seal = stream.read()
        path = self._definition(door.name)
        if saved_seal is not None:
            seal = self._seal(door.auth.credential)
            with open(seal, "xb", opener=lambda filename, flags: os.open(filename, flags, 0o600)) as stream:
                stream.write(saved_seal)
        try:
            with path.open("xb") as stream:
                stream.write(doors.dumps(door))
            self.host.render(test_pipe=False)
            if door.doc.get("api_mode") and not self.root:
                self.start_provider_relay()
        except (OSError, ValueError, subprocess.SubprocessError, schema.ManifestError):
            path.unlink(missing_ok=True)
            self.host.render(leaving=(door.auth.credential,) if saved_seal is not None else (), test_pipe=False)
            if saved_seal is not None:
                seal.unlink(missing_ok=True)
            raise
        print(f"Restored door {door.name} from its recorded policy and encrypted seal.")
