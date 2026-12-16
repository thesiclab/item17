"""door add | remove | doctor: every door is built the same way (docs/doors.md).

add FILE      runs, in this order, and stops at the first failure (then takes back what it did, in reverse):
                1. mint           the key (read by root: a hidden prompt, or stdin) is sealed for agentgateway; the
                                  session never sees it
                2. gate           the door's tier rows are added to the tier list
                3. agentgateway   the door file is installed, the config is generated (common/doors.py checks) and
                                  loaded; TEST calls the door as the operator and checks another identity is refused;
                                  the probe's answer is recorded for the access map
              The undo script is written before step 1.
remove NAME   the same in reverse: route, then tier rows, then the sealed key.
doctor        every door with each of the three steps, and anything that is not a door: a sealed key with no route,
              a route not from a door, a hand edit of the gateway config.

Paths come from the site config (common/paths.py), so the same code serves any site. `Host` does what changes the
running system (seal, load, call as a user); a test passes its own.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

from cli.script import state_dir
from common import config, doors, paths, tiers

STEPS = ("mint", "gate", "agentgateway")
OTHER_USER = "nobody"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class StepFailed(Exception):
    pass


class Host:
    """The live system, as root. Every method raises StepFailed (or OSError) on failure."""

    def __init__(self, s: "config.Site"):
        self.s = s

    def gen_kwargs(self) -> dict:
        return {}

    def owner(self) -> int:
        return 0

    def seal(self, name: str, value: bytes) -> str:
        path = os.path.join(doors.cred_dir(), name)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tpm = subprocess.run(["systemd-creds", "has-tpm2"], env=ENV, capture_output=True).returncode == 0
        key = "host+tpm2" if tpm else "host"
        r = subprocess.run(["systemd-creds", "encrypt", f"--with-key={key}", f"--name={name}", "-", path],
                           input=value, env=ENV, capture_output=True)
        if r.returncode:
            raise StepFailed(f"systemd-creds encrypt failed: {r.stderr.decode(errors='replace').strip()[:200]}")
        os.chmod(path, 0o600)
        opens = subprocess.run(["systemd-run", "--quiet", "--wait", "--collect", "-p",
                                f"LoadCredentialEncrypted={name}:{path}", "/bin/sh", "-c",
                                f'test -s "$CREDENTIALS_DIRECTORY/{name}"'], env=ENV, capture_output=True)
        if opens.returncode:
            raise StepFailed(f"{name} does not open in a throwaway unit")
        return ("sealed to the TPM" if tpm else
                "sealed with the host key (trial mode, weaker: a copy of this disk can open it)") + f": {path}"

    def unseal(self, name: str) -> None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(doors.cred_dir(), name))

    def load(self) -> None:
        """agentgateway loads the sealed key of every door present (a drop-in, names only), and the pipe restarts."""
        p = self.s.prefix
        d = f"/etc/systemd/system/{p}-agw.service.d"
        f = f"{d}/20-doors.conf"
        present = [n for n in doors.door_names() if os.path.isfile(os.path.join(doors.cred_dir(), n))]
        if present:
            os.makedirs(d, mode=0o755, exist_ok=True)
            text = "# Written by door add/remove: the doors' sealed keys (names only).\n[Service]\n" + "".join(
                f"LoadCredentialEncrypted={n}:{paths.CREDSTORE}/{p}-agw/{n}\n" for n in present)
            with open(f + ".tmp", "w") as out:
                out.write(text)
            os.chmod(f + ".tmp", 0o644)
            os.replace(f + ".tmp", f)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(f)
            with contextlib.suppress(OSError):
                os.rmdir(d)
        for cmd in (["systemctl", "daemon-reload"],
                    ["systemctl", "restart", f"{p}-mint.service", f"{p}-agw.service", f"{p}-gate.service"],
                    [self.s.python, "-IB", f"{self.s.fw_lib}/install/native_runtime.py", "test"]):
            if subprocess.run(cmd, env=ENV).returncode:
                raise StepFailed(f"{' '.join(cmd[:3])} failed")

    def call(self, user: str, name: str, method: str, path: str) -> tuple[int, bytes]:
        r = subprocess.run(["runuser", "-u", user, "--", f"{self.s.fw_lib}/tools/item17-door", name, method, path],
                           env=ENV, capture_output=True, stdin=subprocess.DEVNULL, cwd="/", timeout=120)
        first = r.stderr.decode(errors="replace").split("\n", 1)[0]
        try:
            status = int(first.split()[1]) if first.startswith("HTTP ") else 0
        except (IndexError, ValueError):
            status = 0
        return status, r.stdout


@dataclass
class Pipeline:
    host: Host
    root: str = ""                                   # a test or simulation prefix; "" on the live system
    out: Callable[[str], None] = print
    clock: Callable[[], float] = time.time
    state: str | None = None                         # where undo scripts go (default: the site's install state)

    # ---------------------------------------------------------------- the three places a door lives

    def traces(self, name: str, d: "doors.Door | None" = None) -> list[str]:
        """Where door `name` is present: its file, its sealed key, its tier rows, its route."""
        out = []
        if os.path.lexists(os.path.join(doors.doors_dir(self.root), name + ".json")):
            out.append("door file")
        if os.path.lexists(os.path.join(doors.cred_dir(self.root), name)):
            out.append("sealed key")
        tdoc, _ = doors.read_tiers(self.root, self.host.owner())
        if tdoc and d is not None and any(tiers.row(tdoc, i) for i in d.row_ids()):
            out.append("tier rows")
        if f"door-{name}" in doors.live_routes(self.root):
            out.append("route")
        return out

    def manifests(self) -> dict:
        from manifest.schema import load_dir
        try:
            return load_dir(self.root + paths.MANIFEST_DIR)
        except FileNotFoundError:
            return {}

    def regenerate(self, leaving: tuple = ()) -> list[str]:
        from agentgateway import gen
        return gen.write_checked(self.manifests(), root=self.root, owner=self.host.owner(), leaving=leaving,
                                 **self.host.gen_kwargs())

    @contextlib.contextmanager
    def tiers_lock(self):
        """The approval executor's state lock, when the approval service is installed (it writes the tier list too)."""
        d = self.root + paths.APPROVE_STATE + "/exec"
        if not os.path.isdir(d):
            yield
            return
        from common import approve_verify as av
        with av.State(d).locked():
            yield

    def write_tiers(self, doc: dict) -> None:
        path = self.root + paths.TIERS
        tmp = path + ".door-tmp"
        with open(tmp, "wb") as f:
            f.write(tiers.dumps(doc))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)

    # ---------------------------------------------------------------- add

    def plan(self, d: "doors.Door") -> list[str]:
        rows = ", ".join(f"{r['id']} ({r['tier']})" for r in d.rows)
        return [f"Door {d.name}: {d.service}, {'https' if d.tls else 'http'}://{d.host}, key in header {d.header}.",
                f"1. mint: seal the key as {doors.cred_dir()}/{d.cred} (root 0600); the session never sees it.",
                f"2. gate: add tier rows {rows} to {paths.TIERS}.",
                f"3. agentgateway: install {paths.DOORS_DIR}/{d.name}.json, generate and load route /{d.name}/;",
                f"   TEST {d.test['method']} {d.test['path']} as {config.site().operator} (expect {d.test['expect']}),"
                f" {OTHER_USER} refused" + (f"; probe {d.probe['path']}" if d.probe else "") + "."]

    def write_undo(self, d: "doors.Door") -> str:
        """Before anything changes: a copy of the door file and the script that removes the door in reverse."""
        s = config.site()
        st = self.state or self.root + state_dir(s)
        os.makedirs(st, mode=0o700, exist_ok=True)
        ts = time.strftime("%Y%m%dT%H%M%S", time.gmtime(self.clock()))
        desc = os.path.join(st, f"door-{d.name}-{ts}.json")
        with open(desc, "wb") as f:
            f.write(doors.dumps(d))
        undo = os.path.join(st, f"undo-door-{d.name}-{ts}.sh")
        with open(undo, "w") as f:
            f.write("#!/usr/bin/env bash\n"
                    f"# item17-undo: remove door {d.name} (route, then tier rows, then the sealed key)\n"
                    "set -euo pipefail\n"
                    f"cd {s.fw_lib}\n"
                    f"exec {s.fw_lib}/tools/item17-native door remove {d.name} --operator {s.operator} "
                    f"--description {desc[len(self.root):]}\n")
        os.chmod(undo, 0o700)
        return undo[len(self.root):]

    def check_add(self, d: "doors.Door") -> None:
        have = self.traces(d.name, d)
        if have:
            raise StepFailed(f"door {d.name} already has: {', '.join(have)}; `door remove {d.name}` first")
        tdoc, err = doors.read_tiers(self.root, self.host.owner())
        if err:
            raise StepFailed(err)
        if tdoc is None:
            raise StepFailed(f"no tier list at {paths.TIERS}: install the approval service first")
        why = doors.edited(self.root)
        if why:
            raise StepFailed(why + "; `door doctor` lists it")

    def add(self, d: "doors.Door", value: bytes) -> int:
        """Steps 1-3 after check_add and the operator's yes. Returns 0, or 1 after taking back what it did."""
        undo = self.write_undo(d)
        self.out(f"Undo: sudo bash {undo}")
        steps = [("mint", lambda: self.step_mint(d, value)), ("gate", lambda: self.step_gate(d)),
                 ("agentgateway", lambda: self.step_gateway(d))]
        for i, (what, run) in enumerate(steps, 1):
            self.out(f"step {i}/3 {what}")
            try:
                run()
            except (StepFailed, OSError, tiers.TierError, subprocess.SubprocessError) as e:
                self.out(f"FAILED at step {i} ({what}): {e}")
                self.out("Taking back what was done, in reverse:")
                self.remove(d)
                self.out(f"Door {d.name} not added; nothing of it is left (undo kept: {undo}).")
                return 1
        self.out(f"PASS: door {d.name} added: mint -> gate -> agentgateway, TEST passed. Undo: sudo bash {undo}")
        return 0

    def step_mint(self, d: "doors.Door", value: bytes) -> None:
        if not value:
            raise StepFailed("empty key; nothing sealed")
        self.out("    " + self.host.seal(d.cred, value))

    def step_gate(self, d: "doors.Door") -> None:
        with self.tiers_lock():
            doc = tiers.read(self.root + paths.TIERS, self.host.owner())
            self.write_tiers(tiers.add_rows(doc, d.tier_rows(), now=int(self.clock())))
        self.out(f"    tier rows added: {', '.join(d.row_ids())}")

    def step_gateway(self, d: "doors.Door") -> None:
        dd = doors.doors_dir(self.root)
        os.makedirs(dd, mode=0o755, exist_ok=True)
        path = os.path.join(dd, d.name + ".json")
        with open(path + ".tmp", "wb") as f:
            f.write(doors.dumps(d))
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)
        probs = self.regenerate()
        if probs:
            raise StepFailed("the generator refused: " + "; ".join(probs))
        self.host.load()
        self.out(f"    route door-{d.name} generated and loaded")
        op = config.site().operator
        t = d.test
        status, body = self.host.call(op, d.name, t["method"], t["path"])
        if status != t["expect"]:
            raise StepFailed(f"TEST {t['method']} {t['path']} as {op}: HTTP {status}, expected {t['expect']}: "
                             f"{body[:200].decode(errors='replace')}")
        self.out(f"    PASS: TEST {t['method']} /{d.name}{t['path']} as {op}: HTTP {status}")
        status, _ = self.host.call(OTHER_USER, d.name, t["method"], t["path"])
        if 200 <= status <= 299:
            raise StepFailed(f"{OTHER_USER} was not refused (HTTP {status})")
        self.out(f"    PASS: {OTHER_USER} refused")
        if d.probe:
            self.record_probe(d)

    def record_probe(self, d: "doors.Door") -> None:
        status, body = self.host.call(config.site().operator, d.name, "GET", d.probe["path"])
        rec = {"at": int(self.clock()), "path": d.probe["path"], "status": status}
        if 200 <= status <= 299:
            rec["access"] = d.probe["access"]
            if "account" in d.probe:
                try:
                    v = json.loads(body)
                    for k in d.probe["account"].split("."):
                        v = v[k]
                    if isinstance(v, (str, int)) and not isinstance(v, bool):
                        rec["account"] = str(v)[:200]
                except (ValueError, KeyError, TypeError, IndexError):
                    pass
        path = doors.probe_path(d.name, self.root)
        with open(path + ".tmp", "w") as f:
            json.dump(rec, f, sort_keys=True)
            f.write("\n")
        os.chmod(path + ".tmp", 0o644)
        os.replace(path + ".tmp", path)
        self.out(f"    probe GET {d.probe['path']}: HTTP {status}" +
                 "".join(f", {k} {rec[k]}" for k in ("access", "account") if k in rec))

    # ---------------------------------------------------------------- remove

    def remove(self, d: "doors.Door") -> int:
        """Route, then tier rows, then the sealed key. Each step takes away only what is there; 1 if one fails."""
        ok = True
        self.out(f"step 1/3 agentgateway: route door-{d.name}")
        try:
            changed = False
            for p in (os.path.join(doors.doors_dir(self.root), d.name + ".json"), doors.probe_path(d.name, self.root)):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(p)
                    changed = True
            if f"door-{d.name}" in doors.live_routes(self.root):
                probs = self.regenerate(leaving=(d.cred,))
                if probs:
                    raise StepFailed("the generator refused: " + "; ".join(probs))
                changed = True
            if changed:
                self.host.load()
        except (StepFailed, OSError, subprocess.SubprocessError) as e:
            self.out(f"    FAILED: {e}")
            return 1
        self.out("step 2/3 gate: tier rows")
        try:
            with self.tiers_lock():
                doc, err = doors.read_tiers(self.root, self.host.owner())
                if err:
                    raise StepFailed(err)
                if doc is not None and any(tiers.row(doc, i) for i in d.row_ids()):
                    self.write_tiers(tiers.remove_rows(doc, d.row_ids()))
        except (StepFailed, OSError, tiers.TierError) as e:
            self.out(f"    FAILED: {e}")
            return 1
        self.out("step 3/3 mint: sealed key")
        try:
            self.host.unseal(d.cred)
        except OSError as e:
            self.out(f"    FAILED: {e}")
            ok = False
        left = self.traces(d.name, d)
        if left:
            self.out(f"FAILED: door {d.name} still has: {', '.join(left)}")
            return 1
        if ok:
            self.out(f"PASS: door {d.name} removed: no door file, tier rows, sealed key or route left")
        return 0 if ok else 1

    # ---------------------------------------------------------------- doctor

    def doctor(self) -> tuple[list[str], list[str]]:
        """(one line per door, problems). A door is whole when its sealed key, its tier rows and its route exist."""
        from agentgateway import gen
        ds, bad = doors.load_all(self.root)
        tdoc, err = doors.read_tiers(self.root, self.host.owner())
        routes = set(doors.live_routes(self.root))
        lines, probs = [], list(bad) + ([err] if err else [])
        for name, d in sorted(ds.items()):
            miss = doors.missing(d, tdoc, self.root)
            if d.route not in routes:
                miss.append(f"door {name}: no route {d.route} in {paths.AGW_CONFIG} (the agentgateway step)")
            probs += miss
            lines.append(f"door {name}: {'whole' if not miss else 'MISSING ' + str(len(miss)) + ' step(s)'} "
                         f"({d.service}; /{name}/ -> {'https' if d.tls else 'http'}://{d.host})")
        for r in sorted(routes):
            if r.startswith("door-") and r[5:] not in ds:
                probs.append(f"route {r} in {paths.AGW_CONFIG} has no door file (not from the pipeline)")
        _, gen_probs = gen.generate_checked(self.manifests(), root=self.root, owner=self.host.owner(),
                                            **self.host.gen_kwargs())
        probs += [p for p in gen_probs if p not in probs]
        return lines, probs


def read_value(stdin) -> bytes:
    """The key: a hidden prompt on a terminal, else stdin (a vault reader piping it). Never shown or written."""
    import getpass
    if stdin.isatty():
        v = getpass.getpass("key for the door (not shown): ")
        return v.strip().encode()
    return stdin.buffer.read(65537).strip()
