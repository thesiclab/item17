"""Offline exercise of the Docker CLI Bundle, both digest pins, archive safety and undo."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

from cli import ops
from common import config, paths
from install import docker_provision as provision, operator_docker as docker
from tests.helpers import ROOT, TmpDir
from tests.test_operator_docker import EGRESS, SITE, UID, write_at


class DockerInstall(unittest.TestCase):
    def setUp(self):
        temp = TmpDir()
        self.parent = Path(temp.__enter__())
        self.addCleanup(temp.__exit__, None, None, None)
        self.root = self.parent / "root"
        self.root.mkdir()
        self.archive_dir = self.parent / "archives"
        self.archive_dir.mkdir()
        text = (SITE + EGRESS).replace("127.0.0.8:8080", "127.0.0.1:8080")
        self.s = config.loads(text)
        self.sitefile = write_at(self.root, f"{self.s.etc}/site.toml", text)
        self.n = paths.table(self.s)
        write_at(self.root, "/etc/passwd", f"operator:x:{UID}:{UID}::/srv/operator:/bin/sh\n")
        write_at(self.root, "/etc/subuid", "operator:165536:65536\n")
        write_at(self.root, "/etc/subgid", "operator:165536:65536\n")
        write_at(self.root, f"/etc/systemd/system/{self.n['EGRESS_LOADER']}", "[Unit]\n")
        (self.root / "usr/local/lib").mkdir(parents=True)
        (self.root / "var/lib").mkdir(parents=True)
        self.env = dict(os.environ, SIM_DOCKER_ARCHIVES=str(self.archive_dir), SIM_PY=sys.executable,
                        SIM_NOW="20000101T000000")
        self.static = self.archive(0)
        self.extras = self.archive(1)

    def path(self, key):
        return self.root / self.n[key].lstrip("/")

    def archive(self, side, *, malformed=None):
        name, top = provision.ARCHIVES[side]
        dest = self.archive_dir / name
        static = ("docker", "dockerd", "containerd", "containerd-shim-runc-v2", "runc", "docker-init", "docker-proxy")
        extras = ("dockerd-rootless.sh", "rootlesskit")
        with tarfile.open(dest, "w:gz") as bundle:
            for program in (static, extras)[side]:
                info = tarfile.TarInfo(f"{top}/{program}")
                body = b"#!/bin/sh\nexit 9\n"  # simulations must not execute archive binaries
                info.mode, info.size = 0o755, len(body)
                bundle.addfile(info, io.BytesIO(body))
            if malformed is not None:
                kind, name = malformed
                info = tarfile.TarInfo(f"{top}/{name}")
                info.type = kind
                info.linkname = "/etc/passwd"
                bundle.addfile(info)
        return hashlib.sha256(dest.read_bytes()).hexdigest()

    def cli(self, static=None, extras=None):
        return subprocess.run([sys.executable, str(Path(ROOT, "cli/main.py")), "docker-install",
                               "--site", str(self.sitefile), "--out", str(self.parent / "out"),
                               "--simulate", "--root", str(self.root), "--static", static or self.static,
                               "--extras", extras or self.extras], env=self.env, text=True, capture_output=True,
                              timeout=10)

    def bundle(self, static=None, extras=None):
        return Path(ops.build_docker_install(self.s, UID, static or self.static, extras or self.extras)
                    .write(str(self.parent / "out")))

    def simulate(self, script, *args, input_=None):
        return subprocess.run(["bash", str(script), *args],
                              env=dict(self.env, ROOT=str(self.root), SIMULATE="1"),
                              text=True, input=input_, capture_output=True, timeout=10)

    def test_plan_confirm_apply_then_undo_without_removing_data(self):
        b = self.bundle()
        no = self.simulate(b / "run.sh", input_="n\n")
        self.assertEqual(no.returncode, 0, no.stdout + no.stderr)
        self.assertIn("Stopped. Nothing was changed.", no.stdout)
        self.assertFalse(self.path("DOCKER_LIB").exists())
        self.assertFalse(list(self.root.glob("usr/local/lib/*-fw-install/undo-*.sh")))
        run = self.cli()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertLess(run.stdout.index("undo script first"), run.stdout.index("4/5 apply"))
        self.assertLess(run.stdout.index("operator_egress.py load"), run.stdout.index("enable --now"))
        self.assertIn("0 verify failure(s)", run.stdout)
        self.assertTrue(os.access(self.path("DOCKER_LIB") / "bin/docker", os.X_OK))
        daemon = json.loads((self.path("DOCKER_ETC") / "daemon.json").read_text())
        self.assertEqual(daemon, {"bip": docker.BRIDGE_CIDR, "userland-proxy": False,
                                  "data-root": self.n["DOCKER_DATA"]})
        self.assertTrue(self.path("DOCKER_UNIT_FILE").is_file())
        (self.path("DOCKER_DATA") / "keep").write_text("container data")
        undo, = self.root.glob("usr/local/lib/*-fw-install/undo-*.sh")
        r = self.simulate(undo, "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("operator_egress.py load", r.stdout)
        for key in ("DOCKER_LIB", "DOCKER_ETC", "DOCKER_UNIT_FILE", "DOCKER_SLICE_FILE"):
            self.assertFalse(self.path(key).exists())
        self.assertEqual((self.path("DOCKER_DATA") / "keep").read_text(), "container data")

    def test_undo_refuses_a_drifted_distribution_before_touching_services_or_files(self):
        run = self.cli()
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        extra = self.path("DOCKER_LIB") / "bin/local-tool"
        extra.write_text("locally installed\n")
        undo, = self.root.glob("usr/local/lib/*-fw-install/undo-*.sh")
        r = self.simulate(undo, "--yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Docker distribution changed; refusing undo", r.stderr)
        self.assertNotIn("systemctl disable", r.stdout)
        self.assertTrue(self.path("DOCKER_UNIT_FILE").is_file())
        self.assertEqual(extra.read_text(), "locally installed\n")

    def test_each_digest_checked_before_install_even_in_simulation(self):
        for arg in ("static", "extras"):
            with self.subTest(arg=arg):
                r = self.cli(**{arg: "0" * 64})
                self.assertNotEqual(r.returncode, 0)
                index = int(arg == "extras")
                self.assertIn(f"SHA-256 mismatch: {provision.ARCHIVES[index][0]}", r.stderr)
                self.assertFalse(self.path("DOCKER_LIB").exists())
                self.assertFalse(self.path("DOCKER_UNIT_FILE").exists())
                undo, = self.root.glob("usr/local/lib/*-fw-install/undo-*.sh")
                undo.unlink()

    def test_refuses_site_switch_malformed_pins_and_dirty_install_targets(self):
        with self.assertRaisesRegex(ops.OpError, "docker = true"):
            ops.build_docker_install(config.loads(SITE), UID, self.static, self.extras)
        for arg in ("static", "extras"):
            with self.subTest(arg=arg):
                r = self.cli(**{arg: "not-a-digest"})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("independently verified SHA-256", r.stderr)
        self.path("DOCKER_LIB").symlink_to(self.archive_dir)
        r = self.cli()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to replace", r.stderr)
        self.assertEqual(len(list(self.archive_dir.iterdir())), 2)

    def test_refuses_missing_mapping_and_installed_site_drift(self):
        sg = self.root / "etc/subgid"
        sg.write_text("operator:165536:10\n")
        r = self.cli()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("65536 contiguous subordinate GIDs", r.stderr)
        sg.write_text("operator:165536:65536\n")
        b = self.bundle()
        text = self.sitefile.read_text()
        for changed in (text.replace(":8080", ":8081"), text + 'dns_address = "127.0.0.54"\n'):
            with self.subTest(changed=changed):
                self.sitefile.write_text(changed)
                r = self.simulate(b / "run.sh", "--yes")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("installed site settings differ", r.stderr)
                self.assertFalse(self.path("DOCKER_UNIT_FILE").exists())

    def test_apply_failure_rolls_back_an_unsafe_but_matching_archive(self):
        for entry in ((tarfile.REGTYPE, "../hostfile"), (tarfile.SYMTYPE, "unexpected-link"),
                      (tarfile.LNKTYPE, "link"), (tarfile.REGTYPE, "rootlesskit")):
            with self.subTest(entry=entry):
                r = self.cli(extras=self.archive(1, malformed=entry))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("running the recorded undo", r.stdout)
                self.assertFalse(self.path("DOCKER_LIB").exists())
                self.assertFalse(self.path("DOCKER_ETC").exists())
                undo, = self.root.glob("usr/local/lib/*-fw-install/undo-*.sh")
                undo.unlink()
