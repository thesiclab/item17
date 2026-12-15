"""Offline framework tar verification against local Git objects and a deployed tree."""

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from common import approve_canon as canon, config
from jobs.script_review import fwtar as fw

ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "Test",
       "GIT_COMMITTER_EMAIL": "test@example.com"}
BASE_FILES = {"README.md": b"readme\n", "docs/detail.md": b"before\n", "bin/example": b"#!/bin/sh\nexit 0\n",
              "adapt/scripts.py": b"# approval path\n"}


def git(repo, *args):
    return subprocess.run(["/usr/bin/git", "-C", repo, *args], env=ENV, check=True, capture_output=True,
                          timeout=10).stdout


class Repo:
    def __init__(self, root):
        self.root = Path(root)
        self.work = self.root / "source"
        self.work.mkdir(parents=True)
        git(self.work, "init", "-qb", "main")
        for p, b in BASE_FILES.items():
            self.write(p, b, 0o755 if p == "bin/example" else 0o644)
        self.base = self.commit("base")

    def write(self, path, data, mode=0o644):
        p = self.work / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)

    def commit(self, msg):
        git(self.work, "add", "-Af")
        git(self.work, "commit", "-qm", msg)
        return git(self.work, "rev-parse", "HEAD").decode().strip()

    def bundle(self, name="full.bundle", refs="main"):
        p = self.root / name
        git(self.work, "bundle", "create", p, refs)
        return p

    def installed(self, path=None):
        folder = self.root / "installed" if path is None else Path(path)
        folder.mkdir()
        for name, data in BASE_FILES.items():
            p = folder / name
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(data)
            p.chmod(0o755 if name == "bin/example" else 0o644)
        (folder / ".installed-commit").write_text(self.base + "\n")
        return folder


class FrameworkTar(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))   # the checks refuse group-writable trees
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = Repo(self.root)
        self.installed = self.repo.installed()
        self.mirror = self.root / "mirror.git"

    def assert_refused(self, reason, func, *args):
        with self.assertRaises(fw.FwTarError) as ctx:
            func(*args)
        self.assertEqual(ctx.exception.reason, reason)

    def build(self, *, target=None, bundle=None, mirror=None, site=None):
        if target is None:
            self.repo.write("docs/detail.md", b"after\n")
            target = self.repo.commit("target")
        return fw.build(mirror or self.mirror, bundle or self.repo.bundle(), self.repo.base, target,
                        self.installed, site=site)

    def test_deterministic_tar_and_full_diff(self):
        self.repo.write("docs/detail.md", b"after\n")
        self.repo.write("bin/example", BASE_FILES["bin/example"], 0o644)
        target = self.repo.commit("target")
        b = self.repo.bundle()
        a = self.build(target=target, bundle=b)
        other = self.build(target=target, bundle=b, mirror=self.root / "second.git")
        self.assertEqual(a.tar, other.tar)
        self.assertEqual(a.files, fw.tar_manifest(a.tar))
        self.assertEqual(a.changed, ["bin/example", "docs/detail.md"])
        self.assertIn(b"old mode 100755\nnew mode 100644\n", a.diff)
        self.assertIn(b"+after\n", a.diff)
        self.assertEqual(a.diff_sha256, hashlib.sha256(a.diff).hexdigest())
        self.assertEqual(a.tar_sha256, hashlib.sha256(a.tar).hexdigest())
        manifest = [[k, hashlib.sha256(v).hexdigest()] for k, v in sorted(BASE_FILES.items())]
        self.assertEqual(a.base_sha256, hashlib.sha256(canon.canonical(manifest)).hexdigest())
        with tarfile.open(fileobj=io.BytesIO(a.tar)) as tf:
            entries = tf.getmembers()
        self.assertEqual(a.tar[257:265], b"ustar\0" + b"00")
        self.assertTrue(all((x.type, x.uid, x.gid, x.mtime, x.mode) == (tarfile.REGTYPE, 0, 0, 0, 0o644) for x in entries))

    def test_accepts_incremental_only_after_seeding_mirror(self):
        git(self.repo.work, "branch", "seed", self.repo.base)
        self.repo.write("docs/detail.md", b"after\n")
        target = self.repo.commit("target")
        inc = self.repo.bundle("incremental.bundle", self.repo.base + "..main")
        with self.assertRaises(fw.FwTarError) as ctx:
            self.build(target=target, bundle=inc)
        self.assertEqual(ctx.exception.reason, "not_eligible")
        fw.import_bundle(self.mirror, self.repo.bundle("seed.bundle", "seed"), self.repo.base)
        self.assertEqual(self.build(target=target, bundle=inc).target, target)

    def test_never_calls_hooks(self):
        fw.init_mirror(self.mirror)
        marker = self.root / "hook-ran"
        hook = self.mirror / "hooks" / "reference-transaction"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)
        self.build()
        self.assertFalse(marker.exists())

    def test_attributes_cannot_hide_content(self):
        self.repo.write(".gitattributes", b"*.md -diff\n")
        a = self.build()
        self.assertIn(b"+after\n", a.diff)
        self.assertIn(b"+*.md -diff\n", a.diff)

    def test_public_approval_paths_are_protected(self):
        hits = fw.approval_path_hits([
            "adapt/approve_gate.py", "common/door.py", "common/tiers.py", "templates/run/units/x.service",
            "templates/install/units/@PREFIX@-approve-web.socket", "templates/install/sysusers/@PREFIX@-fw.conf",
            "templates/install/units/@PREFIX@-gate.service", "docs/approve.md", "install/jobs/gw-probe.toml.in"])
        self.assertEqual(hits, ["adapt/approve_gate.py", "common/door.py", "common/tiers.py",
                                "templates/install/units/@PREFIX@-approve-web.socket", "templates/run/units/x.service"])

    def test_refuses_approval_code_before_review(self):
        self.repo.write("adapt/scripts.py", b"# different\n")
        with self.assertRaises(fw.FwTarError) as ctx:
            self.build()
        self.assertEqual(ctx.exception.reason, "approval_path")
        self.assertIn("adapt/scripts.py", ctx.exception.detail)

    def test_refuses_changed_binary_or_link(self):
        self.repo.write("docs/detail.md", b"\x00hidden code\n")
        target = self.repo.commit("binary")
        with self.assertRaises(fw.FwTarError) as ctx:
            self.build(target=target, bundle=self.repo.bundle("binary.bundle"))
        self.assertEqual(ctx.exception.reason, "not_eligible")
        (self.repo.work / "linked").symlink_to("README.md")
        target = self.repo.commit("link")
        with self.assertRaises(fw.FwTarError) as ctx:
            self.build(target=target, bundle=self.repo.bundle("link.bundle"))
        self.assertEqual(ctx.exception.reason, "not_eligible")

    def test_rejects_installed_content_mode_and_unexpected_files(self):
        paths = [("docs/detail.md", b"drift", 0o644), ("bin/example", BASE_FILES["bin/example"], 0o644),
                 ("extra", b"hidden\n", 0o644)]
        self.repo.write("docs/detail.md", b"after\n")
        target = self.repo.commit("target")
        bundle = self.repo.bundle()
        for rel, body, mode in paths:
            with self.subTest(rel=rel):
                path = self.installed / rel
                path.write_bytes(body)
                path.chmod(mode)
                with self.assertRaises(fw.FwTarError) as ctx:
                    self.build(target=target, bundle=bundle)
                self.assertEqual(ctx.exception.reason, "fw_base_moved")
                if rel in BASE_FILES:
                    path.write_bytes(BASE_FILES[rel])
                    path.chmod(0o755 if rel == "bin/example" else 0o644)
                else:
                    path.unlink()
        cache = self.installed / "__pycache__"
        cache.mkdir()
        (cache / "ignored.pyc").write_bytes(b"ignored")
        self.assertIn(["docs/detail.md", hashlib.sha256(b"after\n").hexdigest()],
                      self.build(target=target, bundle=bundle).files)

    def test_site_overlay_matches_expected_deployment_bytes(self):
        site = config.site()
        overlays = fw._site_files(site)
        for name, value in overlays.items():
            p = self.installed / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(value)
            p.chmod(0o644)
        self.repo.write("docs/detail.md", b"after\n")
        target = self.repo.commit("target")
        bundle = self.repo.bundle()
        out = self.build(site=site, target=target, bundle=bundle)
        self.assertEqual(out.base_sha256, fw.manifest_sha256(fw.installed_manifest(self.installed, self.repo.base, site=site)))
        self.assertEqual({k: dict(out.files)[k] for k in overlays},
                         {k: hashlib.sha256(v).hexdigest() for k, v in overlays.items()})
        (self.installed / "SITE").write_text("/etc/another/site.toml\n")
        with self.assertRaises(fw.FwTarError) as ctx:
            self.build(site=site, target=target, bundle=bundle)
        self.assertEqual(ctx.exception.reason, "fw_base_moved")

    def test_bundle_header_and_file_state_are_checked(self):
        oid = self.repo.base
        valid = f"# v3 git bundle\n@object-format=sha1\n{oid} refs/heads/main\n\nPACK".encode()
        self.assertEqual(fw.parse_bundle_header(valid), ([], [(oid, "refs/heads/main")]))
        for raw in (valid.replace(b"sha1", b"sha256"), valid.replace(b"refs/heads/main", b"refs/heads/../x"),
                    valid.replace(b"PACK", b"NOPE")):
            self.assert_refused("bad_shape", fw.parse_bundle_header, raw)
        blob = self.repo.bundle()
        for name, make in (("link", os.symlink), ("hard", os.link)):
            p = self.root / name
            make(blob, p)
            self.assert_refused("bad_shape", fw.import_bundle, self.mirror, p, oid)
            p.unlink()

    def test_size_cap_precedes_blob_read(self):
        fw.init_mirror(self.mirror)
        fw.import_bundle(self.mirror, self.repo.bundle(), self.repo.base)
        rows = fw.tree_entries(self.mirror, self.repo.base)
        with patch.object(fw, "TAR_MAX", 40), patch.object(fw, "_git", wraps=fw._git) as operations:
            self.assert_refused("too_big", fw.read_blobs, self.mirror, [r[2] for r in rows])
        self.assertEqual([call.args[1:3] for call in operations.mock_calls], [("cat-file", "--batch-check")])

    def test_tar_manifest_rejects_hidden_and_noncanonical_members(self):
        def make(members, fmt=tarfile.USTAR_FORMAT):
            dest = io.BytesIO()
            with tarfile.open(fileobj=dest, mode="w", format=fmt) as tar:
                for name, typ in members:
                    h = tarfile.TarInfo(name)
                    h.type = typ
                    tar.addfile(h, io.BytesIO())
            return dest.getvalue()

        for rows in ([('x', tarfile.SYMTYPE)], [('x', tarfile.REGTYPE), ('x/y', tarfile.REGTYPE)],
                     [('z', tarfile.REGTYPE), ('a', tarfile.REGTYPE)], [('../a', tarfile.REGTYPE)]):
            self.assert_refused("digest", fw.tar_manifest, make(rows))
        self.assert_refused("digest", fw.tar_manifest, make([("a" * 101, tarfile.REGTYPE)], tarfile.PAX_FORMAT))
