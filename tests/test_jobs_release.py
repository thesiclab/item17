"""Offline release fetch and handoff tests; neither participant needs network or root."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from common import jobs_tree
from common import jobs_archive
from jobs import release_timer
from common.jobs_archive import ReleaseError

REPOSITORY = "example-org/jobs"
COMMIT = "1234567" + "a" * 33
TIP = "b" * 40
TAG = "r-1234567"
PATTERN = r"r-[0-9a-f]{7}"
ARCHIVE_NAME = "jobs-1234567.tar.gz"
PREFIX = "jobs-1234567"
API = f"https://api.github.com/repos/{REPOSITORY}"
DOWNLOAD = f"https://github.com/{REPOSITORY}/releases/download/{TAG}/"
LONG_COMPONENT = "a" * 110 + "ñ"


def _tar(entries=None, *, commit=COMMIT, prefix=PREFIX):
    if entries is None:
        entries = [(f"src/{LONG_COMPONENT}.py", b"print('ok')\n", tarfile.REGTYPE, 0o775),
                   ("empty", b"", tarfile.DIRTYPE, 0o755)]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT, pax_headers={"comment": commit}) as archive:
        root = tarfile.TarInfo(prefix)
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        archive.addfile(root)
        for name, payload, kind, mode in entries:
            member = tarfile.TarInfo(f"{prefix}/{name}")
            member.type = kind
            member.mode = mode
            member.size = len(payload)
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = "../../outside"
            archive.addfile(member, io.BytesIO(payload))
    return out.getvalue()


def _checksum(payload, name=ARCHIVE_NAME):
    return f"{hashlib.sha256(payload).hexdigest()}  {name}\n".encode("ascii")


def _ref(name, sha, kind="commit"):
    return {"ref": f"refs/{name}", "object": {"sha": sha, "type": kind}}


class FakeGate:
    class Refused(Exception):
        pass

    class HTTPStatus(Exception):
        pass

    def __init__(self):
        archive = gzip.compress(_tar())
        self.assets = {ARCHIVE_NAME + ".sha256": _checksum(archive), ARCHIVE_NAME: archive}
        self.redirects = {}
        self.downloads = []
        self.responses = {
            "/releases/latest": {"tag_name": TAG, "draft": False, "prerelease": False,
                                 "assets": [{"id": i, "name": name, "size": len(body), "state": "uploaded",
                                             "browser_download_url": DOWNLOAD + name}
                                            for i, (name, body) in enumerate(self.assets.items(), 1)]},
            f"/git/ref/tags/{TAG}": _ref(f"tags/{TAG}", COMMIT),
            "": {"full_name": REPOSITORY, "default_branch": "stable/default"},
            "/git/ref/heads/stable/default": _ref("heads/stable/default", TIP),
            f"/compare/{COMMIT}...{TIP}?per_page=1": {"status": "ahead", "merge_base_commit": {"sha": COMMIT}},
        }

    def fetch_page(self, url, *, max_bytes):
        if not url.startswith(API):
            raise AssertionError(f"unexpected metadata URL {url}")
        path = url[len(API):]
        if path not in self.responses:
            return 404, "application/json", url, b"{}"
        value = self.responses[path]
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        if len(raw) > max_bytes:
            raise ValueError("answer too large")
        return 200, "application/json", self.redirects.get(path, url), raw

    def open_url(self, url):
        if not url.startswith(DOWNLOAD):
            raise AssertionError(f"unexpected asset URL {url}")
        self.downloads.append(url)
        return io.BytesIO(self.assets[url[len(DOWNLOAD):]])


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # fixtures as the release unit writes them, whatever the login umask
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.spool = self.root / "spool"
        self.spool.mkdir(mode=0o700)
        self.destination = self.root / "staged"
        self.gate = FakeGate()

    def fetch(self, *, gateway=None):
        return release_timer.fetch(self.spool, REPOSITORY, PATTERN, gateway=gateway or self.gate)

    def snapshot(self, *, uid=None, repository=REPOSITORY, pattern=PATTERN):
        return jobs_archive.snapshot(self.spool, self.destination, os.geteuid() if uid is None else uid,
                                      repository, pattern)

    def handoff(self, archive=None, sums=None, metadata=None):
        archive = self.gate.assets[ARCHIVE_NAME] if archive is None else archive
        (self.spool / "archive").write_bytes(archive)
        (self.spool / "checksum").write_bytes(_checksum(archive) if sums is None else sums)
        if metadata is None:
            metadata = {"tag": TAG, "commit": COMMIT}
        (self.spool / "ready.json").write_bytes(metadata if isinstance(metadata, bytes) else json.dumps(metadata).encode())

    def test_annotated_tag_and_default_branch_to_verified_release(self):
        tag_oid = "c" * 40
        self.gate.responses[f"/git/ref/tags/{TAG}"] = _ref(f"tags/{TAG}", tag_oid, "tag")
        self.gate.responses[f"/git/tags/{tag_oid}"] = {"sha": tag_oid, "tag": TAG,
                                                       "object": {"type": "commit", "sha": COMMIT}}
        self.assertEqual(self.fetch(), COMMIT)
        self.assertEqual(self.gate.downloads, [DOWNLOAD + ARCHIVE_NAME + ".sha256", DOWNLOAD + ARCHIVE_NAME])
        commit, release = self.snapshot()
        self.assertEqual(commit, COMMIT)
        self.assertEqual(release, jobs_tree.verify_release(self.destination, owner_uid=os.geteuid()))
        self.assertEqual((self.destination / ".installed-run").read_text(), TAG + "\n")
        program = self.destination / "src" / (LONG_COMPONENT + ".py")
        self.assertEqual(program.read_bytes(), b"print('ok')\n")
        self.assertEqual(stat.S_IMODE(program.stat().st_mode), 0o755)
        self.assertTrue((self.destination / "empty").is_dir())
        (self.destination / "empty").rmdir()
        with self.assertRaises(jobs_tree.TreeRefused):
            jobs_tree.verify_release(self.destination, owner_uid=os.geteuid())

    def test_uses_cached_archive_only_with_a_fresh_checksum(self):
        self.assertIsNone(self.snapshot())
        self.fetch()
        self.gate.responses["/git/ref/heads/stable/default"] = _ref("heads/stable/default", COMMIT)
        del self.gate.responses[f"/compare/{COMMIT}...{TIP}?per_page=1"]
        self.gate.downloads.clear()
        self.assertEqual(self.fetch(), COMMIT)
        self.assertEqual(self.gate.downloads, [DOWNLOAD + ARCHIVE_NAME + ".sha256"])
        good = self.gate.assets[ARCHIVE_NAME]
        (self.spool / "archive").write_bytes(good[:-1] + bytes((good[-1] ^ 1,)))
        self.gate.downloads.clear()
        self.assertEqual(self.fetch(), COMMIT)
        self.assertEqual(self.gate.downloads, [DOWNLOAD + ARCHIVE_NAME + ".sha256", DOWNLOAD + ARCHIVE_NAME])
        self.assertEqual(self.snapshot()[0], COMMIT)

    def test_rejects_redirected_or_malformed_metadata_and_stale_readiness(self):
        for raw in (b"not JSON", b"[]", b"[" * 2000, b" " * ((2 << 20) + 1)):
            with self.subTest(raw=raw[:20]):
                gate = FakeGate()
                gate.responses["/releases/latest"] = raw
                self.handoff()
                with self.assertRaises(ReleaseError):
                    self.fetch(gateway=gate)
                self.assertIsNone(self.snapshot())
        self.gate.redirects["/releases/latest"] = "https://api.github.com/repos/other/jobs/releases/latest"
        with self.assertRaisesRegex(ReleaseError, "redirected"):
            self.fetch()
        self.assertFalse(self.gate.downloads)

    def test_rejects_unstable_release_wrong_ref_and_nonancestor(self):
        compare = f"/compare/{COMMIT}...{TIP}?per_page=1"
        for path, changes in [
            ("/releases/latest", {"draft": True}),
            ("/releases/latest", {"prerelease": True}),
            ("/releases/latest", {"draft": 0}),
            ("/releases/latest", {"tag_name": "r-7654321"}),
            ("/releases/latest", {"tag_name": "../r-1234567"}),
            (f"/git/ref/tags/{TAG}", {"ref": "refs/heads/other"}),
            (f"/git/ref/tags/{TAG}", {"object": {"type": "tree", "sha": COMMIT}}),
            (f"/git/ref/tags/{TAG}", {"object": {"type": "commit", "sha": TIP}}),
            ("", {"full_name": "other/jobs"}),
            ("", {"default_branch": "stable/../other"}),
            ("/git/ref/heads/stable/default", {"ref": "refs/heads/other"}),
            (compare, {"status": "diverged"}),
            (compare, {"merge_base_commit": {"sha": TIP}}),
        ]:
            with self.subTest(path=path, changes=changes):
                gate = FakeGate()
                gate.responses[path].update(changes)
                with self.assertRaises(ReleaseError):
                    self.fetch(gateway=gate)
                self.assertFalse(gate.downloads)
                self.assertIsNone(self.snapshot())

    def test_rejects_mismatched_annotated_tag_object(self):
        oid = "c" * 40
        self.gate.responses[f"/git/ref/tags/{TAG}"] = _ref(f"tags/{TAG}", oid, "tag")
        self.gate.responses[f"/git/tags/{oid}"] = {"sha": oid, "tag": f"another-{TAG}",
                                                   "object": {"sha": COMMIT, "type": "commit"}}
        with self.assertRaisesRegex(ReleaseError, "annotated"):
            self.fetch()
        self.assertFalse(self.gate.downloads)

    def test_rejects_ambiguous_or_unsafe_asset_metadata(self):
        for replacement, changes in [("duplicate", {}), ("missing", {}), ("change", {"id": 1}),
                                     ("change", {"state": "new"}), ("change", {"size": True}),
                                     ("change", {"size": jobs_archive.ARCHIVE_LIMIT + 1}),
                                     ("change", {"browser_download_url": "https://example.com/asset"})]:
            with self.subTest(replacement=replacement, changes=changes):
                gate = FakeGate()
                assets = gate.responses["/releases/latest"]["assets"]
                if replacement == "duplicate":
                    assets.append(dict(assets[1]))
                elif replacement == "missing":
                    assets.pop()
                else:
                    assets[1].update(changes)
                with self.assertRaises(ReleaseError):
                    self.fetch(gateway=gate)
                self.assertFalse(gate.downloads)

    def test_corrupt_or_truncated_download_does_not_publish_ready(self):
        original = self.gate.assets[ARCHIVE_NAME]
        for bad in (original[:-1], original + b"x", original[:-1] + bytes((original[-1] ^ 1,))):
            with self.subTest(size=len(bad)):
                self.gate.assets[ARCHIVE_NAME] = bad
                self.handoff(archive=b"stale")
                with self.assertRaises(ReleaseError):
                    self.fetch()
                self.assertIsNone(self.snapshot())

    def test_snapshot_refuses_unsafe_handoff_directory_and_files(self):
        self.handoff()
        with self.assertRaisesRegex(ReleaseError, "directory"):
            self.snapshot(uid=os.geteuid() + 1)
        self.spool.chmod(0o755)
        with self.assertRaisesRegex(ReleaseError, "directory"):
            self.snapshot()
        self.spool.chmod(0o700)
        name = self.spool / "archive"
        outside = self.root / "outside"
        outside.write_bytes(b"not read")
        for replace in (lambda: name.symlink_to(outside), lambda: os.link(outside, name),
                        lambda: os.mkfifo(name), lambda: None):
            name.unlink()
            replace()
            with self.assertRaises(ReleaseError):
                self.snapshot()
            self.assertFalse(self.destination.exists())
            name.unlink(missing_ok=True)
            name.touch()
        self.assertEqual(outside.read_bytes(), b"not read")

    def test_snapshot_rejects_bad_commit_policy_checksum_and_limits(self):
        good = self.gate.assets[ARCHIVE_NAME]
        for params in ({"metadata": b"{"}, {"metadata": {"tag": TAG, "commit": TIP}},
                       {"metadata": {"tag": TAG, "commit": COMMIT, "path": "elsewhere"}},
                       {"sums": _checksum(good, "other.tar.gz")}, {"sums": _checksum(good) + b"other\n"},
                       {"sums": _checksum(good + b"x")}, {"sums": b"x" * 513}):
            with self.subTest(params=params):
                self.handoff(**params)
                with self.assertRaises(ReleaseError):
                    self.snapshot()
                self.assertFalse(self.destination.exists())
        self.handoff()
        with self.assertRaises(ReleaseError):
            self.snapshot(pattern=r"release-[0-9a-f]{7}")
        with self.assertRaises(ReleaseError):
            self.snapshot(repository="example-org/another")
        with patch.object(jobs_archive, "_FILES", (("checksum", 512), ("archive", len(good) - 1))):
            with self.assertRaises(ReleaseError):
                self.snapshot()

    def test_snapshot_rejects_tar_with_traversal_links_special_or_duplicate_entries(self):
        def file(name, kind=tarfile.REGTYPE, mode=0o644):
            return name, b"x" if kind == tarfile.REGTYPE else b"", kind, mode

        for entries in [[file("../outside")], [file("/outside")], [file(".git/config")], [file("SHA256SUMS")],
                        [file("a", tarfile.SYMTYPE)], [file("a", tarfile.LNKTYPE)],
                        [file("a", tarfile.FIFOTYPE)], [file("a", mode=0o4755)],
                        [file("x"), file("x")], [file("a"), file("a/b")], [file("a/b"), file("a")],
                        [file("/".join(["a"] * (jobs_tree.MAX_DEPTH + 2)))], []]:
            with self.subTest(entries=entries):
                self.handoff(gzip.compress(_tar(entries)))
                with self.assertRaises(ReleaseError):
                    self.snapshot()
                self.assertFalse(self.destination.exists())
                self.assertFalse((self.root / "outside").exists())

    def test_rejects_archive_commit_prefix_corruption_and_decompression_overrun(self):
        good_tar = _tar()
        archive = gzip.compress(good_tar)
        for bad in (gzip.compress(_tar(commit=TIP)), gzip.compress(_tar(prefix="other")),
                    archive[:-3], gzip.compress(good_tar[:512]), gzip.compress(good_tar + b"x" * 512)):
            with self.subTest(length=len(bad)):
                self.handoff(bad)
                with self.assertRaises(ReleaseError):
                    self.snapshot()
                self.assertFalse(self.destination.exists())
        self.handoff(archive)
        with patch.object(jobs_archive, "TAR_LIMIT", len(good_tar) - 512):
            with self.assertRaisesRegex(ReleaseError, "expanded archive exceeds limit"):
                self.snapshot()
        with patch.object(jobs_tree, "MAX_BLOB", 3):
            with self.assertRaisesRegex(ReleaseError, "file contents exceed limit"):
                self.snapshot()
        self.assertFalse(self.destination.exists())

    def test_accepts_the_git_archive_producer(self):
        repo = self.root / "repo"
        repo.mkdir()
        env = {"PATH": os.defpath, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

        def git(*args):
            return subprocess.run(("git", "-c", "user.name=Example", "-c", "user.email=operator@example.com",
                                   "-c", "core.hooksPath=/dev/null", *args), cwd=repo, env=env, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5).stdout

        git("init", "--quiet")
        (repo / LONG_COMPONENT).mkdir()
        (repo / LONG_COMPONENT / "job.py").write_text("pass\n", encoding="utf-8")
        git("add", ".")
        git("commit", "--quiet", "-m", "Add job")
        commit = git("rev-parse", "HEAD").decode("ascii").strip()
        archive = git("archive", "--format=tar.gz", "--prefix=jobs/", commit)
        name = f"jobs-{commit[:7]}.tar.gz"
        self.handoff(archive, _checksum(archive, name), {"tag": f"r-{commit[:7]}", "commit": commit})
        got, release = self.snapshot()
        self.assertEqual(got, commit)
        self.assertEqual(release, jobs_tree.verify_release(self.destination, owner_uid=os.geteuid()))
        self.assertEqual((self.destination / LONG_COMPONENT / "job.py").read_bytes(), b"pass\n")
