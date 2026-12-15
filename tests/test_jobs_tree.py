import errno
import hashlib
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from common import jobs_tree as jt


class Batch:
    """Build wire-format fixtures without Git, including objects Git itself would refuse."""

    def __init__(self):
        self.records = {}

    def put(self, kind, data):
        oid = hashlib.sha1(f"{kind} {len(data)}\0".encode() + data).hexdigest()
        self.records[oid] = f"{oid} {kind} {len(data)}\n".encode() + data + b"\n"
        return oid

    def tree(self, *entries):
        return self.put("tree", b"".join(mode + b" " + name + b"\0" + bytes.fromhex(oid)
                                         for mode, name, oid in entries))

    def commit(self, tree, *parents, message="subject"):
        headers = [f"tree {tree}", *(f"parent {parent}" for parent in parents)]
        headers.extend(("author Test <test@example.com> 1 +0000", "committer Test <test@example.com> 1 +0000"))
        return self.put("commit", ("\n".join(headers) + f"\n\n{message}\n").encode())

    def encode(self, *omit):
        return b"".join(record for oid, record in self.records.items() if oid not in omit)


class JobsTreeTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o022))     # fixtures as root writes them, whatever the login umask
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.queue = self.root / "intake.objects"
        self.dest = self.root / "release"
        self.uid = os.geteuid()
        self.gid = os.getegid()

    def load(self, data, **limits):
        self.queue.write_bytes(data)
        return jt.load_objects(self.queue, **limits)

    def refused(self, reason, func, *args, **kwargs):
        with self.assertRaises(jt.TreeRefused) as caught:
            func(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason, caught.exception.detail)
        return caught.exception.detail

    def simple(self):
        batch = Batch()
        blob = batch.put("blob", b"one\n")
        tree = batch.tree((b"100644", b"script.py", blob))
        return batch, tree, blob

    def build(self, batch, commit, installed=None, **kwargs):
        return jt.build_tree(self.load(batch.encode()), commit, installed, self.dest, run_id="test-run", **kwargs)

    def refused_build(self, reason, batch, commit, installed=None, **kwargs):
        detail = self.refused(reason, self.build, batch, commit, installed, **kwargs)
        self.assertFalse(os.path.lexists(self.dest))
        return detail

    def verify(self, **kwargs):
        return jt.verify_release(self.dest, owner_uid=self.uid, **kwargs)

    def test_valid_tree_and_literal_digest(self):
        batch = Batch()
        files = {
            "README.md": (b"# jobs\n", False),
            "lib/paths.py": (b'def jobs_dir():\n    return "/x"\n', False),
            "lib/util/__init__.py": (b"", False),
            "lib/util/deep/k.txt": (b"k\n", False),
            "screen/server.py": (b'print("server")\n', False),
            "screen/run.sh": (b"#!/bin/sh\necho run\n", True),
        }

        def tree(paths):
            children = {}
            entries = []
            for name, (data, executable) in paths.items():
                first, sep, rest = name.partition("/")
                if sep:
                    children.setdefault(first, {})[rest] = data, executable
                else:
                    entries.append((b"100755" if executable else b"100644", first.encode(), batch.put("blob", data)))
            entries.extend((b"40000", name.encode(), tree(child)) for name, child in children.items())
            return batch.tree(*entries)

        tip_tree = tree(files)
        base = batch.commit(tip_tree, message="installed")
        middle = batch.commit(tip_tree, base)
        tip = batch.commit(tip_tree, middle)
        result = self.build(batch, tip, base)
        self.assertEqual(result.commit, tip)
        self.assertEqual(result.parents_walked, 2)
        self.assertEqual(result.tree_sha256, "8a2471f92f8f3d6dd8933b904d94ba2c54785ca178e55a2903b4343390e9eb44")
        self.assertEqual(set(result.files), set(files))
        for path, (data, executable) in files.items():
            output = self.dest / path
            mode, sha, size = result.files[path]
            self.assertEqual(output.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755 if executable else 0o644)
            self.assertEqual((mode, sha, size), ("100755" if executable else "100644",
                                                   hashlib.sha256(data).hexdigest(), len(data)))
        self.assertEqual((self.dest / ".installed-run").read_text(), "test-run\n")
        sums = "".join(f"{result.files[path][1]}  {path}\n" for path in sorted(files))
        self.assertEqual((self.dest / "SHA256SUMS").read_text(), sums)
        checked = self.verify()
        self.assertEqual((checked.commit, checked.files, checked.tree_sha256), (tip, result.files, result.tree_sha256))
        self.assertEqual(jt.read_installed_commit(self.dest), tip)

    def test_verify_uses_relative_descriptors_for_maximum_depth_and_name(self):
        batch = Batch()
        name = ("é" * 127 + "a").encode()
        tree = batch.tree((b"100644", name, batch.put("blob", b"value")))
        for _ in range(jt.MAX_DEPTH):
            tree = batch.tree((b"40000", name, tree))
        result = self.build(batch, batch.commit(tree))
        path = "/".join([name.decode()] * (jt.MAX_DEPTH + 1))
        self.assertEqual(set(self.verify().files), {path})
        self.assertEqual(self.verify().tree_sha256, result.tree_sha256)

    def test_first_release_needs_no_repository_specific_file(self):
        batch, tree, _ = self.simple()
        tip = batch.commit(tree, "1" * 40)
        self.assertEqual(self.build(batch, tip).parents_walked, 0)
        self.assertEqual(self.verify().commit, tip)

    def test_git_batch_wire_compatibility(self):
        repo = self.root / "repo"
        repo.mkdir()
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(self.root),
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

        def git(*args, data=None):
            cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test",
                   "-c", "user.email=test@example.com", "-C", str(repo), *args]
            return subprocess.run(cmd, input=data, env=env, capture_output=True, check=True).stdout

        git("init", "-q", "--object-format=sha1")
        (repo / "job.py").write_bytes(b"old\n")
        git("add", "job.py")
        git("commit", "-qm", "before")
        installed = git("rev-parse", "HEAD").strip()
        (repo / "job.py").write_bytes(b"new\x00bytes\n")
        git("commit", "-qam", "after")
        names = git("rev-parse", "HEAD", "HEAD^{tree}", "HEAD:job.py")
        tip = names.splitlines()[0].decode("ascii")
        objects = self.load(git("cat-file", "--batch", data=installed + b"\n" + names))
        jt.build_tree(objects, tip, installed.decode("ascii"), self.dest, run_id="git-batch")
        self.assertEqual((self.dest / "job.py").read_bytes(), b"new\x00bytes\n")
        self.assertEqual(self.verify().commit, tip)

    def test_private_group_and_mode(self):
        batch = Batch()
        blob = batch.put("blob", b"data")
        nested = batch.tree((b"100644", b"data", blob), (b"100755", b"run", blob))
        root = batch.tree((b"40000", b"lib", nested))
        release = self.build(batch, batch.commit(root), private=True, group=self.gid)
        expected = {"": 0o750, "lib": 0o750, "lib/data": 0o640, "lib/run": 0o750,
                    **dict.fromkeys(jt.META_NAMES, 0o640)}
        for path, mode in expected.items():
            st = (self.dest / path).stat()
            self.assertEqual((stat.S_IMODE(st.st_mode), st.st_gid), (mode, self.gid))
        self.assertEqual(self.verify(private=True, group=self.gid).tree_sha256, release.tree_sha256)
        self.refused("release_bad", self.verify, private=True, group=self.gid + 1)
        self.refused("release_bad", self.verify)

    def test_output_uses_blob_bytes_and_digest_is_commit_independent(self):
        batch = Batch()
        body = b"id: $Format:%H$\nthree\x00bytes\n"
        tree = batch.tree((b"100644", b".gitattributes", batch.put("blob", b"*.txt export-subst filter=other\n")),
                          (b"100644", b"value.txt", batch.put("blob", body)))
        first = batch.commit(tree)
        initial = self.build(batch, first)
        self.assertEqual((self.dest / "value.txt").read_bytes(), body)
        self.dest = self.root / "next"
        second = batch.commit(tree, first)
        self.assertEqual(self.build(batch, second, first).tree_sha256, initial.tree_sha256)

    def test_bad_batch_framing_and_hashes(self):
        batch, tree, blob = self.simple()
        tip = batch.commit(tree)
        good = batch.encode()
        bad = (b"", good + b"\n", good[:-1], good[:-1] + b"x", good + batch.records[tip],
               good.replace(b"one\n", b"ONE\n"), good.replace(blob.encode(), b"0" * 40, 1),
               good.replace(b"blob 4\n", b"tag 4\n"), good.replace(b"blob 4\n", b"blob 04\n"),
               good.replace(b"blob 4\n", b"blob 5\n"), b"a" * 200 + b"\n",
               good + b"0" * 40 + b" missing\n")
        for data in bad:
            with self.subTest(data=data[:60]):
                self.refused("objects_bad", self.load, data)

    def test_batch_file_and_object_limits(self):
        batch, tree, _ = self.simple()
        batch.commit(tree)
        data = batch.encode()
        self.assertEqual(len(self.load(data, max_bytes=len(data), max_objects=3)), 3)
        self.refused("too_big", self.load, data, max_bytes=len(data) - 1)
        self.refused("too_big", self.load, data, max_objects=2)
        alias = self.root / "alias"
        alias.symlink_to(self.queue)
        self.refused("file_unsafe", jt.load_objects, alias)
        self.refused("file_unsafe", jt.load_objects, self.root / "missing")
        alias.unlink()
        os.link(self.queue, alias)
        self.refused("file_unsafe", jt.load_objects, self.queue)
        self.refused("file_unsafe", jt.load_objects, self.root)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        self.refused("file_unsafe", jt.load_objects, fifo)

    def test_merge_ancestry_with_missing_side_branch_and_shared_ancestor(self):
        batch, tree, _ = self.simple()
        installed = batch.commit(tree, message="installed")
        child = batch.commit(tree, installed)
        left = batch.commit(tree, child, message="left")
        right = batch.commit(tree, child, message="right")
        merge = batch.commit(tree, "a" * 40, left, right)
        self.assertEqual(self.build(batch, merge, installed).parents_walked, 4)

    def test_installed_commit_need_not_be_in_batch(self):
        batch, tree, _ = self.simple()
        installed = "b" * 40
        tip = batch.commit(tree, installed)
        self.assertEqual(self.build(batch, tip, installed).parents_walked, 1)

    def test_ancestry_refusals(self):
        batch, tree, _ = self.simple()
        installed = batch.commit(tree)
        self.refused_build("nothing_new", batch, installed, installed)
        tip = batch.commit(tree, "1" * 40)
        self.refused_build("not_descendant", batch, tip, installed)
        self.refused_build("objects_extra", batch, tip)
        merge = batch.commit(tree, installed, tip)
        self.refused_build("objects_extra", batch, merge, installed)

    def test_ancestry_limit(self):
        batch, tree, _ = self.simple()
        base = batch.commit(tree)
        tip = base
        for _ in range(5):
            tip = batch.commit(tree, tip)
        with mock.patch.object(jt, "MAX_COMMITS", 4):
            self.refused_build("too_far", batch, tip, base)
        with mock.patch.object(jt, "MAX_COMMITS", 5):
            self.assertEqual(self.build(batch, tip, base).parents_walked, 5)

    def test_wrong_object_types_in_graph(self):
        batch, tree, blob = self.simple()
        installed = batch.commit(tree)
        self.refused_build("objects_bad", batch, tree)
        self.refused_build("objects_bad", batch, "f" * 40)
        self.refused_build("objects_bad", batch, installed.upper())
        self.refused_build("objects_bad", batch, installed, "x" * 40)
        tip = batch.commit(tree, installed, blob)
        self.refused_build("objects_bad", batch, tip, installed)
        tip = batch.commit(tree, blob)
        self.refused_build("objects_bad", batch, tip, blob)

    def test_malformed_commit_headers(self):
        for variant in ("missing", "short", "uppercase", "extra field", "duplicate tree", "short parent",
                        "late parent", "late tree"):
            with self.subTest(variant=variant):
                batch, tree, _ = self.simple()
                installed = batch.commit(tree)
                t = f"tree {tree}\n"
                p = f"parent {installed}\n"
                author = "author Test <test@example.com> 1 +0000\n"
                headers = {"missing": p, "short": f"tree {tree[:-1]}\n", "uppercase": t.upper(),
                           "extra field": t.rstrip() + " other\n", "duplicate tree": t + t + p,
                           "short parent": t + p[:-4] + "\n", "late parent": t + author + p,
                           "late tree": t + p + author + t}[variant]
                tip = batch.put("commit", (headers + author + "\nmessage\n").encode())
                self.refused_build("objects_bad", batch, tip, installed)

    def test_message_lines_are_not_parent_headers(self):
        batch, tree, _ = self.simple()
        tip = batch.commit(tree, message="parent not-a-parent\ntree not-a-tree")
        self.assertEqual(self.build(batch, tip).commit, tip)

    def test_unreachable_tree_or_blob(self):
        for kind, data in (("tree", b""), ("blob", b"unused")):
            with self.subTest(kind=kind):
                batch, tree, _ = self.simple()
                batch.put(kind, data)
                self.refused_build("objects_extra", batch, batch.commit(tree))

    def test_bad_git_entry_modes(self):
        for mode in (b"120000", b"160000", b"100664", b"040000"):
            with self.subTest(mode=mode):
                batch = Batch()
                tree = batch.tree((mode, b"value", batch.put("blob", b"abc")))
                self.refused_build("bad_mode", batch, batch.commit(tree))

    def test_bad_and_duplicate_git_entry_names(self):
        names = (b".", b"..", b".git", b"a/b", b"", b"a\nb", b"bad\x7f", b"x" * 256,
                 b"caf\xe9", *(name.encode() for name in jt.META_NAMES))
        for name in names:
            with self.subTest(name=name):
                batch = Batch()
                tree = batch.tree((b"100644", name, batch.put("blob", b"value")))
                self.refused_build("bad_name", batch, batch.commit(tree))
        batch = Batch()
        blob = batch.put("blob", b"value")
        tree = batch.tree((b"100644", b"dup", blob), (b"100644", b"dup", blob))
        self.refused_build("bad_name", batch, batch.commit(tree))

    def test_tree_truncation_missing_references_and_wrong_types(self):
        for mode, target in ((b"40000", "blob"), (b"100644", "tree"), (b"100755", "missing"),
                             (b"40000", "missing"), (b"100644", "truncated"), (b"100644", "no nul")):
            with self.subTest(mode=mode, target=target):
                batch, tree, blob = self.simple()
                oid = {"tree": tree, "blob": blob}.get(target, "f" * 40)
                if target == "truncated":
                    root = batch.put("tree", mode + b" x\0" + b"\xff" * 19)
                elif target == "no nul":
                    root = batch.put("tree", mode + b" x")
                else:
                    root = batch.tree((mode, b"x", oid))
                self.refused_build("objects_bad", batch, batch.commit(root))

    def test_empty_release_refused(self):
        for private in (False, True):
            with self.subTest(private=private):
                batch = Batch()
                tip = batch.commit(batch.tree((b"40000", b"empty", batch.tree())))
                self.refused_build("too_small", batch, tip, private=private)

    def test_expansion_counts_reused_blobs_and_directories(self):
        batch = Batch()
        blob = batch.put("blob", b"x" * 16)
        child = batch.tree((b"100644", b"a", blob), (b"100755", b"b", blob))
        root = batch.tree((b"40000", b"left", child), (b"40000", b"right", child))
        tip = batch.commit(root)
        for limit, value in (("MAX_TOTAL", 63), ("MAX_BLOB", 15), ("MAX_FILES", 3), ("MAX_ENTRIES", 5),
                             ("MAX_DEPTH", 0)):
            with self.subTest(limit=limit), mock.patch.object(jt, limit, value):
                self.refused_build("too_big", batch, tip)
        with mock.patch.multiple(jt, MAX_TOTAL=64, MAX_BLOB=16, MAX_FILES=4, MAX_ENTRIES=6, MAX_DEPTH=1):
            release = self.build(batch, tip)
            self.assertEqual(self.verify().files, release.files)
        for limit, value in (("MAX_TOTAL", 63), ("MAX_BLOB", 15), ("MAX_FILES", 3), ("MAX_ENTRIES", 5),
                             ("MAX_DEPTH", 0)):
            with self.subTest(disk_limit=limit), mock.patch.object(jt, limit, value):
                self.refused("release_bad", self.verify)

    def test_fanout_cannot_amplify_small_batch(self):
        batch = Batch()
        empty = batch.tree()
        first = batch.tree(*((b"40000", f"x{n:03d}".encode(), empty) for n in range(150)))
        second = batch.tree(*((b"40000", f"y{n:03d}".encode(), first) for n in range(150)))
        blob = batch.put("blob", b"data")
        tip = batch.commit(batch.tree((b"40000", b"fanout", second), (b"100644", b"data", blob)))
        self.assertLess(len(batch.encode()), 64 << 10)
        self.refused_build("too_big", batch, tip)

    def test_existing_destination_not_overwritten(self):
        batch, tree, _ = self.simple()
        tip = batch.commit(tree)
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                keep = self.root / "keep"
                if symlink:
                    self.dest.symlink_to(keep)
                else:
                    self.dest.touch()
                self.refused("dest_exists", self.build, batch, tip)
                self.assertEqual(self.dest.is_symlink(), symlink)
                self.assertFalse(keep.exists())
                self.dest.unlink()

    def test_failed_write_cleans_up_partial_release(self):
        batch, tree, _ = self.simple()
        tip = batch.commit(tree)
        with mock.patch.object(jt.os, "fsync", side_effect=OSError(errno.ENOSPC, "disk full")):
            self.refused_build("file_unsafe", batch, tip)
        self.dest = self.root / "missing-parent" / "release"
        self.refused_build("file_unsafe", batch, tip)
        unsafe = self.root / "writable"
        unsafe.mkdir(mode=0o700)
        unsafe.chmod(0o720)
        self.dest = unsafe / "release"
        self.refused_build("file_unsafe", batch, tip)

    def test_invalid_writer_arguments_do_not_create_release(self):
        batch, tree, _ = self.simple()
        tip = batch.commit(tree)
        objects = self.load(batch.encode())
        for run in ("", "has space", "invalid\n", "é", "x" * 129):
            with self.subTest(run=run), self.assertRaises(ValueError):
                jt.build_tree(objects, tip, None, self.dest, run_id=run)
            self.assertFalse(self.dest.exists())
        for gid in (True, "12", -1):
            with self.subTest(gid=gid), self.assertRaises(ValueError):
                jt.build_tree(objects, tip, None, self.dest, run_id="test", group=gid)
            self.assertFalse(self.dest.exists())

    def test_verify_rejects_tampering_and_unsafe_entries(self):
        cases = {
            "changed": lambda d: (d / "script.py").write_bytes(b"ONE\n"),
            "extra": lambda d: (d / "extra.py").touch(mode=0o644),
            "missing": lambda d: (d / "script.py").unlink(),
            "group-write": lambda d: (d / "script.py").chmod(0o664),
            "executable": lambda d: (d / "script.py").chmod(0o755),
            "symlink": lambda d: (d / "link").symlink_to("script.py"),
            "hardlink": lambda d: os.link(d / "script.py", d / "alias"),
            "fifo": lambda d: os.mkfifo(d / "fifo"),
            "bad name": lambda d: (d / "line\nbreak").touch(),
            "bad directory mode": lambda d: (d / "dir").mkdir(mode=0o700),
            "invalid digest": lambda d: (d / "TREE_SHA256").write_text("0" * 64 + "\n"),
            "invalid commit": lambda d: (d / ".installed-commit").write_text("g" * 40 + "\n"),
            "invalid run": lambda d: (d / ".installed-run").write_text("has space\n"),
            "missing metadata": lambda d: (d / ".installed-run").unlink(),
            "duplicate sum": lambda d: (d / "SHA256SUMS").write_bytes((d / "SHA256SUMS").read_bytes() * 2),
            "nontext sum": lambda d: (d / "SHA256SUMS").write_bytes(b"\xff\n"),
        }
        for name, spoil in cases.items():
            with self.subTest(name=name):
                self.dest = self.root / name
                batch, tree, _ = self.simple()
                self.build(batch, batch.commit(tree))
                spoil(self.dest)
                self.refused("release_bad", self.verify)

    def test_verify_root_pointer_and_concrete_release(self):
        store = self.root / "store"
        releases = store / "releases"
        releases.mkdir(parents=True)
        batch, tree, _ = self.simple()
        tip = batch.commit(tree)
        self.dest = releases / tip
        self.build(batch, tip)
        self.assertEqual(Path(jt.concrete_release(store, tip, owner_uid=self.uid, group=self.gid)), self.dest)
        for wanted in ("x" * 40, "e" * 40, "../store"):
            self.refused("release_bad", jt.concrete_release, store, wanted, owner_uid=self.uid)
        self.refused("release_bad", jt.concrete_release, store, tip, owner_uid=self.uid + 1)
        self.refused("release_bad", jt.concrete_release, store, tip, owner_uid=self.uid, group=self.gid + 1)
        store_alias = self.root / "store-alias"
        store_alias.symlink_to(store)
        self.refused("release_bad", jt.concrete_release, store_alias, tip, owner_uid=self.uid)
        renamed = store / "renamed"
        releases.rename(renamed)
        releases.symlink_to(renamed)
        self.refused("release_bad", jt.concrete_release, store, tip, owner_uid=self.uid)
        releases.unlink()
        renamed.rename(releases)
        parked = store / "parked"
        self.dest.rename(parked)
        self.dest.symlink_to(parked)
        self.refused("release_bad", jt.concrete_release, store, tip, owner_uid=self.uid)
        self.assertEqual(self.verify().commit, tip)
        self.assertEqual(jt.read_installed_commit(self.dest), tip)
        self.refused("release_bad", jt.verify_release, self.dest, owner_uid=self.uid + 1)

    def test_read_installed_commit_requires_a_single_exact_marker(self):
        self.dest.mkdir()
        marker = self.dest / ".installed-commit"
        for data in (b"", b"a" * 40, b"A" * 40 + b"\n", b"a" * 40 + b"\n\n", b"g" * 40 + b"\n"):
            with self.subTest(data=data):
                marker.write_bytes(data)
                self.refused("release_bad", jt.read_installed_commit, self.dest)
        marker.write_bytes(b"a" * 40 + b"\n")
        self.assertEqual(jt.read_installed_commit(self.dest), "a" * 40)
        os.link(marker, self.root / "hard")
        self.refused("release_bad", jt.read_installed_commit, self.dest)
        marker.unlink()
        marker.symlink_to(self.root / "hard")
        self.refused("release_bad", jt.read_installed_commit, self.dest)

    def test_empty_directories_are_bound_and_archive_metadata_agrees(self):
        batch = Batch()
        data = b"example\n"
        blob = batch.put("blob", data)
        root = batch.tree((b"100644", b"job.py", blob), (b"40000", b"mount", batch.tree()))
        tip = batch.commit(root)
        built = self.build(batch, tip)
        self.assertEqual(set(built.files), {"job.py"})
        self.assertEqual(built.empty_dirs, frozenset({"mount"}))
        self.assertEqual(self.verify().tree_sha256, built.tree_sha256)
        staged = self.root / "staged"
        staged.mkdir(mode=0o700)
        (staged / "mount").mkdir(mode=0o755)
        (staged / "mount").chmod(0o755)
        (staged / "job.py").write_bytes(data)
        (staged / "job.py").chmod(0o644)
        self.assertEqual(jt.write_metadata(staged, tip, "archive-run", built.files), built.tree_sha256)
        self.refused("file_unsafe", jt.write_metadata, staged, tip, "other-run", built.files)
        self.assertEqual((staged / ".installed-run").read_text(), "archive-run\n")
        staged.chmod(0o755)
        archived = jt.verify_release(staged, owner_uid=self.uid)
        self.assertEqual((archived.tree_sha256, archived.empty_dirs), (built.tree_sha256, built.empty_dirs))
        (self.dest / "mount").rmdir()
        self.refused("release_bad", self.verify)
        (staged / "extra").mkdir(mode=0o755)
        self.refused("release_bad", jt.verify_release, staged, owner_uid=self.uid)

    def test_archive_metadata_does_not_follow_or_write_over_existing_links(self):
        archive = self.root / "archive"
        archive.mkdir(mode=0o700)
        target = self.root / "keep"
        target.write_bytes(b"not overwritten\n")
        (archive / "TREE_SHA256").symlink_to(target)
        self.refused("file_unsafe", jt.write_metadata, archive, "a" * 40, "run", {})
        self.assertEqual(sorted(entry.name for entry in archive.iterdir()), ["TREE_SHA256"])
        self.assertEqual(target.read_bytes(), b"not overwritten\n")

    def test_archive_metadata_checks_staged_file_inventory(self):
        archive = self.root / "staged"
        archive.mkdir(mode=0o700)
        file = archive / "job.py"
        file.write_bytes(b"example")
        file.chmod(0o644)
        commit = "a" * 40
        self.refused("release_bad", jt.write_metadata, archive, commit, "run", {})
        self.refused("release_bad", jt.write_metadata, archive, commit, "run", {"job.py": ("100644", "a" * 64, 1)})
        self.assertEqual(set(archive.iterdir()), {file})
