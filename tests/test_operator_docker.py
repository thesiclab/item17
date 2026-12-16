"""Offline coverage of the rootless Docker unit fence and subordinate UID accounting."""
from pathlib import Path
from types import SimpleNamespace
import os
import unittest

from common import config, paths
from install import operator_docker as docker, render
from tests.helpers import TmpDir


SITE = '''\
schema = 1
[site]
name = "host1"
prefix = "box"
[operator]
user = "operator"
home = "/srv/operator"
'''
EGRESS = '''\
[egress]
docker = true
proxy = "127.0.0.8:8080"
'''
UNIT = "box-rootless-docker.service"
SLICE = "boxdocker.slice"
LOADER = "box-operator-egress.service"
USER = "operator"
UID = 1500
PASSWD = ("root:x:0:0::/root:/bin/sh\n"
          f"{USER}:x:{UID}:{UID}::/srv/{USER}:/bin/sh\n"
          "other:x:300001:300001::/home/other:/bin/sh\n")


def write_at(root, name, data):
    path = Path(root, name.lstrip("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    path.chmod(0o644)
    return path


def root_lstat(path):
    """Present root ownership without chown, leaving the real inode, mode and link count visible."""
    st = os.lstat(path)
    return SimpleNamespace(st_mode=st.st_mode, st_ino=st.st_ino, st_dev=st.st_dev,
                           st_uid=0, st_gid=0, st_size=st.st_size, st_nlink=st.st_nlink)


def remove_key(text, key):
    return "".join(line for line in text.splitlines(keepends=True) if not line.startswith(key + "="))


def add_at(text, key, directive):
    return "".join(line + (directive + "\n" if line.startswith(key + "=") else "")
                   for line in text.splitlines(keepends=True))


class UnitAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = config.loads(SITE + EGRESS)
        cls.names = paths.table(cls.site)
        rendered = render.render(cls.site)
        cls.unit = rendered[f"docker/{UNIT}"]
        cls.slice = rendered[f"docker/{SLICE}"]

    def install(self, root, unit=None, slice_=None):
        return (write_at(root, self.names["DOCKER_UNIT_FILE"], self.unit if unit is None else unit),
                write_at(root, self.names["DOCKER_SLICE_FILE"], self.slice if slice_ is None else slice_))

    def audit(self, root, lstat=root_lstat, *, site=None):
        return docker.docker_files_findings(root, lstat=lstat, s=site or self.site)

    def refused(self, unit, reason):
        with TmpDir() as root:
            self.install(root, unit=unit)
            self.assert_finding(self.audit(root), reason)

    def assert_finding(self, findings, reason):
        self.assertTrue(any(reason in finding for finding in findings), findings)

    def test_rendered_bundle_uses_site_bindings_and_audits_clean(self):
        self.assertIn(f"Requires={LOADER}\nAfter={LOADER}\n", self.unit)
        self.assertIn("User=operator\nGroup=operator\nSlice=boxdocker.slice\n", self.unit)
        self.assertIn("HOME=/srv/operator", self.unit)
        self.assertIn("127.0.0.8/32", self.unit)
        self.assertIn(docker.SLIRP_GATEWAY_CIDR, self.unit)
        self.assertIn("172.17.0.0/16", self.unit)
        self.assertNotIn("127.0.0.53/32", self.unit)
        for proxy in ("HTTP_PROXY", "HTTPS_PROXY"):
            self.assertIn(f"{proxy}=http://{docker.SLIRP_GATEWAY}:8080", self.unit)
        for name in (UNIT, SLICE):
            self.assertIsNone(render.installed_path(f"docker/{name}", self.site))
        with TmpDir() as root:
            self.install(root)
            self.assertEqual(self.audit(root), [])
            self.assertTrue(docker.docker_installed(root, s=self.site))

    def test_docker_off_does_not_render_either_unit(self):
        for settings in ("", '[egress]\nproxy = "127.0.0.8:8080"\nallow_dns = true\n'):
            with self.subTest(settings=settings):
                site = config.loads(SITE + settings)
                self.assertFalse(any(path.startswith("docker/") for path in render.render(site)))

    def test_dns_and_proxy_follow_the_selected_site(self):
        site = config.loads(SITE + EGRESS.replace("127.0.0.8:8080", "127.0.0.9:3128") +
                            'allow_dns = true\ndns_address = "127.0.0.54"\n')
        unit = render.render(site)[f"docker/{UNIT}"]
        self.assertIn("127.0.0.54/32", unit)
        self.assertNotIn("127.0.0.53/32", unit)
        self.assertIn("127.0.0.9/32", unit)
        self.assertIn(f"HTTPS_PROXY=http://{docker.SLIRP_GATEWAY}:3128", unit)
        with TmpDir() as root:
            self.install(root, unit=unit)
            self.assertEqual(self.audit(root, site=site), [])
            self.assert_finding(self.audit(root), "IPAddressAllow=")
            self.assert_finding(self.audit(root), "Environment=")
            self.install(root, unit=unit.replace(" 127.0.0.54/32", " 127.0.0.53/32"))
            self.assert_finding(self.audit(root, site=site), "IPAddressAllow=")

    def test_install_left_after_removing_the_proxy_is_a_finding(self):
        with TmpDir() as root:
            self.install(root)
            self.assert_finding(self.audit(root, site=config.loads(SITE)), "requires egress.proxy")

    def test_absent_install_ignores_generic_dropins_but_not_named_remnants(self):
        with TmpDir() as root:
            for name in ("service.d", "slice.d", "box-.service.d"):
                write_at(root, f"/etc/systemd/system/{name}/override.conf", "")
            self.assertEqual(self.audit(root), [])
            self.assertFalse(docker.docker_installed(root, s=self.site))
        for rel in (f"/etc/systemd/system/{UNIT}.d/override.conf",
                    f"/run/systemd/transient/{UNIT}", f"/usr/lib/systemd/system/{SLICE}"):
            with self.subTest(path=rel), TmpDir() as root:
                path = write_at(root, rel, "")
                if path.name == UNIT:  # a dangling named remnant must also be reported
                    path.unlink()
                    path.symlink_to("/nonexistent")
                self.assert_finding(self.audit(root), rel.rsplit("/", 1)[0])
                self.assertFalse(docker.docker_installed(root, s=self.site))

    def test_half_install_is_never_audited_as_clean(self):
        for remove_slice in (False, True):
            with self.subTest(remove_slice=remove_slice), TmpDir() as root:
                files = self.install(root)
                files[remove_slice].unlink()
                self.assert_finding(self.audit(root), "half a Docker install")
                self.assertEqual(docker.docker_installed(root, s=self.site), not remove_slice)

    def test_dropins_and_shadowing_with_installed_units(self):
        for rel in (f"/etc/systemd/system/{UNIT}.d/override.conf",
                    f"/run/systemd/system/{UNIT}.d/override.conf",
                    f"/run/systemd/system.control/{UNIT}.d/override.conf",
                    f"/run/systemd/transient/{UNIT}", "/etc/systemd/system/service.d/override.conf",
                    "/etc/systemd/system/box-.service.d/override.conf",
                    f"/etc/systemd/system/{SLICE}.d/override.conf", "/etc/systemd/system/slice.d/override.conf",
                    f"/usr/lib/systemd/system/{UNIT}.d/override.conf"):
            with self.subTest(path=rel), TmpDir() as root:
                self.install(root)
                write_at(root, rel, "")
                self.assert_finding(self.audit(root), rel.rsplit("/", 1)[0])
        with TmpDir() as root:
            self.install(root)
            for rel in ("/usr/lib/systemd/system/service.d/10-timeout-abort.conf",
                        "/lib/systemd/system/slice.d/10-timeout-abort.conf"):
                write_at(root, rel, "[Service]\nTimeoutStopFailureMode=abort\n")
            self.assertEqual(self.audit(root), [])

    def test_refuses_untrusted_file_shapes(self):
        def replace_with_link(path):
            path.unlink()
            path.symlink_to(SLICE)

        for change, reason in (
            (replace_with_link, "not a regular file"),
            (lambda p: p.chmod(0o664), "group or other may write"),
            (lambda p: p.chmod(0o646), "group or other may write"),
            (lambda p: os.link(p, p.with_suffix(".linked")), "not exactly one hard link"),
            (lambda p: p.write_bytes(b"x" * (16 * 1024 + 1)), "over the 16 KiB limit"),
            (lambda p: p.write_bytes(b"\xff\xfe[Service]\n"), "not UTF-8"),
        ):
            with self.subTest(reason=reason), TmpDir() as root:
                unit, _ = self.install(root)
                change(unit)
                self.assertEqual(self.audit(root), [f"{UNIT}: {reason}"])
        for field in ("st_uid", "st_gid"):
            with self.subTest(field=field), TmpDir() as root:
                unit, _ = self.install(root)

                def not_root(path):
                    st = root_lstat(path)
                    if Path(path) == unit:
                        setattr(st, field, UID)
                    return st

                self.assertEqual(self.audit(root, not_root), [f"{UNIT}: not owned by root:root"])

    def test_refuses_replacement_between_stat_and_open(self):
        with TmpDir() as root:
            unit, _ = self.install(root)
            replacement = write_at(root, "/replacement", self.unit)

            def replaced(path):
                st = root_lstat(path)
                if Path(path) == unit:
                    replacement.replace(unit)
                return st

            self.assertEqual(self.audit(root, replaced), [f"{UNIT}: changed while opening"])

    def test_required_directives_cannot_be_removed_changed_or_duplicated(self):
        for key in ("User", "Group", "Delegate", "Slice", "RuntimeDirectory", "RuntimeDirectoryMode",
                    "IPAddressDeny", "ExecStartPre", "ExecStart", "InaccessiblePaths", "Restart", "RestartSec",
                    "StartLimitIntervalSec", "StartLimitBurst"):
            value = next(line for line in self.unit.splitlines() if line.startswith(key + "="))
            for mutation in (remove_key(self.unit, key), self.unit.replace(value, key + "=unexpected"),
                             add_at(self.unit, key, value)):
                with self.subTest(key=key, mutation=mutation):
                    self.refused(mutation, key + "=")
        for key in ("Requires", "After"):
            with self.subTest(key=key):
                self.refused(remove_key(self.unit, key), key + "=")
                self.refused(self.unit.replace(f"{key}={LOADER}", f"{key}=not-{LOADER}"), key + "=")

    def test_closed_directive_lists(self):
        for key in ("ExecCondition", "ExecReload", "ExecStop", "ExecStartPost", "EnvironmentFile", "LimitNOFILE",
                    "TimeoutStartSec", "PrivateNetwork", "PAMName"):
            with self.subTest(key=key):
                self.refused(add_at(self.unit, "ExecStartPre", f"{key}=/bin/true"), "not an allowed directive")
        self.refused(add_at(self.unit, "WantedBy", "Alias=docker.service"), "not an allowed directive")
        self.refused(add_at(self.unit, "Requires", "User=root"), "not an allowed directive")

    def test_execstart_accepts_exactly_the_pinned_launcher_and_config(self):
        for args in ('-DH unix:///x', '--host=tcp://192.0.2.1:2376', '"-H" unix:///run/docker.sock',
                     '--config-file=/etc/other.json', '--debug', ';'):
            with self.subTest(args=args):
                self.refused(self.unit.replace("/daemon.json\n", f"/daemon.json {args}\n"), "ExecStart=")
        self.refused(self.unit.replace("/bin/dockerd-rootless.sh", "/bin/dockerd"), "ExecStart=")
        self.refused(self.unit.replace("/daemon.json\n", '/daemon.json"\n'), "ExecStart=")

    def test_no_empty_resets(self):
        for key in ("IPAddressAllow", "Environment", "Requires", "After", "Wants", "WantedBy"):
            with self.subTest(key=key):
                at = "After" if key == "Wants" else key
                self.refused(add_at(self.unit, at, f"{key}= \t"), "empty directive value")

    def test_ascii_syntax_required(self):
        for old, new, why in (
            ("[Service]", "[service]", "section this file must not have"),
            ("User=", "user=", "not an allowed directive"),
            ("[Install]", "[Service]", "repeated section"),
            ("[Install]", "[Install]\nnot a directive", "not a directive"),
            ("[Install]", "[Install]\nDescription=continued\\\n", "continuation line"),
            ("[Install]", "[Install]\nWantedBy=multi\\x2duser.target", "backslash escape"),
            ("WantedBy=multi-user.target", "WantedBy=user@%U.service", "systemd specifier"),
            (f"Requires={LOADER}", f"Requires=other.service\u00a0{LOADER}", "whitespace other than space or tab"),
            (f"Requires={LOADER}", f"Requires=other.service\u2028{LOADER}", "whitespace other than space or tab"),
            ("[Install]", "[Install]\n# bad\x00comment", "NUL"),
        ):
            with self.subTest(new=new):
                self.refused(self.unit.replace(old, new), why)

    def test_list_values_allow_grouping_and_order_but_not_duplicates(self):
        for key in ("IPAddressAllow", "Environment"):
            line = next(line for line in self.unit.splitlines() if line.startswith(key + "="))
            tokens = line.split("=", 1)[1].split()
            grouped = "\n".join(f"{key}={token}" for token in reversed(tokens))
            unit = self.unit.replace(line, grouped).replace(f"Requires={LOADER}", f"Requires=other.service\t{LOADER}")
            with self.subTest(key=key), TmpDir() as root:
                self.install(root, unit="; root-owned\r\n" + unit.replace("\n", "\r\n"))
                self.assertEqual(self.audit(root), [])
            for token in tokens:
                with self.subTest(key=key, token=token):
                    self.refused(self.unit.replace(f" {token}", "").replace(f"{key}={token} ", f"{key}="), key + "=")
                    self.refused(add_at(self.unit, key, f"{key}={token}"), key + "=")
        for value in ("LD_PRELOAD=/tmp/lib.so", "HOME", "HTTP_PROXY=http://127.0.0.8:8081", "NO_PROXY=*"):
            with self.subTest(value=value):
                self.refused(add_at(self.unit, "Environment", f"Environment={value}"), "Environment=")
        self.refused(self.unit.replace("=slirp4netns", "=host"), "Environment=")
        self.refused(add_at(self.unit, "IPAddressAllow", "IPAddressAllow=0.0.0.0/0"), "IPAddressAllow=")
        self.refused(add_at(self.unit, "IPAddressAllow", "IPAddressAllow=127.0.0.53/32"), "IPAddressAllow=")

    def test_slice_cannot_mask_the_slice_or_add_settings(self):
        for text, reason in (("", "missing [Slice] header"), ("# no header\n", "missing [Slice] header"),
                             ("[Slice]\n[Slice]\n", "repeated section"),
                             ("[Slice]\nCPUWeight=20\n", "not an allowed directive"),
                             ("[Slice]\n[Install]\nWantedBy=multi-user.target\n", "section this file must not have")):
            with self.subTest(text=text), TmpDir() as root:
                self.install(root, slice_=text)
                self.assert_finding(self.audit(root), reason)


class SubordinateUIDs(unittest.TestCase):
    def ranges(self, root, lines, passwd=PASSWD, *, uid=None):
        if passwd is not None:
            write_at(root, "/etc/passwd", passwd)
        write_at(root, "/etc/subuid", "\n".join(lines) + "\n")
        return docker.operator_subuid_ranges(root, USER, uid=uid)

    def test_name_and_numeric_uid_both_contribute_to_merged_ranges(self):
        with TmpDir() as root:
            self.assertEqual(self.ranges(root, [f"{UID}:231072:100", f"{USER}:165536:65536",
                                                f"{USER}:200000:100", "other:200000:0"]),
                             ([(165536, 231171)], []))
        with TmpDir() as root:
            write_at(root, "/etc/custom-subuid", f"{UID}:165536:65536\n")
            write_at(root, "/etc/passwd", "root:x:0:0::/root:/bin/sh\n")
            self.assertEqual(docker.operator_subuid_ranges(root, USER, "/etc/custom-subuid", uid=UID),
                             ([(165536, 231071)], []))

    def test_invalid_but_granted_ranges_are_still_enforced(self):
        for lines, ranges, reason in (
            ([f"{USER}:1000:65536"], [(1000, 66535)], "below 100000"),
            ([f"{USER}:165536:0"], [], "count outside"),
            ([f"{USER}:165536:33554432"], [(165536, 33719967)], "count outside"),
            ([f"{USER}:300000:10"], [(300000, 300009)], "covers a uid in /etc/passwd"),
            (["other:200000:1000", f"{USER}:200500:100"], [(200500, 200599)], "overlaps another user's"),
            ([f"{USER}:4294967294:10"], [(4294967294, 4294967294)], "range exceeds the Linux UID limit"),
            ([f"{USER}:4294967295:10"], [], "range exceeds the Linux UID limit"),
            ([f"{USER}:abc:5"], [], "name:first:count"),
            ([f"{USER}:165536:\u0661"], [], "name:first:count"),
            ([":165536:5"], [], "name:first:count"),
            ([f"{USER} junk"], [], "name:first:count"),
        ):
            with self.subTest(lines=lines), TmpDir() as root:
                enforced, problems = self.ranges(root, lines)
                self.assertEqual(enforced, ranges)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(reason, problems[0])

    def test_huge_ascii_fields_are_bounded_by_value_not_spelling(self):
        zeros = "0" * 5000
        huge = "9" * 5000
        for line, enforced, reason in (
            (f"{USER}:{zeros}165536:{zeros}1", [(165536, 165536)], None),
            (f"{USER}:165536:{zeros}", [], "count outside"),
            (f"{USER}:165536:{huge}", [(165536, 4294967294)], "name:first:count"),
            (f"{USER}:{huge}:65536", [], "name:first:count"),
        ):
            with self.subTest(reason=reason, enforced=enforced), TmpDir() as root:
                ranges, problems = self.ranges(root, [line])
                self.assertEqual(ranges, enforced)
                if reason:
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn(reason, problems[0])
                else:
                    self.assertEqual(problems, [])
        for field in (zeros, huge):
            with self.subTest(passwd_uid=field[0]), TmpDir() as root:
                self.assertEqual(self.ranges(root, [f"{USER}:165536:65536"],
                                             passwd=f"{USER}:x:{field}:{UID}::/srv/{USER}:/bin/sh\n"),
                                 ([(165536, 231071)], []))

    def test_missing_passwd_is_a_problem_without_dropping_grants(self):
        with TmpDir() as root:
            ranges, problems = self.ranges(root, [f"{USER}:165536:65536", f"{UID}:231072:100"], passwd=None, uid=UID)
            self.assertEqual(ranges, [(165536, 231171)])
            self.assertEqual(problems, ["the passwd file cannot be read: subordinate ranges cannot be verified"])

    def test_missing_subuid_is_clean_while_unreadable_subuid_is_reported(self):
        with TmpDir() as root:
            self.assertEqual(docker.operator_subuid_ranges(root, USER), ([], []))
            Path(root, "etc/subuid").mkdir(parents=True)  # opening a directory fails even when tests run as root
            ranges, problems = docker.operator_subuid_ranges(root, USER)
            self.assertEqual(ranges, [])
            self.assertEqual(len(problems), 1, problems)
            self.assertIn("/etc/subuid", problems[0])
