"""After the close: what may run as the operator outside the session (install/operator_units.py), newjob --check strict
about operator units, the secret guard by whole cgroup path, the system-move two-copies blocker, the nightly check's
operator findings, and the egress lock (install/egress/operator_egress.py) with its units (cli/ops.py)."""
import datetime
import json
import os
import tomllib
import unittest
from unittest import mock

from cli import ops
from common import config
from install import nightly_check, operator_units as O, secret_guard, stage8
from install.egress import operator_egress as EG
from manifest.newjob import System, check
from manifest.schema import ManifestError, parse
from tests.helpers import EXAMPLES, TmpDir

UID = 1000
M = f"user.slice/user-{UID}.slice/user@{UID}.service"


def op(**kw):
    return O.Operator(uid=kw.pop("uid", UID), **kw)


def touch(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def write_policy(path, text):
    """A guard policy file as root writes it: owner-only (0600) whatever the umask, since the guard rightly refuses a
    group or world writable policy (issue #13: a stock Ubuntu login's umask 002 made touch() group-writable)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)          # an existing file keeps its old mode through O_CREAT
    with os.fdopen(fd, "w") as f:
        f.write(text)


class Umask002:
    """Run the class's tests under a stock Ubuntu login's umask (002), so a file written without an explicit mode
    shows up as group-writable here and not only on someone else's box (issue #13)."""

    def setUp(self):
        super().setUp()
        self._umask = os.umask(0o002)
        self.addCleanup(os.umask, self._umask)


def user_dir(root):
    return os.path.join(root, "home/operator/.config/systemd/user")


class OperatorUnits(unittest.TestCase):
    def test_plumbing_links_only(self):
        with TmpDir() as d:
            ud = user_dir(d)
            os.makedirs(os.path.join(ud, "sockets.target.wants"))
            os.makedirs(os.path.join(ud, "pipewire.service.wants"))
            os.symlink("/usr/lib/systemd/user/pipewire.socket", os.path.join(ud, "sockets.target.wants/pipewire.socket"))
            os.symlink("/usr/lib/systemd/user/wireplumber.service",
                       os.path.join(ud, "pipewire.service.wants/wireplumber.service"))
            bad, hidden = O.user_dir_findings(d, op())
            self.assertEqual((bad, hidden), ([], []))
            self.assertEqual(O.removable(d, op()), [])
            # a unit file, a drop-in on a plumbing unit, a link to a home unit, a link to an unlisted system unit
            touch(os.path.join(ud, "cleanup.service"), "[Service]\nExecStart=/bin/true\n")
            touch(os.path.join(ud, "gpg-agent.service.d/x.conf"), "[Service]\nExecStart=/bin/sh\n")
            os.makedirs(os.path.join(ud, "timers.target.wants"))
            os.symlink(os.path.join(ud, "cleanup.timer"), os.path.join(ud, "timers.target.wants/cleanup.timer"))
            os.symlink("/usr/lib/systemd/user/evil.service", os.path.join(ud, "sockets.target.wants/evil.service"))
            bad, _ = O.user_dir_findings(d, op())
            joined = "\n".join(bad)
            for frag in ("unit file cleanup.service", "drop-in folder gpg-agent.service.d",
                         "enable link timers.target.wants/cleanup.timer",
                         "enable link sockets.target.wants/evil.service"):
                self.assertIn(frag, joined)
            self.assertEqual(len(bad), 4)
            names = sorted(e["name"] for e in O.removable(d, op()))
            self.assertEqual(names, ["cleanup.service", "gpg-agent.service.d", "sockets.target.wants/evil.service",
                                     "timers.target.wants/cleanup.timer"])
            # a unit the site keeps on purpose ([operator] allowed_user_units) is not a finding, nor its own link
            bad, _ = O.user_dir_findings(d, op(allowed=["cleanup.*"]))
            self.assertEqual(len(bad), 2)

    def test_missing_folder_is_clean(self):
        with TmpDir() as d:
            self.assertEqual(O.user_dir_findings(d, op()), ([], []))
            self.assertEqual(O.transient_findings(d, op()), ([], []))

    def test_transient(self):
        with TmpDir() as d:
            t = os.path.join(d, f"run/user/{UID}/systemd/transient")
            touch(os.path.join(t, "tmux-spawn-1a2b.scope"))
            self.assertEqual(O.transient_findings(d, op()), ([], []))
            touch(os.path.join(t, "net-on-x-202611290300.timer"))
            touch(os.path.join(t, "run-u12.service"))
            bad, _ = O.transient_findings(d, op())
            self.assertEqual(len(bad), 2)
            # no such user: nothing to read
            self.assertEqual(O.transient_findings(d, O.Operator(uid=None, lookup=False)), ([], []))

    def test_cgroup_allowed(self):
        ok = [f"/{M}/tmux-spawn-0b88.scope", f"/user.slice/user-{UID}.slice/session-2324.scope", f"/{M}/init.scope",
              f"/{M}/app.slice/gpg-agent.service", f"/{M}/session.slice/pipewire.service",
              f"/{M}/session.slice/wireplumber@default.service", f"/{M}/app.slice/launchpadlib-cache-clean.service"]
        bad = [f"/{M}/app.slice/report-export.service", f"/{M}/app.slice/run-u12.service",
               f"/{M}/app.slice/tmux-spawn-fake.scope", f"/{M}/custom.slice/x.service", f"/{M}/tmux-spawn-a.scope/x",
               "/system.slice/tbx-check.service", f"/user.slice/user-{UID + 1}.slice/session-3.scope", "",
               f"/{M}/app.slice/app-x.slice/gpg-agent.service"]
        for p in ok:
            self.assertTrue(O.cgroup_allowed(p, op()), p)
        for p in bad:
            self.assertFalse(O.cgroup_allowed(p, op()), p)

    def test_process_findings(self):
        with TmpDir() as d:
            me = os.getuid()
            m = f"user.slice/user-{me}.slice/user@{me}.service"
            for pid, cg in (("10", f"/{m}/tmux-spawn-1.scope"), ("11", f"/{m}/app.slice/report-export.service"),
                            ("12", f"/{m}/app.slice/report-export.service"), ("13", "/system.slice/x.service")):
                touch(os.path.join(d, pid, "cgroup"), f"0::{cg}\n")
            touch(os.path.join(d, "self"), "")
            bad, seen = O.process_findings(d, op(uid=me))
            self.assertEqual(seen, 4)
            self.assertEqual(bad, ["operator process(es) outside the session: 2 in report-export.service",
                                   "operator process(es) outside the session: 1 in x.service"])
            self.assertEqual(O.process_findings(d, op(uid=me + 12345)), ([], 0))

    def test_level4(self):
        with TmpDir() as d:
            base = os.path.join(d, M)
            for n in ("app.slice", "session.slice", "init.scope", "tmux-spawn-9.scope"):
                os.makedirs(os.path.join(base, n))
            touch(os.path.join(base, "cgroup.procs"))
            self.assertEqual(O.level4_findings(d, op()), [])
            os.makedirs(os.path.join(base, "escape.slice"))
            self.assertEqual(len(O.level4_findings(d, op())), 1)
            self.assertEqual(O.level4_findings(os.path.join(d, "none"), op()), [])

    def test_session_allow(self):
        # the Sas run scopes (item17 vault get --exec) sit beside the session's own scopes
        self.assertEqual(op().session_allow(), [f"/{M}/tmux-spawn-*.scope", f"/{M}/tbx-sas-run-*.scope",
                                                f"/user.slice/user-{UID}.slice/session-*.scope"])
        self.assertEqual(O.Operator(uid=None, lookup=False).session_allow(), [])

    def test_site_defaults(self):
        o = O.Operator(uid=UID)
        self.assertEqual(o.user, "operator")
        self.assertEqual(o.user_dir, "/home/operator/.config/systemd/user")
        self.assertTrue(o.session_unit("housekeeping.service"))     # testbox allowed_user_units


class NewjobStrict(unittest.TestCase):
    def root(self, d):
        for p in ("etc/tbx/jobs", "etc/systemd/system"):
            os.makedirs(os.path.join(d, p), exist_ok=True)
        touch(os.path.join(d, "etc/passwd"), f"operator:x:{UID}:{UID}::/home/operator:/bin/bash\n")

    def test_any_operator_unit_is_a_mismatch(self):
        with TmpDir() as d:
            self.root(d)
            ud = user_dir(d)
            os.makedirs(os.path.join(ud, "sockets.target.wants"))
            os.symlink("/usr/lib/systemd/user/dbus.socket", os.path.join(ud, "sockets.target.wants/dbus.socket"))
            res = check(os.path.join(d, "etc/tbx/jobs"), System(d))
            self.assertEqual(res["mismatch"], [])
            self.assertTrue(any(x.startswith("operator: no user unit outside the session") for x in res["ok"]))
            # a unit that names no class code is refused too, and so is a transient unit outside the session
            touch(os.path.join(ud, "report-sync.service"), "[Service]\nExecStart=/usr/bin/true\n")
            touch(os.path.join(d, f"run/user/{UID}/systemd/transient/run-u7.service"))
            res = check(os.path.join(d, "etc/tbx/jobs"), System(d))
            self.assertEqual(len(res["mismatch"]), 2)
            # a unit the site keeps on purpose is not
            touch(os.path.join(ud, "housekeeping.service"), "[Service]\nExecStart=/usr/bin/true\n")
            self.assertEqual(len(check(os.path.join(d, "etc/tbx/jobs"), System(d))["mismatch"]), 2)

    def test_no_manifest_for_the_operator(self):
        with open(os.path.join(EXAMPLES, "scores", "job.toml"), "rb") as f:
            data = tomllib.load(f)
        data["uid"] = UID
        with self.assertRaises(ManifestError):
            parse(data)


class GuardByPath(Umask002, unittest.TestCase):
    POL = {"mode": "enforce", "allow": [f"/{M}/tmux-spawn-*.scope", f"/user.slice/user-{UID}.slice/session-*.scope"]}

    def test_path_match(self):
        self.assertTrue(secret_guard.path_match("/a/b-1.scope", "/a/b-*.scope"))
        self.assertFalse(secret_guard.path_match("/a/x/b-1.scope", "/a/*/x/b-*.scope"))
        self.assertFalse(secret_guard.path_match("/a/x/b-1.scope", "/a/b-*.scope"))   # "*" never crosses "/"
        self.assertFalse(secret_guard.path_match("a/b", "a/b"))

    def test_decide(self):
        D = secret_guard.decide
        self.assertTrue(D("tmux-spawn-1.scope", self.POL, f"/{M}/tmux-spawn-1.scope")[0])
        self.assertTrue(D("session-4.scope", self.POL, f"/user.slice/user-{UID}.slice/session-4.scope")[0])
        # a scope only NAMED like the session's, inside app.slice: refused by the whole-path rule
        self.assertFalse(D("tmux-spawn-x.scope", self.POL, f"/{M}/app.slice/tmux-spawn-x.scope")[0])
        self.assertFalse(D("session-4.scope", self.POL, f"/{M}/app.slice/session-4.scope")[0])
        self.assertFalse(D("tmux-spawn-1.scope", self.POL, None)[0])
        # name patterns still work (a policy written in the older form)
        self.assertTrue(D("tmux-spawn-x.scope", {"mode": "enforce", "allow": ["tmux-spawn-*.scope"]}, "/x/y")[0])

    def test_main_reads_the_whole_path(self):
        with TmpDir() as d:
            pol = os.path.join(d, "p.json")
            touch(pol, json.dumps(self.POL))
            os.chmod(pol, 0o644)
            for path, want in ((f"/{M}/tmux-spawn-2.scope", 0), (f"/{M}/app.slice/tmux-spawn-2.scope", 3),
                               (f"/user.slice/user-{UID}.slice/session-9.scope", 0), ("/../x", 3)):
                touch(os.path.join(d, "proc/77/cgroup"), f"0::{path}\n")
                with mock.patch("sys.stderr"):
                    rc = secret_guard.main(["--tool", "vault-get", "--item", "x", "--pid", "77"], policy_path=pol,
                                           proc=os.path.join(d, "proc"), require_root=False,
                                           closed_path=os.path.join(d, "nope"))
                self.assertEqual(rc, want, path)

    def test_policy_file_accepts_paths(self):
        with TmpDir() as d:
            pol = os.path.join(d, "p.json")
            write_policy(pol, json.dumps(self.POL))
            self.assertEqual(secret_guard.load_policy(pol, require_root=False)["allow"], self.POL["allow"])

    def test_group_writable_policy_still_refused(self):
        """The test fix for issue #13 changes the tests' files, not the guard: 0620 or 0602 is still refused."""
        for mode in (0o620, 0o602):
            with self.subTest(mode=oct(mode)), TmpDir() as d:
                pol = os.path.join(d, "p.json")
                write_policy(pol, json.dumps(self.POL))
                os.chmod(pol, mode)
                with self.assertRaises(secret_guard.PolicyError):
                    secret_guard.load_policy(pol, require_root=False)

    def test_default_allow_is_the_session(self):
        with mock.patch("install.operator_units.pwd.getpwnam") as gp:
            gp.return_value.pw_uid = UID
            self.assertEqual(stage8.default_allow(), [f"/{M}/tmux-spawn-*.scope", f"/{M}/tbx-sas-run-*.scope",
                                                      f"/user.slice/user-{UID}.slice/session-*.scope"])
            self.assertTrue(stage8.allowed("tmux-spawn-3.scope"))
            self.assertFalse(stage8.allowed("report-export.service"))


class SystemMoves(unittest.TestCase):
    MOVES = {"report": {"service": "report-export.service", "starters": ["report-export.timer"],
                        "unit": "tbx-export-report.timer"}}

    def test_blocker(self):
        with TmpDir() as d:
            touch(os.path.join(d, "etc/tbx/jobs/.keep"))
            touch(os.path.join(user_dir(d), "report-export.timer"))
            touch(os.path.join(d, "etc/systemd/system/tbx-export-report.timer"))
            with mock.patch.object(stage8, "_rec", lambda k: self.MOVES if k == "system_moves" else
                                   ([] if k in ("default_allow", "quieted") else {})):
                self.assertEqual(stage8.system_move_units(), {"report-export.timer": "tbx-export-report.timer"})
                res = stage8.scan(d, enabled={"report-export.timer": "enabled"},
                                  system_state=lambda u: ("enabled", "active"), allow=[])
                self.assertEqual([b["kind"] for b in res["blockers"]], ["two-copies"])
                res = stage8.scan(d, enabled={"report-export.timer": "disabled"},
                                  system_state=lambda u: ("enabled", "active"), allow=[])
                self.assertEqual(res["blockers"], [])


class OperatorManager(unittest.TestCase):
    """The close script runs the scan as root: is-enabled must reach the operator's user manager, not root's."""

    def answers(self, euid, op_uid):
        with TmpDir() as d:
            log = os.path.join(d, "log")
            stub = os.path.join(d, "systemctl")
            with open(stub, "w") as f:
                f.write(f'#!/bin/sh\necho "$*" >> "{log}"\n'
                        'case "$*" in *--machine=operator@.host*) echo disabled;; *) echo enabled;; esac\n')
            os.chmod(stub, 0o755)
            with mock.patch.dict(os.environ, {"PATH": f"{d}:/usr/bin:/bin"}):
                res = stage8.systemctl_enabled(["old-job.timer"], euid=euid, op_uid=op_uid)
            calls = open(log).read() if os.path.exists(log) else ""
        return res, calls

    def test_root_asks_the_operator_manager(self):
        res, calls = self.answers(euid=0, op_uid=1500)
        self.assertEqual(calls, "--user --machine=operator@.host is-enabled old-job.timer\n")
        self.assertEqual(res, {"old-job.timer": "disabled"})

    def test_the_operator_asks_its_own_manager(self):
        res, calls = self.answers(euid=1500, op_uid=1500)
        self.assertEqual(calls, "--user is-enabled old-job.timer\n")
        self.assertEqual(res, {"old-job.timer": "enabled"})

    def test_anyone_else_cannot_ask(self):
        res, calls = self.answers(euid=1600, op_uid=1500)
        self.assertEqual(calls, "")
        self.assertEqual(res, {"old-job.timer": stage8.UNKNOWN})


class NightlyOperator(Umask002, unittest.TestCase):
    def test_guard_strict(self):
        with TmpDir() as d:
            closed, pol = os.path.join(d, "closed"), os.path.join(d, "pol.json")
            allow = GuardByPath.POL["allow"]
            touch(closed)
            write_policy(pol, json.dumps({"mode": "enforce", "allow": allow}))
            real = secret_guard.load_policy
            with mock.patch.object(secret_guard, "load_policy", lambda p: real(p, require_root=False)), \
                    mock.patch.object(stage8, "default_allow", lambda: list(allow)):
                self.assertEqual(nightly_check.guard_findings(pol, closed), [])
                touch(pol, json.dumps({"mode": "enforce", "allow": allow + ["cleanup.service"]}))
                self.assertEqual(len(nightly_check.guard_findings(pol, closed)), 1)

    def status(self, d, **kw):
        st = dict({"checked": datetime.datetime.now(datetime.timezone.utc).isoformat(), "table": True,
                   "match": True, "ids": {}, "reloaded": 0, "manager": True}, **kw)
        p = os.path.join(d, "status.json")
        touch(p, json.dumps(st))
        return p

    def test_operator_findings(self):
        with TmpDir() as d:
            unit = os.path.join(d, "tbx-operator-egress.service")
            empty = os.path.join(d, "proc")
            os.makedirs(empty)
            cg = os.path.join(d, "cg")
            os.makedirs(cg)
            st = self.status(d)
            # before egress-lock: no egress unit, no egress finding even without a status
            self.assertEqual(nightly_check.operator_findings(empty, cg, unit, os.path.join(d, "none"), op()), [])
            touch(unit)
            self.assertEqual(nightly_check.operator_findings(empty, cg, unit, st, op()), [])
            self.assertEqual(len(nightly_check.operator_findings(empty, cg, unit, os.path.join(d, "none"), op())), 1)
            st = self.status(d, match=False)
            self.assertIn("ids do not match", nightly_check.operator_findings(empty, cg, unit, st, op())[0])

    def test_refusals(self):
        class R:
            def __init__(self, rc, out):
                self.returncode, self.stdout = rc, out
        line = "tbx-operator-egress refused: IN= OUT=lo SRC=127.0.0.1"
        self.assertEqual(nightly_check.egress_refusals(run=lambda c: R(0, line + "\n" + line + "\n")), 2)
        self.assertEqual(nightly_check.egress_refusals(run=lambda c: R(1, "")), 0)
        self.assertEqual(nightly_check.egress_refusals(run=lambda c: R(2, "")), -1)

    def test_run_counts(self):
        sent = []
        base = dict(check=lambda: {"ok": [], "mismatch": [], "not_visible": []}, session_write=lambda: ([], 1, 0),
                    scan=lambda: {"blockers": []}, guard=lambda: [], exports=lambda: [], reads=lambda: {"findings": []})
        with mock.patch("builtins.print"):
            # refusals alone are a number, not an alert
            self.assertEqual(nightly_check.run(send=sent.append, operator=lambda: [], refusals=lambda: 3, **base), 0)
            self.assertEqual(sent, [])
            self.assertEqual(nightly_check.run(send=lambda m: sent.append(m) or {}, operator=lambda: ["x"],
                                               refusals=lambda: 3, **base), 1)
        self.assertEqual(sent[0]["counts"], {"operator": 1, "egress_refused": 3})
        self.assertEqual(sent[0]["unit"], "tbx-check.service")

    def test_export_writes_keep_the_operator(self):
        with TmpDir() as d:
            ex = os.path.join(d, "operator")
            os.makedirs(os.path.join(ex, "board-control"))
            os.makedirs(os.path.join(ex, "board"))
            for p in (ex, os.path.join(ex, "board-control"), os.path.join(ex, "board")):
                os.chmod(p, 0o700)
            op_uid, board_uid = UID, 20030
            entries = {os.path.join(ex, "board-control"): [(nightly_check.item16_check.ACL_USER, 7, op_uid),
                                                           (nightly_check.item16_check.ACL_USER, 5, board_uid)],
                       os.path.join(ex, "board"): [(nightly_check.item16_check.ACL_USER, 7, op_uid)]}
            acl = lambda p, n: entries.get(p, []) if n == "system.posix_acl_access" else []  # noqa: E731
            names = {op_uid: "operator", board_uid: "job-board"}
            got = nightly_check.export_findings(ex, {"board"}, acl, names.get,
                                                writes={"board-control": "operator"}, operator_uid=os.getuid())
            self.assertEqual(len(got), 1)
            self.assertIn("board: ACL lets operator read it", got[0])

    def test_export_owner_and_traverse(self):
        """A file owned by a job uid reads by ownership whatever its mode; a traverse-only ACL entry for another job
        user opens every file below it whose name it knows. Both are findings; the owner class's own entry is not."""
        with TmpDir() as d:
            ex = os.path.join(d, "operator")
            board = os.path.join(ex, "board")
            os.makedirs(board)
            for p in (ex, board):
                os.chmod(p, 0o700)
            touch(os.path.join(board, "state.json"), "{}")
            os.chmod(os.path.join(board, "state.json"), 0o600)
            me, board_uid, other_uid = os.getuid(), 20030, 20040
            names = {me: "operator", board_uid: "job-board", other_uid: "job-other"}
            entries = {board: [(nightly_check.item16_check.ACL_USER, 1, board_uid)]}
            acl = lambda p, n: entries.get(p, []) if n == "system.posix_acl_access" else []  # noqa: E731
            self.assertEqual(nightly_check.export_findings(ex, {"board", "other"}, acl, names.get, writes={},
                                                           operator_uid=me), [])
            entries[board].append((nightly_check.item16_check.ACL_USER, 1, other_uid))
            got = nightly_check.export_findings(ex, {"board", "other"}, acl, names.get, writes={}, operator_uid=me)
            self.assertEqual(got, [f"export {board}: ACL lets job-other traverse it"])
            # the same tree as if a job uid owned it (the test cannot chown): every entry is reported
            names[me] = "job-other"
            del entries[board][1]
            got = nightly_check.export_findings(ex, {"board", "other"}, acl, names.get, writes={},
                                                operator_uid=me + 1)
            self.assertIn(f"export {board}/state.json: owned by job-other, not the operator or root", got)


class EgressLock(unittest.TestCase):
    E = EG.Egress("tbx", "operator", UID)

    def test_names(self):
        e = self.E
        self.assertEqual((e.table, e.loader, e.verify_unit, e.status, e.log_prefix),
                         ("tbx_operator_egress", "tbx-operator-egress.service", "tbx-operator-egress-verify.service",
                          "/run/tbx-operator-egress/status.json", "tbx-operator-egress refused: "))

    def test_render(self):
        t = self.E.render()
        self.assertIn("table inet tbx_operator_egress\ndelete table inet tbx_operator_egress\n", t)
        self.assertIn("type filter hook output priority filter - 5; policy accept;", t)
        self.assertIn(f"meta skuid != {UID} accept", t)
        self.assertIn(f'socket cgroupv2 level 3 "{M}" jump operator_manager', t)
        for c in ("app.slice", "session.slice", "background.slice", "init.scope"):
            self.assertIn(f'socket cgroupv2 level 4 "{M}/{c}" goto refuse', t)
        self.assertNotIn("tmux-spawn-", "\n".join(ln for ln in t.splitlines() if not ln.startswith("#")))
        self.assertIn('log prefix "tbx-operator-egress refused: "', t)
        self.assertIn("reject with tcp reset", t)
        self.assertEqual(self.E.expected()[0], M)
        self.assertEqual(len(self.E.expected()), 5)

    def nft_json(self, rights, refuse=None, output_extra=(), policy="accept"):
        """The table as `nft -j list table` prints it: three chains, the uid exemption, the cgroup jumps and gotos, and
        the refuse chain. rights: the five cgroup values in rule order. refuse: replaces the refuse chain's rules."""
        t = self.E.table
        cg = lambda level, right: {"match": {"op": "==", "left": {"socket": {"key": "cgroupv2", "level": level}},  # noqa: E731
                                             "right": right}}
        rule = lambda chain, *expr: {"rule": {"family": "inet", "table": t, "chain": chain, "expr": list(expr)}}  # noqa: E731
        chain = lambda name, **kw: {"chain": dict({"family": "inet", "table": t, "name": name}, **kw)}  # noqa: E731
        items = [{"metainfo": {}}, {"table": {"family": "inet", "name": t}},
                 chain("output", type="filter", hook="output", prio=-5, policy=policy),
                 chain("operator_manager"), chain("refuse"),
                 *output_extra,
                 rule("output", {"match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": UID}}, {"accept": None})]
        if rights:
            items.append(rule("output", cg(3, rights[0]), {"jump": {"target": "operator_manager"}}))
        for r in rights[1:]:
            items.append(rule("operator_manager", cg(4, r), {"goto": {"target": "refuse"}}))
        if refuse is None:
            refuse = [[{"limit": {"rate": 6, "per": "minute", "burst": 5}},
                       {"log": {"prefix": self.E.log_prefix, "level": "info"}}],
                      [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}},
                       {"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "tcp reset"}}],
                      [{"counter": {"packets": 0, "bytes": 0}}, {"reject": None}]]
        items += [rule("refuse", *x) for x in refuse]
        items.append({"rule": {"table": "other", "expr": [{"match": {"left": {"socket": {"key": "cgroupv2"}}, "right": "x"}}]}})
        return json.dumps({"nftables": items})

    def test_readback(self):
        e = self.E
        good = self.nft_json(e.expected())
        self.assertEqual(EG.readback_rights(e, good), e.expected())
        self.assertEqual(EG.compare(e, EG.readback_rights(e, good)), [])
        stale = e.expected()[:2] + [123456] + e.expected()[3:]
        self.assertEqual(len(EG.compare(e, stale)), 1)
        self.assertEqual(len(EG.compare(e, e.expected()[:4])), 1)

    def test_whole_table_compared(self):
        # the same five cgroup operands, but the table refuses nothing, or accepts first, or lost its hook (C43)
        e = self.E
        self.assertEqual(EG.table_diffs(e, self.nft_json(e.expected())), [])
        accept_all = {"rule": {"family": "inet", "table": e.table, "chain": "output", "expr": [{"accept": None}]}}
        no_hook = json.loads(self.nft_json(e.expected()))
        for it in no_hook["nftables"]:
            if it.get("chain", {}).get("name") == "output":
                for k in ("type", "hook", "prio", "policy"):
                    it["chain"].pop(k)
        bad = {
            "no rejects": self.nft_json(e.expected(), refuse=[]),
            "rejects became accepts": self.nft_json(e.expected(), refuse=[[{"accept": None}]]),
            "an accept before the jump": self.nft_json(e.expected(), output_extra=[accept_all]),
            "output chain not hooked": json.dumps(no_hook),
            "policy drop": self.nft_json(e.expected(), policy="drop"),
        }
        for why, js in bad.items():
            with self.subTest(why=why):
                self.assertEqual(EG.compare(e, EG.readback_rights(e, js)), [])   # the old check saw nothing
                self.assertTrue(EG.table_diffs(e, js), why)
        # nft versions that print no level on a cgroup match still match
        nolevel = self.nft_json(e.expected()).replace(', "level": 3', "").replace(', "level": 4', "")
        self.assertEqual(EG.table_diffs(e, nolevel), [])
        # nft may list `reject with tcp reset` without the protocol test it implies
        bare = self.nft_json(e.expected(), refuse=[
            [{"limit": {"rate": 6, "per": "minute"}}, {"log": {"prefix": e.log_prefix}}],
            [{"counter": {"packets": 0, "bytes": 0}}, {"reject": {"type": "tcp reset"}}],
            [{"counter": {"packets": 0, "bytes": 0}}, {"reject": None}]])
        self.assertEqual(EG.table_diffs(e, bare), [])
        # the operator named instead of the uid in the exemption
        named = self.nft_json(e.expected()).replace(f'"right": {UID}}}', '"right": "operator"}')
        self.assertEqual(EG.table_diffs(e, named), [])

    def cgroot(self, d, kids=EG.CHILDREN):
        root = os.path.join(d, "cg")
        for k in kids:
            os.makedirs(os.path.join(root, M, k), exist_ok=True)
        return root

    class Fake:
        """listed: what `nft -j list` prints; after_reload: what it prints once `nft -f` has run (default: unchanged)."""

        def __init__(self, listed=None, nft_rc=0, start_rc=0, after_reload=None):
            self.calls, self.listed, self.nft_rc, self.start_rc = [], listed, nft_rc, start_rc
            self.after_reload = after_reload

        def __call__(self, cmd, **kw):
            self.calls.append(cmd)

            class R:
                pass
            r = R()
            r.stdout, r.stderr, r.returncode = "", "", 0
            if cmd[0] == EG.SETPRIV:
                r.returncode = self.start_rc
            elif cmd[:2] == [EG.NFT, "-f"]:
                r.returncode = self.nft_rc
                if self.nft_rc == 0 and self.after_reload is not None:
                    self.listed = self.after_reload
            elif cmd[:3] == [EG.NFT, "-j", "list"]:
                if self.listed is None:
                    r.returncode = 1
                else:
                    r.stdout = self.listed
            return r

    def test_load(self):
        with TmpDir() as d:
            cg = self.cgroot(d)
            f = self.Fake(listed=self.nft_json(self.E.expected()))
            st = os.path.join(d, "run/status.json")
            with mock.patch("builtins.print"):
                self.assertEqual(EG.load(self.E, f, cg, os.path.join(d, "run/t.nft"), st), 0)
            start = f.calls[0]
            self.assertEqual(start[:5], [EG.SETPRIV, f"--reuid={UID}", f"--regid={UID}", "--init-groups",
                                         "--reset-env"])
            self.assertEqual(start[-6:], [EG.SYSTEMCTL, "--user", "start", "app.slice", "session.slice",
                                          "background.slice"])
            self.assertIn([EG.NFT, "-f", os.path.join(d, "run/t.nft")], f.calls)
            s = EG.read_status(st)
            self.assertTrue(s["match"] and s["table"])
            self.assertEqual(len(s["ids"]), 5)
            self.assertEqual(oct(os.stat(st).st_mode & 0o777), "0o644")
            self.assertEqual(EG.status_findings(st), [])

    def test_load_refuses_missing_slice(self):
        with TmpDir() as d:
            cg = self.cgroot(d, kids=("app.slice", "session.slice", "init.scope"))
            f = self.Fake(listed=None)
            with mock.patch("sys.stderr"):
                self.assertEqual(EG.load(self.E, f, cg, os.path.join(d, "t.nft"), os.path.join(d, "s.json")), 1)
            self.assertFalse(any(c[:2] == [EG.NFT, "-f"] for c in f.calls))
            self.assertTrue(EG.status_findings(os.path.join(d, "s.json")))

    def test_load_nft_refused(self):
        with TmpDir() as d:
            f = self.Fake(listed=None, nft_rc=1)
            with mock.patch("sys.stderr"):
                self.assertEqual(EG.load(self.E, f, self.cgroot(d), os.path.join(d, "t.nft"),
                                         os.path.join(d, "s.json")), 1)

    def test_verify_ok_and_reload(self):
        with TmpDir() as d:
            cg, st, nf = self.cgroot(d), os.path.join(d, "s.json"), os.path.join(d, "t.nft")
            sent = []
            good = self.nft_json(self.E.expected())
            f = self.Fake(listed=good)
            with mock.patch("builtins.print"):
                self.assertEqual(EG.verify(self.E, f, cg, nf, st, send=sent.append), 0)
            self.assertEqual(sent, [])
            self.assertFalse(any(c[:2] == [EG.NFT, "-f"] for c in f.calls))
            # a stale id, repaired by the reload: rc 0, one alert saying it reloaded and did not fail, status clean (C51)
            for stale in (self.nft_json(self.E.expected()[:4] + [99]), self.nft_json(self.E.expected(), refuse=[])):
                f = self.Fake(listed=stale, after_reload=good)
                with mock.patch("builtins.print"), mock.patch("sys.stderr"):
                    self.assertEqual(EG.verify(self.E, f, cg, nf, st, send=sent.append), 0)
                self.assertTrue(any(c[:2] == [EG.NFT, "-f"] for c in f.calls))
                self.assertEqual(sent[-1]["kind"], "check")
                self.assertEqual(sent[-1]["unit"], "tbx-operator-egress-verify.service")
                self.assertEqual(sent[-1]["counts"], {"egress_reloaded": 1, "egress_reload_failed": 0})
                s = EG.read_status(st)
                self.assertTrue(s["match"] and s["table"])
                self.assertEqual(EG.status_findings(st), [])
            self.assertEqual(len(sent), 2)
            self.assertEqual(EG.read_status(st)["reloaded"], 2)

    def test_verify_failed_reload(self):
        # the reload does not repair the table (nft keeps listing the stale one): rc 1, the failure counted and alerted
        with TmpDir() as d:
            cg, st, nf = self.cgroot(d), os.path.join(d, "s.json"), os.path.join(d, "t.nft")
            sent = []
            f = self.Fake(listed=self.nft_json(self.E.expected()[:4] + [99]))
            with mock.patch("builtins.print"), mock.patch("sys.stderr"):
                self.assertEqual(EG.verify(self.E, f, cg, nf, st, send=sent.append), 1)
            self.assertEqual(sent[0]["counts"], {"egress_reloaded": 1, "egress_reload_failed": 1})
            self.assertFalse(EG.read_status(st)["match"])
            self.assertTrue(EG.status_findings(st))
            # nft refuses the reload outright
            f = self.Fake(listed=None, nft_rc=1)
            with mock.patch("builtins.print"), mock.patch("sys.stderr"):
                self.assertEqual(EG.verify(self.E, f, cg, nf, st, send=sent.append), 1)
            self.assertEqual(sent[1]["counts"]["egress_reload_failed"], 1)

    def test_start_slices_cmd_is_what_load_runs(self):
        with TmpDir() as d:
            f = self.Fake(listed=self.nft_json(self.E.expected()))
            with mock.patch("builtins.print"):
                EG.load(self.E, f, self.cgroot(d), os.path.join(d, "t.nft"), os.path.join(d, "s.json"))
            self.assertEqual(f.calls[0], EG.start_slices_cmd(self.E))

    def test_verify_without_manager(self):
        with TmpDir() as d:
            f = self.Fake(listed=None)
            st = os.path.join(d, "s.json")
            with mock.patch("builtins.print"):
                self.assertEqual(EG.verify(self.E, f, os.path.join(d, "none"), os.path.join(d, "t"), st, send=None), 0)
            self.assertEqual(EG.status_findings(st), [])

    def test_status_findings_stale(self):
        with TmpDir() as d:
            st = os.path.join(d, "s.json")
            old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=2)).isoformat()
            touch(st, json.dumps({"checked": old, "table": True, "match": True, "manager": True}))
            self.assertEqual(len(EG.status_findings(st)), 1)
            touch(st, json.dumps({"checked": "x"}))
            self.assertEqual(len(EG.status_findings(st)), 1)
            touch(st, json.dumps({"checked": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                  "table": False, "manager": True}))
            self.assertIn("not loaded", EG.status_findings(st)[0])

    def test_units(self):
        units = ops.egress_units(config.site(), UID)
        s = units["/etc/systemd/system/tbx-operator-egress.service"]
        for line in (f"After=user@{UID}.service tbx-alert.service nftables.service", f"PartOf=user@{UID}.service",
                     f"WantedBy=user@{UID}.service", "OnFailure=tbx-notify-fail@%n.service", "RemainAfterExit=yes",
                     "ExecStart=/usr/bin/python3 -I /usr/local/lib/tbx-fw/install/egress/operator_egress.py load",
                     "ExecStop=/usr/bin/python3 -I /usr/local/lib/tbx-fw/install/egress/operator_egress.py delete",
                     "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
                     "CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID",
                     "RuntimeDirectory=tbx-operator-egress", "RuntimeDirectoryPreserve=yes"):
            self.assertIn(line, s)
        v = units["/etc/systemd/system/tbx-operator-egress-verify.service"]
        self.assertIn("operator_egress.py verify", v)
        self.assertIn("OnCalendar=*-*-* *:00/15:30", units["/etc/systemd/system/tbx-operator-egress-verify.timer"])


if __name__ == "__main__":
    unittest.main()


class ClassQueueAndState(unittest.TestCase):
    """[classes] queue_names and state_binds: a class that took over the operator's queue and binds a state folder."""

    def setUp(self):
        from tests import TESTBOX_SITE
        with open(TESTBOX_SITE) as f:
            text = f.read()
        text = text.replace('edit_tool = ["research"]', 'edit_tool = ["research"]\n'
                            'queue_names = { requests = "operator" }\nstate_binds = { requests = ["/srv/shared/notes"] }')
        config.use(config.loads(text, "testbox+queues"))

    def tearDown(self):
        config.use(None)

    def manifest(self, binds=("/srv/shared/notes",), cls="requests"):
        return parse({"schema": 1, "class": cls, "uid": 20050, "command": ["/usr/bin/true"],
                      "helpers": {"run": ["/usr/bin/true"]},
                      "schedule": {"queue_trigger": "run"}, "sandbox": {"bind_read_write": list(binds)},
                      "io": {"consumes_queue": True}})

    def test_queue_name_and_bind(self):
        from manifest import generate
        m = self.manifest()
        self.assertEqual(m.queue_name, "operator")
        self.assertIn("d /srv/queue/operator 3770 job-requests q-operator -", generate.tmpfiles(m))
        self.assertIn("g q-operator -", generate.sysusers(m))
        self.assertIn("q-operator", generate.groups_for(m))
        self.assertIn("PathExistsGlob=/srv/queue/operator/*.json", generate.queue_path_unit(m))
        # another class may not bind the state folder
        with self.assertRaises(ManifestError):
            self.manifest(cls="other")

    def test_operator_queue_left_to_the_class(self):
        from install import render
        self.assertEqual(render.core_snippets(config.site())["operator_queue"], "")
        config.use(None)
        self.assertIn("d /srv/queue/operator 3770 operator q-operator -",
                      render.core_snippets(config.site())["operator_queue"])

    def test_config_refuses_bad_values(self):
        for bad in ('queue_names = { requests = "Not A Name" }', 'state_binds = { requests = ["relative/x"] }',
                    'state_binds = { requests = ["/srv/../etc"] }'):
            with self.assertRaises(config.SiteError):
                config.loads('schema = 1\n[site]\nname = "x"\n[classes]\n' + bad)
