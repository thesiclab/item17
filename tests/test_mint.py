from __future__ import annotations

import os
import socket
import threading
import unittest
from contextlib import contextmanager

from common import doors, tokens, workload
from common.peer import PeerError, PeerInspector, parse_systemd_address, unit_from_cgroup
from manifest.schema import UID_MIN, ManifestIndex, parse
from mint.server import Mint, Refused, RefreshAdmission, serve
from tests.fakes import wait_for
from tests.helpers import FakeInspector, TmpDir, addr, quiet_log, signer


def reports_door(auth=None):
    return doors.parse({
        "v": 2, "door": "reports", "service": "Reports API", "account": "reader",
        "upstream": "unix:/run/fixture/reports.sock", "auth": auth or {"type": "none"},
        "users": ["session", "job:reporter"],
        "rows": [
            {"id": "reports-read", "methods": ["GET"], "path": {"prefix": "/reports"}, "tier": "free"},
            {"id": "reports-publish", "methods": ["POST"], "path": {"exact": "/publish"}, "tier": "free"},
            {"id": "reports-delete", "methods": ["POST"], "path": {"exact": "/report"}, "tier": "touch",
             "users": ["session"]},
        ],
    })


def reporter(*, rows=None, params=None, job_class="reporter", uid=UID_MIN):
    grant = {"selection": {"collections": ["quarterly", "yearly"], "pinned": True}} if params is None else params.copy()
    if rows is not None:
        grant["rows"] = rows
    return parse({"schema": 1, "class": job_class, "uid": uid, "command": ["/usr/bin/true"],
                  "helpers": {"test": ["/usr/bin/true"]}, "routes": {"reports": grant},
                  "token": {"test_rows": {"reports": ["reports-read"]}} if rows is None else {}})


def as_executor(unit: str, **kwargs):
    return FakeInspector(cgroup=f"0::/system.slice/{unit}\n", **kwargs)


@contextmanager
def running_mint(mint, directory):
    stop = threading.Event()
    a, b = f"{directory}/mint.sock", f"{directory}/refresh.sock"
    worker = threading.Thread(target=serve, args=(mint, a, b, stop), daemon=True)
    worker.start()
    try:
        if not wait_for(b):
            raise AssertionError("mint did not listen")
        yield a, b
    finally:
        stop.set()
        worker.join(2)


class TestMint(unittest.TestCase):
    def setUp(self):
        self.job = reporter()
        self.door = reports_door()
        self.catalog = {self.door.name: self.door}
        self.installed = {self.job.job_class: self.job}
        self.clock = 1_800_000_000
        self.mint = Mint(signer(), lambda: ManifestIndex(self.installed), as_executor(self.job.unit),
                         invocation_id=lambda _: "ab" * 16, uid_of=lambda _: self.job.uid, log=quiet_log(),
                         clock=lambda: self.clock, catalog=lambda: self.catalog)

    def claims(self, token):
        return tokens.verify(token, self.mint.keyset, now=self.clock)

    def runpass(self, unit=None):
        unit = unit or self.job.unit
        self.mint.inspector = as_executor(unit)
        token = self.mint.handle_credential(None, addr(unit))
        self.assertIsNotNone(token, self.mint.log.events)
        return token

    def test_executor_identity_replay_and_pinned_pid(self):
        unit = self.job.unit
        for inspector, address, why in (
            (as_executor(unit, uid=20001), addr(unit), "is not 0"),
            (as_executor("other.service"), addr(unit), "is in other.service"),
            (as_executor("unknown.service"), addr("unknown.service"), "no manifest"),
            (as_executor(unit, fd_pid=1), addr(unit), "pidfd names pid"),
            (as_executor(unit, exits_during_check=True), addr(unit), "exited before"),
            (as_executor(unit, pidfd_source="pidfd_open"), addr(unit), "cannot pin"),
            (as_executor(unit), addr(unit, cred="wrong"), "credential id"),
        ):
            with self.subTest(why=why):
                self.mint.inspector = inspector
                self.assertIsNone(self.mint.handle_credential(None, address))
                self.assertIn(why, self.mint.log.events[-1]["reason"])
                if why != "credential id":
                    self.assertEqual(inspector.closed, [99])
        self.runpass()
        for pid, nonce in ((9000, "1a2b3c4d5e6f7a8b"), (4242, "b1a2")):
            self.mint.inspector = as_executor(unit, pid=pid)
            self.assertIsNone(self.mint.handle_credential(None, addr(unit, nonce=nonce)))
            self.assertIn("replay", self.mint.log.events[-1]["reason"])

    def test_systemd_address_and_nested_cgroup(self):
        unit = self.job.unit
        self.assertEqual(parse_systemd_address(addr(unit)).unit, unit)
        self.assertEqual(unit_from_cgroup(f"0::/system.slice/work.slice/{unit}\n"), unit)
        self.assertIsNone(unit_from_cgroup("0::/user.slice/user@1500.service/session-1.scope\n"))
        for address in (f"/unit/{unit}/run-token", b"\0abc/unit/../../etc.service/run-token", b"\0zzz/unit/x.service/run-token"):
            with self.assertRaises(PeerError):
                parse_systemd_address(address)

    def test_job_and_test_passes_bind_concrete_rows_and_opaque_params(self):
        run = self.claims(self.runpass())
        self.mint.inspector = as_executor(self.job.test_unit, pid=8484)
        test = self.claims(self.mint.handle_credential(None, addr(self.job.test_unit, nonce="ace")))
        self.assertEqual((run["sub"], run["req_wl"], run["uid"], run["txn"]),
                         (self.job.sub, self.job.unit, self.job.uid, "ab" * 16))
        self.assertEqual(test["req_wl"], self.job.test_unit)
        self.assertEqual(run["scope"], "reports")
        self.assertEqual(run["tctx"], {"reports": {"rows": ["reports-read", "reports-publish"],
                                                 "params": self.job.tctx_for(self.job.unit)["reports"]["params"]}})
        self.assertEqual(test["tctx"]["reports"]["rows"], ["reports-read"])
        self.assertEqual(test["tctx"]["reports"]["params"], run["tctx"]["reports"]["params"])
        self.assertEqual(run["drev"], {"reports": tokens.door_version(self.door)})

    def test_session_is_operator_only_and_does_not_refresh(self):
        self.mint.uid_of = lambda _: 1001
        for uid in (0, 1002):
            with self.assertRaises(Refused):
                self.mint.handle_request(uid, {"op": "issue"})
        tok = self.mint.handle_request(1001, {"op": "issue"})["token"]
        claims = self.claims(tok)
        self.assertEqual((claims["sub"], claims["req_wl"], claims["uid"]), (doors.subject(), doors.SESSION_UNIT, 1001))
        self.assertIn("reports-delete", claims["tctx"]["reports"]["rows"])
        with self.assertRaisesRegex(Refused, "session pass"):
            self.mint.handle_request(1001, {"op": "refresh", "token": tok})

    def test_refresh_reloads_installed_unit_uid_and_door(self):
        tok = self.runpass()
        req = {"op": "refresh", "token": tok}
        with self.assertRaisesRegex(Refused, "caller uid"):
            self.mint.handle_request(self.job.uid + 1, req)
        self.installed["reporter"] = reporter(rows=["reports-read"])
        refreshed = self.claims(self.mint.handle_request(self.job.uid, req)["token"])
        self.assertEqual(refreshed["tctx"]["reports"]["rows"], ["reports-read"])
        self.catalog.clear()
        self.assertEqual(self.claims(self.mint.handle_request(self.job.uid, req)["token"])["scope"], "")
        self.installed.clear()
        with self.assertRaisesRegex(Refused, "no longer matches"):
            self.mint.handle_request(self.job.uid, req)

    def test_narrow_can_only_remove_rows_and_refresh_cannot_expand_it(self):
        old = self.runpass()
        req = {"op": "narrow", "token": old, "scope": ["reports"],
               "tctx": {"reports": {"rows": ["reports-publish"]}}}
        tok = self.mint.handle_request(self.job.uid, req)["token"]
        self.clock += 10
        refresh = {"op": "refresh", "token": tok}
        nxt = self.claims(self.mint.handle_request(self.job.uid, refresh)["token"])
        self.assertEqual(nxt["tctx"]["reports"]["rows"], ["reports-publish"])
        self.assertEqual(nxt["txn"], self.claims(old)["txn"])
        for ctx in ({"rows": ["reports-delete"]}, {"params": {"selection": {"pinned": False}}}):
            with self.assertRaises(Refused):
                self.mint.handle_request(self.job.uid, {**req, "tctx": {"reports": ctx}})
        self.installed["reporter"] = reporter(rows=["reports-read"])
        with self.assertRaisesRegex(Refused, "no longer fits"):
            self.mint.handle_request(self.job.uid, refresh)

    def test_previous_signing_key_refreshes_without_extending_chain(self):
        original = self.runpass()
        old = self.claims(original)
        new = signer()
        self.mint.keyset.keys.update(new.keyset().keys)
        self.mint.signer = new
        # Rotate while the old pass is live; a newly shortened lifetime caps its replacement.
        self.clock = old["iat"] + 10
        self.job.max_lifetime = 30
        updated = self.mint.handle_request(self.job.uid, {"op": "refresh", "token": original})["token"]
        self.assertEqual(self.claims(updated)["exp"], old["rat"] + 30)
        self.assertEqual(tokens.verify(updated, new.keyset(), now=self.clock)["uid"], self.job.uid)

    @unittest.skipIf(os.getuid() == 0, "requires an unprivileged kernel peer")
    def test_spoofed_executor_address_does_not_override_kernel_uid(self):
        self.mint.inspector = PeerInspector()
        with TmpDir() as d, running_mint(self.mint, d) as (mint_path, _):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.bind(addr(self.job.unit, nonce=os.urandom(8).hex()))
                client.connect(mint_path)
                self.assertEqual(client.recv(128), b"")
        self.assertIn("is not 0", self.mint.log.events[-1]["reason"])

    def test_systemd_receives_entire_pass_to_eof(self):
        with TmpDir() as d, running_mint(self.mint, d) as (mint_path, _):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2)
                client.bind(addr(self.job.unit, nonce=os.urandom(8).hex()))
                client.connect(mint_path)
                with client.makefile("rb") as stream:
                    token = stream.read().decode()
        self.assertEqual(self.claims(token)["uid"], self.job.uid)

    def test_refresh_admission_releases_per_uid_capacity(self):
        slots = RefreshAdmission(total=2, per_uid=1)
        self.assertTrue(slots.take(1))
        self.assertFalse(slots.take(1))
        self.assertTrue(slots.take(2))
        self.assertFalse(slots.take(3))
        slots.give(1)
        self.assertTrue(slots.take(3))

    def test_the_workload_relay_leaves_room_for_the_session_and_jobs(self):
        slots = RefreshAdmission(shares={1: workload.MINT_REQUESTS})
        self.assertEqual(sum(slots.take(1) for _ in range(100)), 32)
        for uid in (2, 3, 4, 5):
            self.assertEqual(sum(slots.take(uid) for _ in range(100)), 8)
