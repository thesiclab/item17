"""Stage-1 exit criteria for the mint: non-root spoofed address; root from another
cgroup; unknown unit; replay; pid reuse -- all REFUSED. Plus the happy path, refresh and narrow."""

import copy
import dataclasses
import json
import os
import socket
import threading
import time
import unittest
from unittest.mock import patch

from common import config, tokens
from common.peer import PeerInspector, parse_systemd_address, unit_from_cgroup, PeerError
from manifest.schema import ManifestIndex
from mint.server import Mint, RefreshAdmission, Refused, serve
from tests.helpers import FakeInspector, TmpDir, addr, example_index, quiet_log, signer, uid_of_examples


def make_mint(insp, **kw):
    s = signer()
    m = Mint(s, example_index(), inspector=insp, invocation_id=lambda u: "0123456789abcdef0123456789abcdef",
             uid_of=uid_of_examples, log=quiet_log("mint"), **kw)
    return m


class TestAddressAndCgroup(unittest.TestCase):
    def test_parse_address(self):
        a = parse_systemd_address(addr())
        self.assertEqual(a.unit, "tbx-job-scores.service")
        self.assertEqual(a.credential, "run-token")

    def test_bad_addresses(self):
        for bad in [b"", b"/unit/x.service/run-token", b"\0abc/unit/../../etc.service/run-token",
                    b"\0zz/unit/x.service/run-token", b"\0abc/unit/x.socket/run-token", "plainpath",
                    b"\0abcd/unit/tbx-job-scores.service/run-token\n"]:
            with self.assertRaises(PeerError, msg=bad):
                parse_systemd_address(bad)

    def test_cgroup_unit(self):
        self.assertEqual(unit_from_cgroup("0::/system.slice/tbx-job-scores.service\n"), "tbx-job-scores.service")
        self.assertEqual(unit_from_cgroup("0::/tbx.slice/operator-jobs.slice/tbx-job-scores.service\n"),
                         "tbx-job-scores.service")
        self.assertEqual(unit_from_cgroup("0::/system.slice/system-foo.slice/foo@a.service\n"), "foo@a.service")
        self.assertIsNone(unit_from_cgroup("0::/user.slice/user-1500.slice/user@1500.service/tmux-spawn-x.scope\n"))
        self.assertIsNone(unit_from_cgroup("0::/init.scope\n"))
        self.assertIsNone(unit_from_cgroup("12:pids:/x\n"))


class TestMintRefusals(unittest.TestCase):
    """The five exit criteria."""

    def assertRefused(self, mint, a, contains):
        with self.assertRaises(Refused) as cm:
            mint.authorize(None, a)
        self.assertIn(contains, str(cm.exception))

    def test_nonroot_spoofed_address_fake(self):
        m = make_mint(FakeInspector(uid=20010))
        self.assertRefused(m, addr(), "is not 0")
        self.assertIsNone(m.handle_credential(None, addr(nonce="ff")))
        self.assertEqual(m.log.events[-1]["ev"], "refuse")

    def test_nonroot_spoofed_address_real_kernel(self):
        """Real sockets: this process (uid != 0) binds a systemd-shaped abstract address and connects.
        The kernel's SO_PEERCRED says our uid; the mint refuses and sends nothing."""
        if os.getuid() == 0:
            self.skipTest("must run unprivileged")
        with TmpDir() as d:
            mint = Mint(signer(), example_index(), inspector=PeerInspector(), invocation_id=lambda u: None,
                        uid_of=uid_of_examples, log=quiet_log("mint"))
            stop = threading.Event()
            t = threading.Thread(target=serve, args=(mint, f"{d}/mint.sock", f"{d}/refresh.sock", stop), daemon=True)
            t.start()
            for _ in range(50):
                if os.path.exists(f"{d}/mint.sock"):
                    break
                time.sleep(0.02)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.bind(addr(nonce=os.urandom(8).hex()))
            c.connect(f"{d}/mint.sock")
            c.settimeout(3)
            got = c.recv(4096)
            c.close()
            stop.set()
            t.join(2)
            self.assertEqual(got, b"")
            refusals = [e for e in mint.log.events if e["ev"] == "refuse"]
            self.assertTrue(refusals and "is not 0" in refusals[-1]["reason"], mint.log.events)

    def test_root_from_another_cgroup(self):
        m = make_mint(FakeInspector(uid=0, cgroup="0::/system.slice/cron.service\n"))
        self.assertRefused(m, addr(), "is in cron.service")

    def test_root_from_a_scope(self):
        m = make_mint(FakeInspector(uid=0, cgroup="0::/user.slice/user-0.slice/session-3.scope\n"))
        self.assertRefused(m, addr(), "no service")

    def test_root_in_other_job_naming_scores(self):
        m = make_mint(FakeInspector(uid=0, cgroup="0::/system.slice/tbx-job-digest.service\n"))
        self.assertRefused(m, addr(), "address names tbx-job-scores.service")

    def test_unknown_unit(self):
        unit = "tbx-job-nosuch.service"
        m = make_mint(FakeInspector(uid=0, cgroup=f"0::/system.slice/{unit}\n"))
        self.assertRefused(m, addr(unit=unit), "no manifest")

    def test_replay_same_nonce(self):
        m = make_mint(FakeInspector(uid=0))
        self.assertIsNotNone(m.handle_credential(None, addr(nonce="aa11")))
        m.inspector = FakeInspector(uid=0, pid=5555)
        self.assertRefused(m, addr(nonce="aa11"), "replay")

    def test_replay_same_executor_pid(self):
        m = make_mint(FakeInspector(uid=0, pid=777))
        self.assertIsNotNone(m.handle_credential(None, addr(nonce="bb11")))
        m.inspector = FakeInspector(uid=0, pid=777)
        self.assertRefused(m, addr(nonce="bb22"), "replay")

    def test_pid_reuse_process_exits_during_check(self):
        m = make_mint(FakeInspector(uid=0, exits_during_check=True))
        self.assertRefused(m, addr(), "exited before the check finished")

    def test_pid_reuse_pidfd_names_other_pid(self):
        m = make_mint(FakeInspector(uid=0, pid=1000, fd_pid=2000))
        self.assertRefused(m, addr(), "pidfd names pid 2000")

    def test_no_pidfd(self):
        self.assertRefused(make_mint(FakeInspector(uid=0, pidfd_source="none")), addr(), "cannot pin")

    def test_pidfd_open_fallback_refused_by_default(self):
        self.assertRefused(make_mint(FakeInspector(uid=0, pidfd_source="pidfd_open")), addr(), "cannot pin")
        m = make_mint(FakeInspector(uid=0, pidfd_source="pidfd_open"), allow_pidfd_open_fallback=True)
        self.assertIsNotNone(m.handle_credential(None, addr()))

    def test_wrong_credential_id(self):
        self.assertRefused(make_mint(FakeInspector(uid=0)), addr(cred="other"), "credential id")

    def test_passwd_mismatch(self):
        m = make_mint(FakeInspector(uid=0))
        m.uid_of = lambda user: 1500
        self.assertRefused(m, addr(), "has uid 1500")

    def test_executor_check(self):
        m = make_mint(FakeInspector(uid=0, exe="/usr/bin/bash"), expect_executor="/usr/lib/systemd/systemd-executor")
        self.assertRefused(m, addr(), "is not /usr/lib/systemd/systemd-executor")

    def test_pidfd_closed_on_refusal(self):
        insp = FakeInspector(uid=5)
        m = make_mint(insp)
        m.handle_credential(None, addr())
        self.assertEqual(insp.closed, [99])


class TestMintHappy(unittest.TestCase):
    def test_rotating_units_reserve_space_for_the_largest_issued_token(self):
        for size, allowed in ((config.RUN_TOKEN_BYTES, True), (config.RUN_TOKEN_BYTES + 1, False)):
            with self.subTest(size=size):
                m = make_mint(FakeInspector(uid=0))
                job = m.index.for_unit("tbx-job-scores.service")
                with (patch.object(job, "rotating_credential", "sample"),
                      patch.object(m, "mint_for", return_value="a" * size)):
                    self.assertEqual(m.handle_credential(None, addr()) is not None, allowed)

    def test_token_claims(self):
        m = make_mint(FakeInspector(uid=0))
        tok = m.handle_credential(None, addr())
        c = tokens.verify(tok, m.keyset)
        self.assertEqual(c["sub"], "spiffe://tbx/job/scores")
        self.assertEqual(c["req_wl"], "tbx-job-scores.service")
        self.assertEqual(c["txn"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(c["aud"], "tbx-gw")
        self.assertEqual(c["iss"], "tbx-mint/tbx")
        self.assertEqual(c["scope"], "fetch telegram")
        self.assertEqual(c["uid"], 20010)
        self.assertEqual(c["exp"] - c["iat"], 900)
        self.assertEqual(c["tctx"]["telegram"]["topic"], 105)
        self.assertEqual(c["tctx"]["fetch"]["hosts"], ["scores.example.com"])
        import jwt as pyjwt
        h = pyjwt.get_unverified_header(tok)
        self.assertEqual((h["alg"], h["typ"]), ("EdDSA", "txntoken+jwt"))

    def test_private_host_list(self):
        """a "@private" list is filled from /etc/tbx/private/<class>.hosts into the token; no
        readable file means no token (and a refuse line), never a token carrying the bare string."""
        from unittest import mock
        m = make_mint(FakeInspector(uid=0))
        man = m.index.by_class["scores"]
        man.routes["fetch"] = dict(man.routes["fetch"], hosts="@private")
        with TmpDir() as d, mock.patch.dict(os.environ, {"TBX_PRIVATE_DIR": d}):   # the test hook (<PREFIX>_PRIVATE_DIR)
            self.assertIsNone(m.handle_credential(None, addr(nonce="a1")))
            self.assertEqual(m.log.events[-1]["ev"], "refuse")
            self.assertIn("private host list", m.log.events[-1]["reason"])
            with open(os.path.join(d, "scores.hosts"), "w") as f:
                f.write("scores.example.com\n")
            m2 = make_mint(FakeInspector(uid=0))          # a fresh mint: the first one remembers that executor pid
            man2 = m2.index.by_class["scores"]
            man2.routes["fetch"] = dict(man2.routes["fetch"], hosts="@private")
            c = tokens.verify(m2.handle_credential(None, addr(nonce="a2")), m2.keyset)
            self.assertEqual(c["tctx"]["fetch"]["hosts"], ["scores.example.com"])
        self.assertEqual(man2.routes["fetch"]["hosts"], "@private")

    def test_test_unit_loses_test_without_routes(self):
        """a class's TEST unit gets no token for the routes in token.test_without (the news job's
        Telegram line); its other units keep them."""
        import dataclasses
        m = make_mint(FakeInspector(uid=0))
        man = dataclasses.replace(m.index.by_class["scores"], test_without=["telegram"])
        test = tokens.verify(m.mint_for(man, "tbx-job-scores-test.service"), m.keyset)
        main = tokens.verify(m.mint_for(man, "tbx-job-scores.service"), m.keyset)
        self.assertEqual(test["scope"], "fetch")
        self.assertNotIn("telegram", test["tctx"])
        self.assertEqual(main["scope"], "fetch telegram")
        self.assertIn("telegram", main["tctx"])

    def test_manifest_ttl_override(self):
        insp = FakeInspector(uid=0, cgroup="0::/system.slice/tbx-job-gw-probe.service\n")
        m = make_mint(insp)
        c = tokens.verify(m.handle_credential(None, addr(unit="tbx-job-gw-probe.service")), m.keyset)
        self.assertEqual(c["exp"] - c["iat"], 300)

    def test_random_txn_when_no_invocation(self):
        m = make_mint(FakeInspector(uid=0))
        m.invocation_id = lambda u: None
        c = tokens.verify(m.handle_credential(None, addr()), m.keyset)
        self.assertEqual(len(c["txn"]), 32)

    def test_templated_slice(self):
        m = make_mint(FakeInspector(uid=0, cgroup="0::/tbx.slice/operator-jobs.slice/tbx-job-scores.service\n"))
        self.assertIsNotNone(m.handle_credential(None, addr()))

    def test_end_to_end_socket_delivery(self):
        """systemd reads until EOF: the token arrives whole over a real socket (inspector faked to root)."""
        with TmpDir() as d:
            mint = make_mint(FakeInspector(uid=0))
            stop = threading.Event()
            t = threading.Thread(target=serve, args=(mint, f"{d}/m.sock", f"{d}/r.sock", stop), daemon=True)
            t.start()
            for _ in range(50):
                if os.path.exists(f"{d}/m.sock"):
                    break
                time.sleep(0.02)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.bind(addr(nonce=os.urandom(8).hex()))
            c.connect(f"{d}/m.sock")
            buf = b""
            while True:
                b = c.recv(65536)
                if not b:
                    break
                buf += b
            c.close()
            self.assertEqual(oct(os.stat(f"{d}/m.sock").st_mode & 0o777), "0o600")
            self.assertEqual(oct(os.stat(f"{d}/r.sock").st_mode & 0o777), "0o666")
            stop.set()
            t.join(2)
            self.assertEqual(tokens.verify(buf.decode(), mint.keyset)["uid"], 20010)


class TestRefreshNarrow(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.m = make_mint(FakeInspector(uid=0), clock=lambda: self.now[0])
        self.tok = self.m.handle_credential(None, addr())
        self.c = tokens.verify(self.tok, self.m.keyset, now=self.now[0])

    def test_refresh_same_uid(self):
        self.now[0] += 600
        r = self.m.handle_request(20010, {"op": "refresh", "token": self.tok})
        c2 = tokens.verify(r["token"], self.m.keyset, now=self.now[0])
        self.assertEqual(c2["txn"], self.c["txn"])
        self.assertEqual(c2["scope"], self.c["scope"])
        self.assertGreater(c2["exp"], self.c["exp"])
        self.assertNotEqual(c2["jti"], self.c["jti"])

    def _reinstall(self, **changes):
        """The index as the mint sees it after install-class rewrote class scores with `changes` and restarted it."""
        ms = dict(self.m.index.by_class)
        ms["scores"] = dataclasses.replace(ms["scores"], **changes)
        self.m.index = ManifestIndex(ms)

    def test_refresh_follows_a_narrowed_manifest(self):
        """A withdrawn host and a withdrawn route are gone from the next refresh, not at the end of the 8 h chain."""
        routes = copy.deepcopy(self.m.index.by_class["scores"].routes)
        routes["fetch"]["hosts"] = ["api.example.org"]
        del routes["telegram"]
        self._reinstall(routes=routes)
        self.now[0] += 600
        c2 = tokens.verify(self.m.handle_request(20010, {"op": "refresh", "token": self.tok})["token"],
                           self.m.keyset, now=self.now[0])
        self.assertEqual(c2["scope"], "fetch")
        self.assertEqual(set(c2["tctx"]), {"fetch"})
        self.assertEqual(c2["tctx"]["fetch"]["hosts"], ["api.example.org"])
        self.assertEqual(c2["txn"], self.c["txn"])
        self.assertEqual(c2["rat"], self.c["rat"])

    def test_refresh_never_extends_a_shortened_chain(self):
        self._reinstall(max_lifetime=1200)
        self.now[0] += 800
        r2 = self.m.handle_request(20010, {"op": "refresh", "token": self.tok})["token"]
        c2 = tokens.verify(r2, self.m.keyset, now=self.now[0])
        self.assertEqual(c2["exp"], self.c["rat"] + 1200)
        self.now[0] = self.c["rat"] + 1202     # inside the verify leeway of c2, past the shortened chain
        with self.assertRaisesRegex(Refused, "maximum lifetime"):
            self.m.handle_request(20010, {"op": "refresh", "token": r2})

    def test_refresh_of_narrowed_token_checks_the_current_grant(self):
        r = self.m.handle_request(20010, {"op": "narrow", "token": self.tok, "scope": ["fetch"]})
        # still inside the grant: refreshes and stays narrow
        c = tokens.verify(self.m.handle_request(20010, {"op": "refresh", "token": r["token"]})["token"],
                          self.m.keyset, now=self.now[0])
        self.assertEqual(c["scope"], "fetch")
        self.assertIn("act", c)
        routes = copy.deepcopy(self.m.index.by_class["scores"].routes)
        routes["fetch"]["hosts"] = ["api.example.org"]
        self._reinstall(routes=routes)
        with self.assertRaisesRegex(Refused, "grant changed"):
            self.m.handle_request(20010, {"op": "refresh", "token": r["token"]})

    def test_refresh_refused_when_the_unit_left_the_class(self):
        tok = self.m.signer.sign(dict(self.c, req_wl="tbx-job-digest.service"))
        with self.assertRaisesRegex(Refused, "no longer a unit"):
            self.m.handle_request(20010, {"op": "refresh", "token": tok})

    def test_refresh_after_key_rotation(self):
        """A token signed by the previous key still refreshes once the mint signs with a new one (the JWKS holds both),
        and the new token is signed by the new key."""
        new_signer = signer()
        both = tokens.KeySet({**self.m.keyset.keys, **new_signer.keyset().keys})
        m2 = Mint(new_signer, self.m.index, inspector=FakeInspector(uid=0), uid_of=uid_of_examples,
                  log=quiet_log("mint"), clock=lambda: self.now[0], keyset=both)
        self.now[0] += 600
        r = m2.handle_request(20010, {"op": "refresh", "token": self.tok})
        tokens.verify(r["token"], new_signer.keyset(), now=self.now[0])

    def test_refresh_admission_caps_per_uid_and_total(self):
        a = RefreshAdmission(total=3, per_uid=2)
        self.assertTrue(a.take(1))
        self.assertTrue(a.take(1))
        self.assertFalse(a.take(1))
        self.assertTrue(a.take(2))
        self.assertFalse(a.take(3))
        a.give(1)
        self.assertTrue(a.take(3))
        self.assertFalse(a.take(1))

    def test_refresh_socket_over_the_cap_closes_without_a_thread(self):
        with TmpDir() as d:
            stop = threading.Event()
            self.m.inspector = PeerInspector()
            t = threading.Thread(target=serve, args=(self.m, f"{d}/m.sock", f"{d}/r.sock", stop,
                                                     RefreshAdmission(per_uid=0)), daemon=True)
            t.start()
            for _ in range(50):
                if os.path.exists(f"{d}/r.sock"):
                    break
                time.sleep(0.02)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.settimeout(3)
            c.connect(f"{d}/r.sock")
            got = c.recv(4096)
            c.close()
            stop.set()
            t.join(2)
            self.assertEqual(got, b"")
            self.assertIn("too many open requests", self.m.log.events[-1]["reason"])

    def test_refresh_other_uid_refused(self):
        with self.assertRaises(Refused):
            self.m.handle_request(20030, {"op": "refresh", "token": self.tok})

    def test_refresh_expired_refused(self):
        self.now[0] += 2000
        with self.assertRaisesRegex(Refused, "expired"):
            self.m.handle_request(20010, {"op": "refresh", "token": self.tok})

    def test_refresh_forged_refused(self):
        other = signer()
        bad = other.sign(dict(self.c))
        with self.assertRaisesRegex(Refused, "unknown kid"):
            self.m.handle_request(20010, {"op": "refresh", "token": bad})

    def test_refresh_chain_capped(self):
        tok = self.tok
        for _ in range(40):
            self.now[0] += 800
            try:
                tok = self.m.handle_request(20010, {"op": "refresh", "token": tok})["token"]
            except Refused as e:
                self.assertIn("maximum lifetime", str(e))
                break
        else:
            self.fail("refresh chain never ended")
        self.assertLessEqual(self.now[0] - self.c["rat"], 8 * 3600 + 800)

    def test_narrow_subset(self):
        r = self.m.handle_request(20010, {"op": "narrow", "token": self.tok, "scope": ["telegram"],
                                         "tctx": {"telegram": {"max_bytes": 500}}, "ttl": 120})
        c = tokens.verify(r["token"], self.m.keyset, now=self.now[0])
        self.assertEqual(c["scope"], "telegram")
        self.assertEqual(set(c["tctx"]), {"telegram"})
        self.assertEqual(c["tctx"]["telegram"]["max_bytes"], 500)
        self.assertEqual(c["tctx"]["telegram"]["topic"], 105)
        self.assertEqual(c["txn"], self.c["txn"])
        self.assertEqual(c["act"]["sub"], self.c["sub"])
        self.assertEqual(c["act"]["jti"], self.c["jti"])
        self.assertEqual(c["exp"] - c["iat"], 120)
        # narrow again: act chain grows
        r2 = self.m.handle_request(20010, {"op": "narrow", "token": r["token"], "scope": ["telegram"]})
        c2 = tokens.verify(r2["token"], self.m.keyset, now=self.now[0])
        self.assertEqual(c2["act"]["act"]["jti"], self.c["jti"])
        self.assertLessEqual(c2["exp"], c["exp"])

    def test_narrow_cannot_widen(self):
        cases = [
            {"scope": ["telegram", "anthropic"]},
            {"scope": ["telegram"], "tctx": {"telegram": {"max_bytes": 99999}}},
            {"scope": ["telegram"], "tctx": {"telegram": {"topic": 109}}},
            {"scope": ["fetch"], "tctx": {"fetch": {"hosts": ["evil.example"]}}},
            {"scope": ["telegram"], "tctx": {"telegram": {"new_key": 1}}},
            {"scope": ["telegram"], "tctx": {"fetch": {"hosts": ["scores.example.com"]}}},
            # the gate reads a cap of 0 as its own default (16 MiB) and an empty list as "no limit" for some verbs
            {"scope": ["fetch"], "tctx": {"fetch": {"max_bytes": 0}}},
            {"scope": ["fetch"], "tctx": {"fetch": {"max_bytes": -1}}},
            {"scope": ["fetch"], "tctx": {"fetch": {"max_bytes": 1.5}}},
            {"scope": ["fetch"], "tctx": {"fetch": {"hosts": []}}},
        ]
        for extra in cases:
            with self.assertRaises(Refused, msg=extra):
                self.m.handle_request(20010, {"op": "narrow", "token": self.tok, **extra})

    def test_narrow_cannot_empty_the_model_list(self):
        """An empty anthropic.models reads as "any model" at the gate (gate/verbs.py anthropic), so a narrow to [] would
        widen a one-model grant to every model."""
        parent = dict(self.c, scope="anthropic", tctx={"anthropic": {"models": ["cheap-model"], "max_bytes": 500000}})
        with self.assertRaisesRegex(tokens.TokenError, "may not be emptied"):
            tokens.narrowed_claims(parent, ["anthropic"], {"anthropic": {"models": []}}, None, now=int(self.now[0]))
        with self.assertRaisesRegex(tokens.TokenError, "positive integer"):
            tokens.narrowed_claims(parent, ["anthropic"], {"anthropic": {"max_bytes": 0}}, None, now=int(self.now[0]))
        ok = tokens.narrowed_claims(parent, ["anthropic"], {"anthropic": {"max_bytes": 1000}}, None, now=int(self.now[0]))
        self.assertEqual(ok["tctx"]["anthropic"], {"models": ["cheap-model"], "max_bytes": 1000})

    def test_narrow_ttl_capped_by_parent(self):
        self.now[0] += 800
        r = self.m.handle_request(20010, {"op": "narrow", "token": self.tok, "scope": ["fetch"], "ttl": 3600})
        c = tokens.verify(r["token"], self.m.keyset, now=self.now[0])
        self.assertLessEqual(c["exp"], self.c["exp"])

    def test_narrow_other_uid_refused(self):
        with self.assertRaises(Refused):
            self.m.handle_request(0, {"op": "narrow", "token": self.tok, "scope": ["fetch"]})

    def test_refresh_socket_real_uid(self):
        """Over a real socket the caller's kernel uid (ours, not 20010) is checked: refused."""
        with TmpDir() as d:
            stop = threading.Event()
            self.m.inspector = PeerInspector()
            t = threading.Thread(target=serve, args=(self.m, f"{d}/m.sock", f"{d}/r.sock", stop), daemon=True)
            t.start()
            for _ in range(50):
                if os.path.exists(f"{d}/r.sock"):
                    break
                time.sleep(0.02)
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(f"{d}/r.sock")
            c.sendall(json.dumps({"op": "refresh", "token": self.tok}).encode() + b"\n")
            resp = json.loads(c.makefile().readline())
            c.close()
            stop.set()
            t.join(2)
            self.assertIn("caller uid", resp["error"])


if __name__ == "__main__":
    unittest.main()
