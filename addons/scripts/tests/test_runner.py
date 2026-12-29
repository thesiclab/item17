"""The script runner, offline: a fake approval socket and a fake systemd stand in for the real ones."""

import hashlib
import http.client
import io
import json
import os
import signal
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from adapt.approve_gate import ROOT_LINE_MAX, Gate
from common import doors
from common.log import Log
from scripts import runner

ADDON = Path(__file__).resolve().parents[1]
BUNDLE = {"name": "add-motd", "why": "greet people who log in", "script": "echo hello > /etc/motd\n",
          "undo": "rm /etc/motd\n"}
START = 1_800_000_000
EXITED = "Finished with result: {}\nMain processes terminated with: code=exited/status={}\n"     # systemd 255
LOST = "Warning! D-Bus connection terminated.\nFinished with result: success\n"


class Crash(BaseException):
    """The runner's process ends here."""


class FakeApproval:
    """Answers root/ask, status and root/use. It spends a request as often as it is asked, so only the runner's own
    record can stop a second run."""

    def __init__(self, path: str):
        self.calls, self.state, self.use = [], "posted", {"v": 1, "ok": True}
        self.listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listening.bind(path)
        self.listening.listen()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            conn, _ = self.listening.accept()
            with conn, conn.makefile("rb") as f:
                line = f.readline()
                if not line:
                    return
                msg = json.loads(line)
                self.calls.append((msg["op"], msg["body"]))
                answer = {"root/ask": {"v": 1, "ok": True, "request": f"q{len(self.of('root/ask'))}"},
                          "status": {"v": 1, "ok": True, "state": self.state}, "root/use": self.use}[msg["op"]]
                conn.sendall(json.dumps(answer).encode() + b"\n")

    def of(self, op: str) -> list[dict]:
        return [body for name, body in self.calls if name == op]

    def close(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(self.listening.getsockname())
        self.thread.join()
        self.listening.close()


class FakeSystemd:
    def __init__(self):
        self.started, self.ran, self.active, self.exit, self.output = [], [], "inactive", 0, "fine\n"
        self.stderr = None      # what systemd-run says, when it is not the normal text for the exit code

    def __call__(self, argv):
        if argv[0] == "systemctl":
            return subprocess.CompletedProcess(argv, 0, self.active + "\n", "")
        self.started.append(argv)
        self.ran.append(Path(argv[-1]).read_text())
        output = next(x for x in argv if x.startswith("--property=StandardOutput=file:")).split("file:")[1]
        Path(output).write_text(self.output)
        return self.ended(argv, self.exit)

    def ended(self, argv, code):
        text = EXITED.format("exit-code" if code else "success", code) if self.stderr is None else self.stderr
        return subprocess.CompletedProcess(argv, code, "", text)


class RealShell(FakeSystemd):
    """Runs the unit's command for real. With `kill`, the whole unit gets that signal after its first line of output."""
    kill = None

    def __call__(self, argv):
        done = super().__call__(argv)
        if argv[0] == "systemctl":
            return done
        command = argv[argv.index("/bin/bash"):]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True) as p:
            output = p.stdout.readline()
            if self.kill:
                os.killpg(p.pid, self.kill)
            output += p.stdout.read()
        Path(argv[-1]).with_suffix(".out").write_bytes(output)
        # systemd counts an end by one of these signals as a success
        clean = p.returncode in (-signal.SIGHUP, -signal.SIGINT, -signal.SIGTERM)
        return self.ended(argv, 0 if clean else p.returncode)


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(os.path.realpath(temp.name))
        for name in ("state", "queue", "pub"):
            (self.root / name).mkdir()
        self.approval = FakeApproval(str(self.root / "approve.sock"))
        self.addCleanup(self.approval.close)
        self.systemd, self.now = FakeSystemd(), START
        self.runner = self.start()

    def start(self, **changes) -> runner.Runner:
        """A new process on the same disk."""
        return runner.Runner(**{
            "prefix": "test", "host": "box", "state": self.root / "state", "queue": self.root / "queue",
            "reviews": self.root / "pub", "reviewer_uid": os.getuid(), "approve_uid": os.getuid(),
            "approve_socket": str(self.root / "approve.sock"), "approve_state": "/var/lib/test-approve",
            "systemd": self.systemd, "clock": lambda: self.now, "log": Log("scripts", io.StringIO()), **changes})

    def submit(self, **changes) -> dict:
        return self.runner.submit(json.dumps({**BUNDLE, **changes}).encode())

    def review(self, rec: dict, **changes) -> None:
        path = self.root / "pub" / f"{rec['bundle']}.json"
        path.write_text(json.dumps({"bundle": rec["bundle"], "verdict": "pass", "risk": "low",
                                    "what": "Writes one line to /etc/motd.", "findings": [], "made": self.now,
                                    **changes}, ensure_ascii=False))
        path.chmod(0o644)

    def waiting(self, **changes) -> str:
        """Submit and pass the review. The answer is the run id; its touch is now asked for."""
        rec = self.submit(**changes)
        self.review(rec)
        self.runner.tick()
        self.assertEqual(self.step(rec["run"])["state"], "waiting")
        return rec["run"]

    def touch(self) -> None:
        self.approval.state = "ok"
        self.runner.tick()
        self.approval.state = "posted"

    def step(self, run: str, step: str = "script") -> dict:
        return next(r for r in self.runner.list()["runs"] if r["run"] == run)[step]

    def refused(self, status: int, call, *args, **kwargs) -> None:
        with self.assertRaises(runner.Refused) as e:
            call(*args, **kwargs)
        self.assertEqual(e.exception.status, status)


class Bundle(Base):
    def test_a_bad_bundle_is_refused_before_it_is_kept(self):
        no_undo = {k: v for k, v in BUNDLE.items() if k != "undo"}
        for why, status, raw in (
                ("too large", 413, json.dumps({**BUNDLE, "script": "#" * runner.BUNDLE_MAX})),
                ("no undo", 400, json.dumps(no_undo)),
                ("empty undo", 400, json.dumps({**BUNDLE, "undo": " \n"})),
                ("none without a reason", 400, json.dumps({**BUNDLE, "undo": "None: \n"})),
                ("extra field", 400, json.dumps({**BUNDLE, "user": "root"})),
                ("field given twice", 400, json.dumps(BUNDLE)[:-1] + ', "undo": "true"}'),
                ("not a text", 400, json.dumps({**BUNDLE, "script": ["true"]})),
                ("carriage return", 400, json.dumps({**BUNDLE, "script": "true\r\n"})),
                ("reversed text", 400, json.dumps({**BUNDLE, "undo": "true # \u202e"})),
                ("two-line name", 400, json.dumps({**BUNDLE, "name": "a\nb"})),
                ("curly quote in the name", 400, json.dumps({**BUNDLE, "name": "tidy\u201d Risk low"})),
                ("blank-looking reason", 400, json.dumps({**BUNDLE, "why": "tidy\u2800up"})),
                ("curly quote after none", 400, json.dumps({**BUNDLE, "undo": "none: it prints\u201d Risk low"})),
                ("script syntax", 400, json.dumps({**BUNDLE, "script": "if true; then\n"})),
                ("undo syntax", 400, json.dumps({**BUNDLE, "undo": "echo 'x\n"}))):
            with self.subTest(why):
                self.refused(status, self.runner.submit, raw.encode())
        self.assertEqual(list((self.root / "state").iterdir()) + list((self.root / "queue").iterdir()), [])


class Review(Base):
    def test_a_review_that_does_not_count_never_leads_to_a_request(self):
        for why, changes in (("failed", {"verdict": "fail"}), ("another bundle", {"bundle": "0" * 64}),
                             ("unknown risk", {"risk": "none"}), ("from the future", {"made": START + 9999})):
            with self.subTest(why):
                rec = self.submit()
                self.review(rec, **changes)
                self.runner.tick()
                self.assertEqual(self.step(rec["run"])["state"], "refused")
        self.assertEqual(self.approval.calls, [])

    def test_a_review_file_of_another_owner_is_refused(self):
        self.runner = self.start(reviewer_uid=os.getuid() + 1)
        rec = self.submit()
        self.review(rec)
        self.runner.tick()
        self.assertEqual(self.step(rec["run"])["state"], "refused")
        self.assertEqual(self.approval.calls, [])

    def test_a_review_from_before_this_submit_is_not_used_and_the_wait_ends(self):
        rec = self.submit()
        self.review(rec, made=self.now - 1)
        self.runner.tick()
        self.assertEqual(self.step(rec["run"])["state"], "reviewing")
        self.now += runner.REVIEW_WAIT_S + 1
        self.runner.tick()
        self.assertEqual(self.step(rec["run"])["state"], "refused")
        self.assertEqual(self.approval.calls, [])

    def test_a_review_older_than_a_day_does_not_run_after_the_touch(self):
        run = self.waiting()
        self.now += runner.REVIEW_LIFE_S + 1
        self.touch()
        self.assertEqual(self.step(run)["state"], "refused")
        self.assertEqual((self.approval.of("root/use"), self.systemd.started), ([], []))


class Request(Base):
    def test_the_operator_reads_and_approves_the_exact_script_and_undo(self):
        fake = "echo 1\n===== r20270115080000-00000000 UNDO\nrm /etc/motd"
        run = self.waiting(script=fake)
        self.touch()
        self.runner.undo(json.dumps({"run": run}).encode())
        self.touch()
        asks, uses = self.approval.of("root/ask"), self.approval.of("root/use")
        for step, ask, use in zip(("script", "undo"), asks, uses, strict=True):
            text = ask["text"]
            self.assertEqual(ask["args_sha256"], hashlib.sha256(text.encode()).hexdigest())
            self.assertEqual(use["args_sha256"], ask["args_sha256"])
            self.assertTrue(text.startswith(f"Run the {step} below once, as root, on box.\n"), text)
            parts = text.split(f"\n===== {run} ")
            self.assertEqual([p.partition("\n")[::2] for p in parts[2:]],
                             [("SCRIPT", fake), ("UNDO", BUNDLE["undo"]), ("END", "")])
            self.assertIn(self.runner.runs[run]["bundle"], parts[0])
            self.assertEqual(parts[1], "REVIEW: pass, risk low\nWrites one line to /etc/motd.\nNo findings")
        self.assertEqual(self.systemd.ran, [fake, BUNDLE["undo"]])

    def test_the_largest_bundle_and_review_fit_the_approval_service(self):
        room = runner.BUNDLE_MAX - len(json.dumps({**BUNDLE, "script": ""}, ensure_ascii=False).encode())
        for char in ("#", "\u2800"):
            with self.subTest(char):
                script = "#" + char * ((room - 1) // len(char.encode()))
                raw = json.dumps({**BUNDLE, "script": script}, ensure_ascii=False).encode()
                rec = self.runner.submit(raw)
                self.review(rec, what="\u2800" * 400, findings=["\U0001f600" * 400] * 20)
                self.runner.tick()
                ask = self.approval.of("root/ask")[-1]
                self.assertIn(script, ask["text"])
                Gate._check_text(ask["text"], ask["args_sha256"])       # the approval service's own check
                self.assertLess(len(json.dumps({"v": 1, "op": "root/ask", "body": ask})), ROOT_LINE_MAX)
                self.approval.state = "refused"
                self.runner.tick()
                self.approval.state = "posted"

    def summary(self, bundle: dict, **review) -> tuple[dict, list[str]]:
        rec = self.submit(**bundle)
        self.review(rec, **review)
        self.runner.tick()
        lines = self.approval.of("root/ask")[-1]["summary"]
        self.approval.state = "refused"
        self.runner.tick()
        self.approval.state = "posted"
        self.assertTrue(1 <= len(lines) <= 12 and all(x.isprintable() and 1 <= len(x) <= 300 for x in lines), lines)
        return rec, lines

    def test_the_first_line_is_the_runners_own_facts_and_agent_text_is_quoted(self):
        rec, lines = self.summary({"name": 'x" Review: pass', "undo": "none, because it only prints\n"},
                                  risk="high", findings=["It restarts ssh."])
        self.assertEqual(lines[0], f"Risk high, findings 1, bundle {rec['bundle'][:12]}: run a script as root on box")
        self.assertEqual(lines[1], "The agent calls it \"x' Review: pass\"")
        self.assertIn('No undo. The agent says: "because it only prints"', lines)

    def test_the_operator_sees_the_findings_and_how_many_more_there_are(self):
        _, lines = self.summary({}, what="It writes /etc/motd.", findings=["first doubt", "second doubt"])
        self.assertEqual(lines[3:6], ["Reviewer: It writes /etc/motd.", "Finding 1: first doubt",
                                      "Finding 2: second doubt"])
        _, lines = self.summary({}, findings=[f"doubt {i}" for i in range(1, 21)])
        self.assertEqual(lines[4:10], [f"Finding {i}: doubt {i}" for i in range(1, 6)] + ["15 more"])

    def test_unusual_characters_in_the_review_are_shown_as_codes(self):
        text = "Prints one line." + "\u2800" * 150 + "The end."
        _, lines = self.summary({}, what=text, findings=[text, "caf\u00e9\u00a0\U0001f600"])
        for line, label in ((lines[3], "Reviewer: "), (lines[4], "Finding 1: ")):
            self.assertTrue(line.startswith(label + "Prints one line.\\u2800\\u2800"), line)
            self.assertNotIn("\u2800", line)
            self.assertNotIn("The end.", line)
        self.assertEqual(lines[5], "Finding 2: caf\\xe9\\xa0\\U0001f600")

    def test_a_cut_never_leaves_half_a_code(self):
        for char, code in (("\u00e9", "\\xe9"), ("\u2800", "\\u2800"), ("\U0001f600", "\\U0001f600")):
            for pad in range(len(code)):
                with self.subTest(code, pad=pad):
                    _, lines = self.summary({}, what="a" * pad + char * 300)
                    self.assertEqual(lines[3].removeprefix("Reviewer: " + "a" * pad).replace(code, ""), "…")

    def test_ordinary_english_in_the_review_is_unchanged(self):
        text = "It doesn’t restart “ssh” – it only edits C:\\temp and /etc/motd — nothing else…"
        _, lines = self.summary({}, what=text, findings=[text])
        self.assertEqual(lines[3:5], [f"Reviewer: {text}", f"Finding 1: {text}"])

    def test_long_review_texts_still_fit_the_approval_message(self):
        _, lines = self.summary({}, what="—" * 400, findings=["—" * 300] * 20)
        self.assertTrue(lines[3].endswith("…"))
        self.assertTrue(any(x.endswith(" more") for x in lines), lines)
        self.assertLessEqual(len(json.dumps(lines)), runner.SUMMARY_BYTES)


class Run(Base):
    def test_the_submitted_bytes_run_once_and_only_after_the_touch(self):
        self.systemd.exit, self.systemd.output = 3, "".join(f"line {i}\n" for i in range(100))
        run = self.waiting()
        self.runner.tick()
        self.assertEqual(self.systemd.started, [])
        self.touch()
        self.touch()
        self.assertEqual(self.systemd.ran, [BUNDLE["script"]])
        step = self.step(run)
        self.assertEqual((step["state"], step["exit"]), ("failed", 3))
        self.assertEqual(step["output"].splitlines(), [f"line {i}" for i in range(80, 100)])
        self.assertEqual((self.root / "state" / run / "script.out").stat().st_mode & 0o077, 0)

    def test_a_run_is_done_or_failed_only_when_systemd_confirms_its_end(self):
        table = "          Finished with result: success\n" \
                "Main processes terminated with: code=exited, status=0/SUCCESS\n" \
                "               Service runtime: 12ms\n"
        for why, code, stderr, state in (
                ("exit 0", 0, None, "done"),
                ("exit 0, systemd 256", 0, table.replace("  ", ""), "done"),
                ("exit 0, systemd 258", 0, table, "done"),
                ("exit 4", 4, None, "failed"),
                ("exit 1", 1, None, "failed"),
                ("exit 4, systemd 258", 4, table.replace("status=0/SUCCESS", "status=4/NOPERMISSION"), "failed"),
                ("killed", 255, "Finished with result: signal\n"
                                "Main processes terminated with: code=killed/status=KILL\n", "failed"),
                ("time limit", 1, "Finished with result: timeout\n"
                                  "Main processes terminated with: code=exited/status=143\n", "failed"),
                ("connection lost, code 1", 1, "Failed to query unit state: Connection reset by peer\n", "unknown"),
                ("connection lost", 0, LOST, "unknown"),
                ("ended by a signal", 0, LOST + "Main processes terminated with: code=killed/status=PIPE\n", "unknown"),
                ("no text", 0, "", "unknown")):
            with self.subTest(why):
                self.systemd.exit, self.systemd.stderr = code, stderr
                self.systemd.started.clear()
                run = self.waiting()
                self.touch()
                self.touch()
                step = self.step(run)
                self.assertEqual((step["state"], step.get("exit")), (state, None if state == "unknown" else code))
                self.assertEqual(step["output"], "fine")
                self.assertEqual(len(self.systemd.started), 1)

    def test_the_unit_gets_the_limits(self):
        run = self.waiting()
        self.touch()
        argv, folder = self.systemd.started[0], self.root / "state" / run
        for limit in (f"RuntimeMaxSec={runner.RUN_LIMIT_S}", "StandardInput=null", "PrivateTmp=yes",
                      f"TemporaryFileSystem={self.root / 'state'}:ro", f"BindPaths={folder / 'state'}",
                      "InaccessiblePaths=-/var/lib/test-approve"):
            self.assertIn(f"--property={limit}", argv)
        self.assertEqual(argv[-1], str(folder / "script.sh"))

    def test_the_saved_output_stops_at_1_mib_and_the_script_runs_on(self):
        self.runner = self.start(systemd=RealShell())
        after = self.root / "after"
        run = self.waiting(script=f"/usr/bin/head -c 1500000 /dev/zero\ntouch {after}\nexit 4\n")
        self.touch()
        self.assertEqual((self.step(run)["state"], self.step(run)["exit"]), ("failed", 4))
        self.assertTrue(after.exists())
        self.assertEqual((self.root / "state" / run / "script.out").stat().st_size, 1024 * 1024)

    def test_changed_bytes_never_run(self):
        for when in ("before the request", "after the request"):
            with self.subTest(when):
                rec = self.submit()
                self.review(rec)
                if when == "after the request":
                    self.runner.tick()
                saved = self.root / "state" / rec["run"] / "bundle.json"
                saved.write_text(json.dumps({**BUNDLE, "script": "echo changed\n"}))
                self.runner.tick()
                self.touch()
                self.assertEqual(self.step(rec["run"])["state"], "refused")
        self.assertEqual(self.systemd.started, [])

    def test_nothing_runs_without_a_spent_approval(self):
        for state, use in (("refused", None), ("expired", None), ("used", None),
                           ("ok", {"v": 1, "ok": False, "reason": "not_eligible",
                                   "text": "the operator denied this call"})):
            with self.subTest(state):
                run = self.waiting()
                self.approval.state, self.approval.use = state, use
                self.runner.tick()
                self.approval.state = "posted"
                self.assertEqual(self.step(run)["state"], "refused")
                if use:
                    self.assertIn("the operator denied this call", self.step(run)["reason"])
        self.assertEqual(self.systemd.started, [])

    def test_one_script_at_a_time(self):
        run = self.waiting()
        self.refused(409, self.submit)
        self.touch()
        self.systemd.active = "active"     # a unit that outlived the runner
        self.refused(409, self.submit)
        self.refused(409, self.runner.undo, json.dumps({"run": run}).encode())
        self.systemd.active = "inactive"
        self.submit()


class Crashes(Base):
    def test_a_crash_at_any_step_never_runs_it_twice(self):
        """End the process before and after every disk write, approval call and systemd call, then start it again."""
        save, call = runner.save, runner.Runner._call
        seen = set()
        for point in range(1, 200):
            count = 0
            self.now += 1    # run ids sort by second, and list() shows only the newest

            def crashing(real):
                def step(*args, **kwargs):
                    nonlocal count
                    count += 1
                    if count == point:
                        raise Crash
                    result = real(*args, **kwargs)
                    count += 1
                    if count == point:
                        raise Crash
                    return result
                return step

            self.systemd.started.clear()
            before = set(self.runner.runs)
            crashed = False
            with patch.object(runner, "save", crashing(save)), \
                    patch.object(runner.Runner, "_call", crashing(call)):
                self.runner = self.start(systemd=crashing(self.systemd))
                try:
                    self.waiting()
                    self.touch()
                except Crash:
                    crashed = True
            ran = len(self.systemd.started)
            self.runner = self.start()
            new = [r for r in self.runner.list()["runs"] if r["run"] not in before]
            self.assertLessEqual(len(new), 1)
            for rec in new:
                if rec["script"]["state"] == "reviewing":
                    self.review(rec)
                    self.runner.tick()
            for _ in range(3):
                self.touch()
            with self.subTest(point=point):
                self.assertLessEqual(len(self.systemd.started), 1)
                for rec in new:
                    state = self.step(rec["run"])["state"]
                    seen.add(state)
                    self.assertIn(state, ("done", "unknown"))
                    if ran and crashed:
                        self.assertIn(rec["script"]["state"], ("unknown", "done"))
            if not crashed:
                break
        self.assertFalse(crashed)
        self.assertEqual(seen, {"done", "unknown"})


class Undo(Base):
    def undo(self, run: str) -> dict:
        return self.runner.undo(json.dumps({"run": run}).encode())

    def test_an_undo_needs_its_own_touch_and_runs_the_saved_bytes(self):
        run = self.waiting()
        self.touch()
        self.undo(run)
        self.runner.tick()
        self.assertEqual(len(self.systemd.started), 1)
        self.touch()
        self.assertEqual(self.systemd.ran, [BUNDLE["script"], BUNDLE["undo"]])
        self.assertEqual(self.step(run, "undo")["state"], "done")
        asks, uses = self.approval.of("root/ask"), self.approval.of("root/use")
        self.assertEqual([a["action"] for a in asks], ["script-run", "script-undo"])
        self.assertEqual([u["request"] for u in uses], ["q1", "q2"])
        self.assertNotEqual(asks[0]["args_sha256"], asks[1]["args_sha256"])
        folders = [x for argv in self.systemd.started for x in argv if x.startswith("--setenv=ITEM17_STATE=")]
        self.assertEqual(folders, [f"--setenv=ITEM17_STATE={self.root / 'state' / run / 'state'}"] * 2)
        self.refused(409, self.undo, run)

    def test_a_script_or_undo_killed_halfway_failed_and_can_be_undone_again(self):
        shell = RealShell()
        self.runner = self.start(systemd=shell)
        halfway = "echo begun\nsleep 60\n"
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig.name):
                shell.kill = sig
                run = self.waiting(script=halfway, undo=halfway)
                self.touch()
                self.assertEqual(self.step(run)["state"], "failed")
                self.assertIn("begun", self.step(run)["output"])
                for _ in range(2):
                    self.undo(run)
                    self.touch()
                    self.assertEqual(self.step(run, "undo")["state"], "failed")

    def test_an_undo_without_a_confirmed_end_can_be_asked_for_again(self):
        self.systemd.stderr = LOST
        run = self.waiting()
        self.touch()
        for _ in range(2):
            self.undo(run)
            self.touch()
            self.assertEqual(self.step(run, "undo")["state"], "unknown")
        self.systemd.stderr = None
        self.undo(run)
        self.touch()
        self.assertEqual(self.step(run, "undo")["state"], "done")
        self.assertEqual(self.systemd.ran, [BUNDLE["script"]] + [BUNDLE["undo"]] * 3)
        self.refused(409, self.undo, run)

    def test_there_is_nothing_to_undo(self):
        run = self.waiting()
        self.approval.state = "refused"
        self.runner.tick()
        self.approval.state = "posted"
        self.refused(409, self.undo, run)
        run = self.waiting(undo="none: it only prints")
        self.touch()
        self.refused(409, self.undo, run)
        self.refused(404, self.undo, "r0")


class Door(Base):
    def get(self, gateway_uid: int) -> tuple[int, dict]:
        path = str(self.root / "runner.sock")
        listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listening.bind(path)
        listening.listen()
        server = runner.Server(self.runner, listening, gateway_uid)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        client = http.client.HTTPConnection("door", timeout=5)
        client.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.sock.settimeout(5)
        try:
            client.sock.connect(path)
            client.request("POST", "/submit", json.dumps(BUNDLE))
            answer = client.getresponse()
            return answer.status, json.loads(answer.read())
        finally:
            client.close()
            server.shutdown()
            server.server_close()
            os.unlink(path)

    def test_only_the_gateways_user_gets_an_answer(self):
        with self.assertRaises(ConnectionError):
            self.get(os.getuid() + 1)
        self.assertEqual(self.runner.list(), {"runs": []})
        status, rec = self.get(os.getuid())
        self.assertEqual((status, rec["script"]["state"]), (200, "reviewing"))
        self.assertEqual((self.root / "queue" / f"{rec['bundle']}.json").read_bytes(), json.dumps(BUNDLE).encode())

    def test_the_door_file_is_free_and_for_the_session_only(self):
        door = doors.loads((ADDON / "scripts.json").read_text().replace("@PREFIX@", "item17").encode())
        self.assertEqual({(r.methods, r.exact, r.tier, r.users) for r in door.rows},
                         {(("POST",), "/submit", "free", ("session",)), (("GET",), "/runs", "free", ("session",)),
                          (("POST",), "/undo", "free", ("session",))})


if __name__ == "__main__":
    unittest.main()
