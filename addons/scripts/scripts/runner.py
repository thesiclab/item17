# SPDX-License-Identifier: Apache-2.0
"""The root service behind the `scripts` door: one reviewed script, one touch, one run.

    POST /submit  {name, why, script, undo}   check the bundle, keep it, send a copy to the reviewer
    GET  /runs                                the newest runs: state, review, exit code, last lines of output
    POST /undo    {run}                       ask for a new touch, then run that run's saved undo

The door rows are Free because they only let the agent ask. Nothing runs until the approval service has spent a touch
for exactly this host, run, script and undo. Each step (script or undo) goes

    reviewing -> waiting -> starting -> done | failed      or -> refused (nothing ran)

and "starting" is on disk before the touch is spent. After a crash a "starting" step becomes "unknown" and is never
started again. An unexpected error while a step moves on ends the process, so it takes that same path.

Only the first 1 MiB that a step prints is saved. The step runs on after that.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ADDON = Path(__file__).resolve().parents[1]
CORE = ADDON.parents[1] if ADDON.parent.name == "addons" else \
    ADDON.with_name(ADDON.name.removesuffix("-scripts") + "-fw")
if __name__ == "__main__":  # the installed service runs with python3 -I
    sys.path.insert(0, str(CORE))

from adapt import approve_operator_wire as wire  # noqa: E402
from common import approve_canon as canon, approve_verify as av  # noqa: E402
from common import config, paths, root_files  # noqa: E402
from common.log import Log  # noqa: E402
from common.peer import peer_uid  # noqa: E402

BUNDLE_MAX = 128 * 1024
REVIEW_MAX = 64 * 1024
REVIEW_LIFE_S = 24 * 3600
REVIEW_WAIT_S = 20 * 60      # the reviewer job stops after 15 minutes
RUN_LIMIT_S = 30 * 60
NAME_MAX, WHY_MAX = 80, 240  # each fits one summary line with its label
OUTPUT_MAX = 1024 * 1024
SUMMARY_BYTES = 8 * 1024     # as JSON; the approval messages around it stop at 16 KiB
ASK_MAX = 1024 * 1024        # a root/ask with its document, as JSON: the approval service's own limit for root
TAIL_LINES, TAIL_BYTES = 20, 4096
RUNS_SHOWN = 20
REVIEWER = "script-review"
ACTIVE = ("reviewing", "waiting", "starting")
RAN = ("done", "failed", "unknown")
ACTIONS = {"script": "script-run", "undo": "script-undo"}
NO_UNDO_RE = re.compile(r"\s*none\b\W*", re.I)   # what follows is the reason
# systemd-run also returns 0 or 1 when it loses systemd before the end. Only this line of its own says that the script
# ended, and how. For exit 0 systemd 255 writes "code=exited/status=0", 256 and newer "code=exited, status=0/SUCCESS".
ENDED_RE = re.compile(r"^ *Main processes terminated with: code=", re.M)
EXITED_0_RE = re.compile(r"^ *Main processes terminated with: code=exited(/status=0|, status=0/SUCCESS) *$", re.M)

PUNCTUATION = "‘’“”–—…"      # in ordinary English text; the reviewer's other non-ASCII characters are shown as codes
PART_CODE_RE = re.compile(r"\\(x[0-9a-f]?|u[0-9a-f]{0,3}|U[0-9a-f]{0,7})?$")

# Runs the script ($0) and gives its exit code. systemd counts an end by HUP, INT or TERM as a success, so the
# trap turns it into a failure. dd writes each byte at once, so a stop loses nothing that was printed. Nothing here
# waits for the writer: systemd does, after it has stopped what the script left behind.
WRAPPER = f"""trap "exit 143" HUP INT TERM
exec > >(trap "" HUP INT TERM; dd bs=1 count={OUTPUT_MAX} status=none; exec cat >/dev/null) 2>&1
/bin/bash "$0"
exit"""


class Refused(Exception):
    def __init__(self, status: int, text: str):
        super().__init__(text)
        self.status = status


def flat(text: str) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def one_line(text: str) -> str:
    text = flat(text)
    return text if len(text) <= av.SUMMARY_CHARS else PART_CODE_RE.sub("", text[:av.SUMMARY_CHARS - 1]) + "…"


def coded(text: str) -> str:
    """The reviewer's text with each unusual character as its code, such as \\xe9."""
    return "".join(c if c in PUNCTUATION else c.encode("ascii", "backslashreplace").decode() for c in text)


def plain(text: str) -> bool:
    """Printable ASCII only, so agent text cannot look like the runner's own words."""
    return text.isascii() and text.isprintable()


def quoted(text: str) -> str:
    return '"' + text.replace('"', "'") + '"'


def bash_syntax(field: str, text: str) -> None:
    try:
        r = subprocess.run(["/bin/bash", "-n"], input=text.encode(), capture_output=True, timeout=10,
                           env={"PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        raise Refused(400, f"{field}: bash -n took too long") from None
    if r.returncode:
        raise Refused(400, f"{field}: bash -n: {one_line(r.stderr.decode('utf-8', 'replace'))}")


def check_bundle(raw: bytes) -> dict:
    if len(raw) > BUNDLE_MAX:
        raise Refused(413, f"the bundle is over {BUNDLE_MAX} bytes")
    try:
        b = canon.parse(raw)
    except canon.CanonError as e:
        raise Refused(400, f"bundle: {e}") from None
    if not isinstance(b, dict) or set(b) != {"name", "why", "script", "undo"} or \
            not all(isinstance(v, str) and v.strip() for v in b.values()):
        raise Refused(400, "a bundle has exactly four texts, none empty: name, why, script, undo")
    for field, cap in (("name", NAME_MAX), ("why", WHY_MAX)):
        if not plain(b[field]) or len(b[field]) > cap:
            raise Refused(400, f"{field}: one line of at most {cap} printable ASCII characters")
    for field in ("script", "undo"):
        if not all(c.isprintable() or c in "\n\t" for c in b[field]):
            raise Refused(400, f"{field}: a character is not printable")
    bash_syntax("script", b["script"])
    no_undo = NO_UNDO_RE.match(b["undo"])
    if not no_undo:
        bash_syntax("undo", b["undo"])
    elif no_undo.end() == len(b["undo"]):
        raise Refused(400, "undo: add the reason after none")
    elif not plain(b["undo"][no_undo.end():].strip()):
        raise Refused(400, "undo: the reason after none is one line of printable ASCII")
    return b


def save(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Replace the file and return only once it is on disk."""
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        with root_files.replace_file(directory, path.name, mode=mode) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.fsync(directory)
    finally:
        os.close(directory)


def tail(path: Path) -> str:
    with open(path, "rb") as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - TAIL_BYTES))
        return "\n".join(f.read(TAIL_BYTES).decode("utf-8", "replace").splitlines()[-TAIL_LINES:])


def systemd(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")


class Runner:
    def __init__(self, *, prefix: str, host: str, state: Path, queue: Path, reviews: Path, reviewer_uid: int,
                 approve_socket: str, approve_state: str, approve_uid: int = 0, systemd=systemd, clock=time.time,
                 log: Log | None = None):
        self.host, self.state, self.queue, self.reviews = host, state, queue, reviews
        self.reviewer_uid, self.approve_uid = reviewer_uid, approve_uid
        self.approve_socket, self.approve_state = approve_socket, approve_state
        self.unit = f"{prefix}-scripts-run.service"
        self.systemd, self.clock, self.log = systemd, clock, log or Log("scripts")
        self.lock = threading.RLock()
        self.runs: dict[str, dict] = {}
        for folder in sorted(state.glob("r*")):
            try:
                self.runs[folder.name] = json.loads((folder / "run.json").read_bytes())
            except (OSError, ValueError) as e:     # not loaded: it can never run
                self.log.event("run_unreadable", run=folder.name, err=type(e).__name__)
        for rec in list(self.runs.values()):
            for step in ACTIONS:
                if rec[step] and rec[step]["state"] == "starting":
                    self._set(rec, step, state="unknown", reason="the runner stopped before it saw the end")

    # -------------------------------------------------------------- records

    def _set(self, rec: dict, step: str, **fields) -> dict:
        rec = {**rec, step: {**(rec[step] or {}), **fields}}
        with self.lock:
            save(self.state / rec["run"] / "run.json", json.dumps(rec).encode())
            self.runs[rec["run"]] = rec
        self.log.event("run_state", run=rec["run"], step=step, state=rec[step]["state"])
        return rec

    def _refuse(self, rec: dict, step: str, reason: str) -> None:
        self._set(rec, step, state="refused", reason=one_line(reason))

    def _active(self) -> tuple[dict, str] | None:
        return next(((r, s) for r in self.runs.values() for s in ACTIONS if r[s] and r[s]["state"] in ACTIVE), None)

    def _free(self) -> None:
        """One at a time. A unit can outlive a restart of this service, so systemd is asked too."""
        shown = self.systemd(["systemctl", "show", "--property=ActiveState", "--value", self.unit]).stdout.strip()
        if self._active() or shown not in ("inactive", "failed"):
            raise Refused(409, "busy: another script is waiting or running")

    def _bundle(self, rec: dict) -> dict:
        raw = (self.state / rec["run"] / "bundle.json").read_bytes()
        if canon.sha256_hex(raw) != rec["bundle"]:
            raise ValueError("the saved bundle changed")
        return canon.parse(raw)

    # -------------------------------------------------------------- the door

    def submit(self, raw: bytes) -> dict:
        b = check_bundle(raw)
        with self.lock:
            self._free()
            now = int(self.clock())
            run = f"r{time.strftime('%Y%m%d%H%M%S', time.gmtime(now))}-{secrets.token_hex(4)}"
            folder = self.state / run
            (folder / "state").mkdir(mode=0o700, parents=True)
            save(folder / "bundle.json", raw)
            rec = self._set({"run": run, "bundle": canon.sha256_hex(raw), "name": b["name"], "queued": now,
                             "review": None, "script": None, "undo": None}, "script", state="reviewing")
            try:
                save(self.queue / f"{rec['bundle']}.json", raw, 0o640)
            except OSError as e:
                self._refuse(rec, "script", f"the reviewer's queue: {e.strerror}")
            return self.runs[run]

    def undo(self, raw: bytes) -> dict:
        try:
            body = canon.parse(raw)
        except canon.CanonError as e:
            raise Refused(400, str(e)) from None
        if not isinstance(body, dict) or set(body) != {"run"} or not isinstance(body["run"], str):
            raise Refused(400, "send {run}")
        with self.lock:
            rec = self.runs.get(body["run"])
            if rec is None:
                raise Refused(404, "no such run")
            self._free()
            if rec["script"]["state"] not in RAN or (rec["undo"] and rec["undo"]["state"] == "done"):
                raise Refused(409, "nothing to undo")
            if NO_UNDO_RE.match(self._bundle(rec)["undo"]):
                raise Refused(409, "this script has no undo")
            self._ask({**rec, "undo": None}, "undo")
            return self.runs[rec["run"]]

    def list(self) -> dict:
        with self.lock:
            return {"runs": [self.runs[k] for k in sorted(self.runs, reverse=True)[:RUNS_SHOWN]]}

    # -------------------------------------------------------------- the review

    def _review(self, rec: dict) -> dict | None:
        """The review of this bundle, or None while there is none yet. ValueError: it does not count."""
        try:
            r = canon.parse(av.read_checked(str(self.reviews / f"{rec['bundle']}.json"), self.reviewer_uid,
                                            REVIEW_MAX))
        except av.FileCheck as e:
            if e.missing:
                return None
            raise ValueError(f"file: {e}") from None
        if not isinstance(r, dict) or set(r) != {"bundle", "verdict", "risk", "what", "findings", "made"} or \
                r["verdict"] not in ("pass", "fail") or r["risk"] not in ("low", "medium", "high") or \
                not isinstance(r["what"], str) or type(r["made"]) is not int or \
                not isinstance(r["findings"], list) or not all(isinstance(f, str) for f in r["findings"]):
            raise ValueError("shape")
        if r["bundle"] != rec["bundle"]:
            raise ValueError("it is for another bundle")
        if r["made"] < rec["queued"]:
            return None      # left from an earlier submit: the reviewer replaces it
        if r["made"] > self.clock():
            raise ValueError("its time is in the future")
        return r

    def _check_review(self, rec: dict) -> None:
        try:
            review = self._review(rec)
        except ValueError as e:
            return self._refuse(rec, "script", f"the review does not count: {e}")
        if review is None:
            if self.clock() - rec["queued"] > REVIEW_WAIT_S:
                self._refuse(rec, "script", "no review came in time")
            return
        rec = {**rec, "review": review}
        if review["verdict"] != "pass":
            return self._refuse(rec, "script", "the review failed")
        self._ask(rec, "script")

    # -------------------------------------------------------------- the touch

    def _call(self, op: str, body: dict, **limit) -> dict:
        try:
            return wire.exchange(self.approve_socket, {"v": 1, "op": op, "body": body},
                                 expected_uid=self.approve_uid, timeout=30, **limit)
        except (OSError, ValueError) as e:
            return {"ok": False, "reason": f"no answer from the approval service ({type(e).__name__})", "down": True}

    def _document(self, rec: dict, step: str, b: dict) -> str:
        """What the approval page shows and the approval covers. The run id is random and newer than the bundle, so
        no text in the bundle can pose as a heading. The bundle's hash covers its exact bytes."""
        review, mark = rec["review"], f"===== {rec['run']}"
        findings = [f"Finding {i}: {flat(coded(f))}" for i, f in enumerate(review["findings"], 1)] or ["No findings"]
        return "\n".join([
            f"Run the {step} below once, as root, on {self.host}.",
            f"Every heading starts with {mark}",
            f"Bundle SHA-256: {rec['bundle']}",
            f"The agent calls it {quoted(b['name'])}",
            f"The agent's reason: {quoted(b['why'])}",
            f"{mark} REVIEW: {review['verdict']}, risk {review['risk']}", flat(coded(review["what"])), *findings,
            f"{mark} SCRIPT", b["script"], f"{mark} UNDO", b["undo"], f"{mark} END"])

    def _summary(self, rec: dict, step: str, b: dict) -> list[str]:
        """The desk shows only the first line, and cuts it at the end: the runner's own facts come first."""
        review, no_undo = rec["review"], NO_UNDO_RE.match(b["undo"])
        findings, verb = [coded(f) for f in review["findings"]], "run" if step == "script" else "undo"
        top = [f"Risk {review['risk']}, findings {len(findings)}, bundle {rec['bundle'][:12]}: "
               f"{verb} a script as root on {self.host}",
               f"The agent calls it {quoted(b['name'])}",
               f"The agent's reason: {quoted(b['why'])}",
               f"Reviewer: {coded(review['what'])}"]
        end = [f"No undo. The agent says: {quoted(b['undo'][no_undo.end():].strip())}" if no_undo else
               "Undo: yes, reviewed",
               f"Run {rec['run']}, {len(b[step].splitlines())} lines"]
        for shown in range(min(len(findings), av.SUMMARY_LINES), -1, -1):
            more = [f"{len(findings) - shown} more"] if shown < len(findings) else []
            lines = [one_line(x) for x in
                     (*top, *(f"Finding {i}: {f}" for i, f in enumerate(findings[:shown], 1)), *more, *end)]
            if len(lines) <= av.SUMMARY_LINES and len(json.dumps(lines)) <= SUMMARY_BYTES:
                break
        return lines

    def _ask(self, rec: dict, step: str) -> None:
        try:
            b = self._bundle(rec)
        except (OSError, ValueError) as e:
            return self._refuse(rec, step, str(e))
        text = self._document(rec, step, b)
        a = self._call("root/ask", {"action": ACTIONS[step], "args_sha256": canon.sha256_hex(text.encode()),
                                    "summary": self._summary(rec, step, b), "text": text}, limit=ASK_MAX)
        if a.get("ok") is not True or not isinstance(a.get("request"), str):
            return self._refuse(rec, step, f"could not ask for the touch: {a.get('reason')}")
        self._set(rec, step, state="waiting", request=a["request"])

    def _check_touch(self, rec: dict, step: str) -> None:
        a = self._call("status", {"request": rec[step]["request"]})
        state = a.get("state")
        if a.get("down") or (a.get("ok") is True and state in ("posted", "begun", "sending")):
            return
        if a.get("ok") is not True or state != "ok":
            return self._refuse(rec, step, f"not approved: {a.get('reason') or state}")
        self._run(rec, step)

    # -------------------------------------------------------------- the run

    def _run(self, rec: dict, step: str) -> None:
        folder = self.state / rec["run"]
        try:
            b = self._bundle(rec)
        except (OSError, ValueError) as e:
            return self._refuse(rec, step, str(e))
        if step == "script" and self.clock() - rec["review"]["made"] > REVIEW_LIFE_S:
            return self._refuse(rec, step, "the review is over 24 hours old")
        code, output = folder / f"{step}.sh", folder / f"{step}.out"
        save(code, b[step].encode())
        save(output, b"")
        rec = self._set(rec, step, state="starting", started=int(self.clock()))
        digest = canon.sha256_hex(self._document(rec, step, b).encode())
        a = self._call("root/use", {"request": rec[step]["request"], "args_sha256": digest})
        if a.get("ok") is not True:
            text = f" ({a['text']})" if a.get("text") else ""
            return self._refuse(rec, step, f"the approval was not spent: {a.get('reason')}{text}")
        r = self.systemd(self._command(code, output, folder / "state"))
        seen = {"output": tail(output), "systemd": one_line(r.stderr)}
        if not (ENDED_RE if r.returncode else EXITED_0_RE).search(r.stderr):
            self._set(rec, step, state="unknown", reason="systemd did not confirm the exit code", **seen)
            return
        self._set(rec, step, state="failed" if r.returncode else "done", exit=r.returncode,
                  ended=int(self.clock()), **seen)

    def _command(self, code: Path, output: Path, state: Path) -> list[str]:
        """These limits stop accidents. They are not a wall: a root script can start another unit."""
        limits = ("StandardInput=null", f"StandardOutput=file:{output}", "StandardError=inherit",
                  f"RuntimeMaxSec={RUN_LIMIT_S}", "PrivateTmp=yes",
                  f"TemporaryFileSystem={self.state}:ro", f"BindReadOnlyPaths={code}", f"BindPaths={state}",
                  f"InaccessiblePaths=-{self.approve_state}",
                  f"InaccessiblePaths=-{os.path.dirname(self.approve_socket)}")
        return ["systemd-run", "--wait", "--collect", "--no-ask-password", "--service-type=exec",
                "--expand-environment=no", f"--unit={self.unit}", f"--setenv=ITEM17_STATE={state}",
                *(f"--property={x}" for x in limits), "/bin/bash", "-c", WRAPPER, str(code)]

    def tick(self) -> None:
        with self.lock:
            active = self._active()
        if active:
            rec, step = active
            if rec[step]["state"] == "reviewing":
                self._check_review(rec)
            else:
                self._check_touch(rec, step)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """The door's Unix socket, already listening. Only the gateway's user gets an answer."""
    daemon_threads = True

    def __init__(self, runner: Runner, listening: socket.socket, gateway_uid: int):
        class Handler(BaseHTTPRequestHandler):
            timeout = 30

            def log_message(self, *_):
                pass

            def _go(self):
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= n <= BUNDLE_MAX:
                        raise Refused(413, f"the body is over {BUNDLE_MAX} bytes")
                    call = (self.command, self.path)
                    if call == ("GET", "/runs"):
                        status, obj = 200, runner.list()
                    elif call == ("POST", "/submit"):
                        status, obj = 200, runner.submit(self.rfile.read(n))
                    elif call == ("POST", "/undo"):
                        status, obj = 200, runner.undo(self.rfile.read(n))
                    else:
                        raise Refused(404, "unknown call")
                except Refused as e:
                    status, obj = e.status, {"error": str(e)}
                except ValueError:
                    status, obj = 400, {"error": "bad request"}
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _go

        super().__init__("", Handler, bind_and_activate=False)
        self.socket.close()
        self.socket = listening
        self.gateway_uid = gateway_uid

    def verify_request(self, request, client_address) -> bool:
        return peer_uid(request) == self.gateway_uid


def main() -> int:
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("start the script runner through its systemd socket")
    os.umask(0o077)
    site, p = config.site(), paths.PREFIX
    runner = Runner(prefix=p, host=site.v("operator", "host_label") or site.name, state=Path(f"/var/lib/{p}-scripts"),
                    queue=Path(f"/srv/queue/{REVIEWER}"), reviews=Path(f"/srv/pub/{REVIEWER}"),
                    reviewer_uid=pwd.getpwnam(f"job-{REVIEWER}").pw_uid,
                    approve_socket=paths.APPROVE_SOCKET, approve_state=paths.APPROVE_STATE)
    server = Server(runner, socket.socket(fileno=3), pwd.getpwnam(f"{p}-agw").pw_uid)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        runner.tick()
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
