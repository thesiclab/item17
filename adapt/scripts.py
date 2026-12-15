"""Queue reviewed scripts, ask the public approval door, and follow local runs."""
from __future__ import annotations

import argparse
import itertools
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adapt import run_wire as wire  # noqa: E402
from alert.sender import send_alert  # noqa: E402
from common import approve_canon as canon, approve_verify as av, config, door, paths, script_lint, tiers  # noqa: E402
from common.log import Log  # noqa: E402
from jobs.script_review import review  # noqa: E402

PLAN_AGE = 7200
START_AGE = 300
MAX_LIVE = 5
MAX_STATE = 16 * 1024 * 1024
UUID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def write_json(path: Path, doc: dict, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(canon.canonical(doc))
            os.fchmod(file.fileno(), mode)
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


class Scripts:
    """One writer. Save the pending action before asking for approval, and the send intent before consuming it."""

    def __init__(self, site, state: Path, *, names=None, clock=time.time, local=None, approval=door,
                 notify=send_alert, reviewer_uid=None, operator_uid=None, log=None):
        self.site = site
        names = paths.table(site) if names is None else names
        self.pub = Path(names["RUN_REQUESTS"])
        self.inbox = Path(names["RUN_INBOX"])
        self.review_pub = Path(names["RUN_REVIEW_PUB"])
        self.state = state / "queue.json"
        self.reviewer = names["RUN_REVIEW_USER"]
        self.reviewer_uid = reviewer_uid
        self.operator_uid = (pwd.getpwnam(site.operator).pw_uid if operator_uid is None else operator_uid)
        self.local = local or wire.LocalExec(names["RUN_LOCAL_SOCKET"])
        self.approval = approval
        self.notify = notify
        self.clock = clock
        self.log = log or Log("scripts")
        try:
            raw = av.read_checked(str(self.state), os.geteuid(), MAX_STATE)
        except av.FileCheck as e:
            if not e.missing:
                raise
            self.data = {"v": 1, "actions": {}, "seen": {}}
        else:
            self.data = canon.parse_canonical(raw)
            if (not isinstance(self.data, dict) or self.data.keys() != {"v", "actions", "seen"}
                    or self.data["v"] != 1 or not isinstance(self.data["actions"], dict)
                    or not isinstance(self.data["seen"], dict)):
                raise ValueError("invalid scripts queue state")
            for key, row in self.data["actions"].items():
                if key != row["verb"] + ":" + row["run"] or not wire.RUN_RE.fullmatch(row["run"]):
                    raise ValueError("invalid scripts queue action")

    def now(self):
        return int(self.clock())

    def save(self):
        write_json(self.state, self.data, 0o600)

    @property
    def actions(self):
        return self.data["actions"]

    def notice(self, kind, *, run=None, reason=None, request=None):
        self.log.event(kind, run=run, reason=reason, request=request)
        try:
            self.notify({"kind": "check", "unit": f"{self.site.prefix}-scripts.service", "counts": {kind: 1}})
        except (OSError, ValueError):
            self.log.event("script_notice_unavailable", run=run)

    def consume_notice(self, key, kind, reason=None):
        self.data["seen"][key] = self.now()
        self.save()
        self.notice(kind, reason=reason)

    def load_review(self, bid: str) -> tuple[dict, str, str | None, str]:
        if self.reviewer_uid is None:
            self.reviewer_uid = pwd.getpwnam(self.reviewer).pw_uid
        snapshot = self.review_pub / "bundles" / bid
        raw = av.read_checked(str(self.review_pub / "reviews" / (bid + ".json")), self.reviewer_uid, review.REVIEW_MAX)
        att = review.parse_attestation(raw)
        if att["verdict"] != "pass":
            raise ValueError("review did not pass")
        meta, actual = script_lint.check_snapshot(script_lint.read_bundle(snapshot, owner_uid=self.reviewer_uid),
                                                 site=self.site)
        if actual != bid:
            raise ValueError("snapshot id mismatch")
        review.bind_attestation(att, meta, bid, now=self.now())
        fw = att["fw_tar_sha256"]
        if fw is not None:
            tar = self.review_pub / "fwtar" / (meta["framework"]["target"] + ".tar")
            if canon.sha256_hex(av.read_checked(str(tar), self.reviewer_uid, script_lint.MAX_TOTAL)) != fw:
                raise ValueError("framework tar mismatch")
        return meta, canon.sha256_hex(raw), fw, att["risk"]

    def add(self, verb: str, run: str, facts: dict, title: str, *, plan=None, ticket=None):
        key = f"{verb}:{run}"
        previous = self.actions.get(key)
        if previous is not None and not (verb == "keep" and previous["phase"] == "ended"):
            raise wire.WireError("this action already has a request")
        entry = {"run": run, "verb": verb, "facts": facts, "title": title, "plan": plan, "made": self.now(),
                 "request": None, "link": None, "ticket": ticket, "phase": "ask", "state": "planned", "offset": 0,
                 "undo": None, "blocked": None, "reason": None, "progress": None}
        self.actions[key] = entry
        self.save()
        self.publish(entry)

    def publish(self, entry):
        fields = ("run", "verb", "title", "plan", "made", "request", "link", "phase", "state", "undo", "blocked",
                  "reason", "progress")
        row = {k: entry[k] for k in fields} | {"binding": entry["facts"]}
        suffix = "-keep" if entry["verb"] == "keep" else ""
        write_json(self.pub / f"{entry['run']}{suffix}.json", row, 0o640)
        if entry["ticket"]:
            write_json(self.pub / (entry["ticket"] + ".json"), row, 0o640)

    def consider(self, bid: str):
        meta, stamp, fw, risk = self.load_review(bid)
        run = "r" + time.strftime("%Y%m%d%H%M%S", time.gmtime(self.now())) + "-" + bid[:8]
        snapshot = str(self.review_pub / "bundles" / bid)
        plan = wire.parse_plan(self.local.call("plan", run=run, snapshot_dir=snapshot))
        facts = {"bundle": bid, "plan": plan.sha, "reviews": [stamp], "fw_tar": fw, "orig": None}
        if plan.facts != facts:
            raise wire.WireError("executor and adapter disagree on the reviewed plan")
        title = f"Run {run}: {meta['name']} ({risk} risk)"
        self.data["seen"][bid] = self.now()
        self.add("apply", run, facts, title, plan=plan.lines)

    def scan_reviews(self):
        if any(e["blocked"] for e in self.actions.values() if e["verb"] == "apply"):
            return
        live = sum(e["phase"] != "ended" for e in self.actions.values())
        if live >= MAX_LIVE:
            return
        reviews = self.review_pub / "reviews"
        for path in sorted(reviews.glob("*.json")):
            bid = path.stem
            if not wire.hex64(bid) or bid in self.data["seen"]:
                continue
            try:
                self.consider(bid)
            except (av.FileCheck, ValueError, KeyError) as e:
                if isinstance(e, wire.WireError) and str(e) in ("busy", "latched", "blocked", "executor transport unavailable"):
                    self.log.event("script_plan_waiting", bundle=bid, why=str(e))
                    break
                self.consume_notice(bid, "script_not_eligible", type(e).__name__)
            live += 1
            if live >= MAX_LIVE:
                break

    def scan_refusals(self):
        if self.reviewer_uid is None:
            try:
                self.reviewer_uid = pwd.getpwnam(self.reviewer).pw_uid
            except KeyError:
                return
        pending = (p for p in sorted((self.review_pub / "refused").glob("*.json"))
                   if UUID_RE.fullmatch(p.stem) and "review:" + p.stem not in self.data["seen"])
        for path in itertools.islice(pending, 20):
            key = "review:" + path.stem
            try:
                av.read_checked(str(path), self.reviewer_uid, 64 * 1024)
            except av.FileCheck:
                continue
            self.consume_notice(key, "script_review_refused")

    def scan_inbox(self):
        pending = (p for p in sorted(self.inbox.glob("*.json"))
                   if UUID_RE.fullmatch(p.stem) and not (p.stem in self.data["seen"] and p.is_dir()))
        for path in itertools.islice(pending, 20):
            ticket = path.stem
            if ticket in self.data["seen"]:
                self.remove_receipt(path)
                continue
            try:
                raw = av.read_checked(str(path), self.operator_uid, 1024)
                msg = canon.parse_canonical(raw)
                if (not isinstance(msg, dict) or msg.keys() != {"verb", "id"}
                        or not isinstance(msg["id"], str) or not isinstance(msg["verb"], str)):
                    raise ValueError("invalid command")
                self.command(ticket, msg["verb"], msg["id"])
            except (av.FileCheck, ValueError) as e:
                write_json(self.pub / f"{ticket}.json", {"state": "refused", "reason": wire.public_line(str(e))}, 0o640)
            self.data["seen"][ticket] = self.now()
            self.save()
            self.remove_receipt(path)

    @staticmethod
    def remove_receipt(path):
        try:
            path.unlink(missing_ok=True)
        except IsADirectoryError:
            pass  # do not descend into a submission that is not a command file

    def command(self, ticket, verb, ident):
        if verb == "check" and wire.hex64(ident):
            reply = self.local.call("check", snapshot_dir=str(self.review_pub / "bundles" / ident))
            plan = wire.parse_plan(reply)
            write_json(self.pub / f"{ticket}.json", {"state": "checked", "plan": plan.lines, "plan_sha256": plan.sha,
                       "checks": [wire.public_line(x) for x in plan.check_lines], "counts": list(plan.checks)}, 0o640)
            return
        if verb not in ("undo", "keep") or not wire.RUN_RE.fullmatch(ident):
            raise ValueError("invalid script command")
        original = self.actions.get("apply:" + ident)
        if original is None or original["phase"] != "ended":
            raise ValueError("no finished apply run")
        if verb == "keep":
            if original["blocked"] != ident:
                raise ValueError("this run is not blocking")
            self.add("keep", ident, None, f"Keep {ident}", ticket=ticket)
            return
        if any(e["verb"] == "undo" and e["phase"] != "ended" and e["facts"]["orig"] == ident
               for e in self.actions.values()):
            raise ValueError("an undo already waits for this run")
        if not original["undo"]:
            raise ValueError("no saved undo")
        answer = self.local.call("undo_plan", orig=ident)
        plan = wire.parse_plan(answer)
        if (plan.facts is None or plan.facts["orig"] != ident or answer.run == "-"
                or answer.run[-8:] != plan.facts["bundle"][:8] or plan.facts["fw_tar"] is not None
                or plan.facts["reviews"] != original["facts"]["reviews"]):
            raise wire.WireError("executor returned a different undo plan")
        self.add("undo", answer.run, plan.facts, f"Undo {ident} as {answer.run}", plan=plan.lines, ticket=ticket)

    @staticmethod
    def args(entry):
        if entry["verb"] == "keep":
            return wire.keep_binding(entry["run"])
        return wire.binding(entry["verb"], entry["facts"] | {"run": entry["run"]})

    def fresh(self, entry):
        if entry["verb"] != "apply":
            return
        facts = entry["facts"]
        try:
            _, review_sha, fw_sha, _ = self.load_review(facts["bundle"])
        except (ValueError, LookupError, av.FileCheck) as e:
            raise wire.WireError("the review or snapshot changed") from e
        if [review_sha] != facts["reviews"] or fw_sha != facts["fw_tar"]:
            raise wire.WireError("the review or framework tar changed")

    def advance(self, entry):
        verb, run, request = (entry[k] for k in ("verb", "run", "request"))
        phase = entry["phase"]
        if phase in ("asking", "ask", "waiting"):
            if self.now() >= entry["made"] + min(PLAN_AGE, self.site.v("approve", "request_life_s")):
                return self.end(entry, "expired", "the plan expired")
        if phase == "ask":
            try:
                self.fresh(entry)
            except wire.WireError as e:
                return self.end(entry, "refused", str(e))
            # If park's reply is lost, never park a second request on restart for the same plan.
            entry["phase"] = "asking"
            self.save()
            plan = entry["plan"] or []
            summary = [entry["title"], f"Review details: {self.pub / (run + '.json')}"]
            if entry["facts"]:
                summary.append(f"Plan SHA-256: {entry['facts']['plan']}")
            summary.extend(wire.public_line(line, 100) or "-" for line in plan[1:-1][:8])
            try:
                result = self.approval.park(wire.DOOR, [wire.ACTIONS[verb]], self.args(entry), summary)
            except door.ParkRefused as e:
                return self.end(entry, "refused", e.reason)
            except door.ParkUnavailable:
                return self.end(entry, "unknown", "approval reply unavailable; no script was sent")
            tier = result.get("tier")
            if result["verdict"] == "refused":
                return self.end(entry, "refused", result["reason"])
            if tier not in tiers.TIERS or tiers.rank(tier) < tiers.rank(wire.MINIMUM[verb]):
                return self.end(entry, "refused", "approval tier refused")
            if result["verdict"] == "run":
                return self.deliver(entry, already_allowed=True)
            entry.update(phase="waiting", request=result["request"], link=result["link"])
            self.save()
            self.publish(entry)
            self.notice("script_approval_waiting", run=run, request=entry["request"])
        elif phase == "asking":
            self.end(entry, "unknown", "approval reply unavailable; no script was sent")
        elif phase == "waiting":
            try:
                result = self.approval.status(request)
            except door.ParkRefused as e:
                return self.end(entry, "refused", e.reason)
            state = result["state"]
            if state in ("granted", "window"):
                self.deliver(entry, window=state == "window")
            elif state in ("expired", "refused", "declined", "used", "unknown"):
                self.end(entry, state, "approval no longer available")
        elif phase in ("sending", "running"):
            self.poll(entry)

    def deliver(self, entry, *, already_allowed=False, window=False):
        verb, run, request = (entry[k] for k in ("verb", "run", "request"))
        try:
            self.fresh(entry)
        except wire.WireError as e:
            return self.end(entry, "refused", str(e))
        entry["sent"] = self.now()
        entry["phase"] = "sending"
        self.save()
        if not already_allowed:
            try:
                result = self.approval.use(request, self.args(entry))
            except door.ParkRefused as e:
                return self.end(entry, "refused", e.reason)
            except door.ParkUnavailable:
                return self.end(entry, "refused", "approval consumption was not confirmed; no script was sent")
            if result.get("ok") is not True:
                return self.end(entry, "refused", "approval was not consumed; no script was sent")
        try:
            answer = self.local.call(verb, run=run, request=None if window else request)
        except wire.WireError:
            # Local delivery may have succeeded before the reply was lost. Status is the only recovery operation.
            self.notice("script_delivery_unknown", run=run)
            return
        if answer.outcome == "refused":
            try:
                answer.require()
            except wire.WireError as e:
                return self.end(entry, "refused", str(e))
        if answer.outcome != ("ok" if verb == "keep" else "started"):
            self.notice("script_delivery_unknown", run=run)
            return
        if verb == "keep":
            self.resolve_block(run, "kept")
            return self.end(entry, "kept")
        entry.update(phase="running", state="running")
        self.save()
        self.publish(entry)
        self.notice("script_started", run=run)

    def resolve_block(self, run, state):
        original = self.actions.get("apply:" + run)
        if original:
            original.update(blocked=None, state=state)
            self.publish(original)

    def poll(self, entry):
        run = entry["run"]
        result = wire.parse_status(self.local.call("status", run=run, offset=entry["offset"]), entry["offset"])
        state = result["state"]
        if entry["verb"] == "keep" and state != "kept":
            return self.end(entry, "unknown", "no confirmed keep; check the original run")
        if state == "planned" and self.now() >= entry["sent"] + START_AGE:
            return self.end(entry, "unknown", "executor did not report a start")
        if state in ("running", "approved"):
            entry["phase"] = "running"
        data = result["data"]
        for line in data.decode("utf-8", "replace").split("\n")[:-1]:
            if re.fullmatch(r"==> [0-9]{1,4}/[0-9]{1,4} .{1,200}", line):
                entry["progress"] = wire.public_line(line)
        if result["waits"]:
            seconds, text = result["waits"][-1]
            entry["progress"] = f"Waiting {seconds}s: {text}"
            self.notice("script_waiting", run=run)
        entry.update(offset=result["offset"], undo=result["undo"],
                     blocked=result["blocked"] if result["blocked"] == run else None, state=state)
        if state in wire.TERMINAL:
            if entry["verb"] == "undo" and state == "done":
                self.resolve_block(entry["facts"]["orig"], "undone")
            elif entry["verb"] == "keep" and state == "kept":
                self.resolve_block(run, "kept")
            return self.end(entry, state)
        self.save()
        self.publish(entry)

    def end(self, entry, state, reason=None):
        entry.update(phase="ended", state=state, reason=reason)
        self.save()
        self.publish(entry)
        self.notice("script_" + state, run=entry["run"], reason=reason)

    def tick(self):
        for entry in tuple(self.actions.values()):
            if entry["phase"] != "ended":
                try:
                    self.advance(entry)
                except (door.ParkUnavailable, wire.WireError) as e:
                    self.log.event("script_poll_unavailable", run=entry["run"], why=type(e).__name__)
        self.scan_inbox()
        self.scan_refusals()
        self.scan_reviews()


def operator_command(site, verb: str, ident: str | None):
    """The unprivileged CLI: write a queue entry, or read the adapter's report."""
    if not site.v("scripts", "enabled"):
        raise ValueError("approve to run is disabled")
    p = paths.table(site)
    if verb == "status":
        if not ident or not (wire.RUN_RE.fullmatch(ident) or UUID_RE.fullmatch(ident)):
            raise ValueError("status needs a run id or a request receipt")
        return (Path(p["RUN_REQUESTS"]) / (ident + ".json")).read_text(encoding="utf-8")
    if verb == "list":
        return "\n".join(sorted(path.stem for path in Path(p["RUN_REQUESTS"]).glob("r*.json")
                                if wire.RUN_RE.fullmatch(path.stem)))
    if verb == "submit":
        if not ident:
            raise ValueError("submit needs a bundle directory")
        queue = Path(p["RUN_REVIEW_QUEUE"])
        disk = script_lint.read_bundle(Path(ident).absolute())
        _, bid = script_lint.check_snapshot(disk, site=site)
        # A hidden working directory keeps the reviewer's scan from seeing a partial submission. The job queue's
        # normal ACL is file-centric; set explicit directory traversal for this one consumer.
        ticket = str(uuid.uuid4())
        tmp = queue / (".new-" + ticket)
        try:
            script_lint.bind_snapshot(disk, tmp, file_mode=0o640, dir_mode=0o750)
            for folder, _dirs, files in os.walk(tmp):
                user = p["RUN_REVIEW_USER"]
                subprocess.run(["/usr/bin/setfacl", "-m", f"u:{user}:rwx", "--", folder], check=True, timeout=5)
                for name in files:
                    subprocess.run(["/usr/bin/setfacl", "-m", f"u:{user}:r", "--", os.path.join(folder, name)],
                                   check=True, timeout=5)
            tmp.rename(queue / ticket)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)
        return f"Submitted {bid} (review receipt {ticket})"
    if ((verb == "check" and wire.hex64(ident))
            or (verb in ("undo", "keep") and ident and wire.RUN_RE.fullmatch(ident))):
        ticket = str(uuid.uuid4())
        write_json(Path(p["RUN_INBOX"]) / f"{ticket}.json", {"verb": verb, "id": ident}, 0o640)
        return f"Queued {verb}; receipt {ticket}"
    raise ValueError("invalid script command or id")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--once", action="store_true")
    cli = ap.parse_args(argv)
    site = config.site()
    if not site.v("scripts", "enabled"):
        return 0
    os.umask(0o027)
    worker = Scripts(site, Path(os.environ["STATE_DIRECTORY"]))
    while True:
        worker.tick()
        if cli.once:
            return 0
        time.sleep(20)


if __name__ == "__main__":
    sys.exit(main())
