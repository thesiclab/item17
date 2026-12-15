#!/usr/bin/env python3
"""Install verified job code through the public approval socket."""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapt.jobs_store_support import (ACTIVE, COMMIT, POINTERS, Layout, Refusal, System, atomic,
                                      check_entry_points, checked_dir, facts, json_bytes, lock, manifests,
                                      mounted_releases, pointer, pointers, read_json, release, row,
                                      set_pointer, sync_dir)
from alert.sender import send_alert
from common import config, door, jobs_tree, paths
from common.jobs_archive import snapshot

DOOR = "jobs-install"
REQUEST = re.compile(r"j[0-9]{14}-[0-9a-f]{8}")
OBJECTS = re.compile(r"([0-9a-f]{40})(?:\.private-([a-z][a-z0-9-]{0,31}))?\.objs")
LIVE = {"reviewing", "parked", "spent", "installing", "busy"}
MAX_LIVE = 8
MAX_SCAN = 64
MAX_STAGING = 256 << 20
PARK_AGE = 4 * 3600
REVIEW_AGE = 7200
WAIT = 1800
KEEP_RELEASES = 10
STATE_LIMIT = 4 << 20


def read_status(layout, *, owner=0):
    try:
        doc = read_json(layout.queue / "status.json", STATE_LIMIT, owner)
        if doc.get("v") == 1 and isinstance(doc.get("requests"), list) and isinstance(doc.get("parts"), dict):
            return doc
    except (OSError, ValueError):
        pass
    return None


def preview(layout, commit, new_release, new_dir, part=None, *, expected_current, owner=0):
    current = pointer(layout.part_store(part), "current")
    if current != expected_current:
        raise Refusal("moved")
    if new_release.commit != commit:
        raise Refusal("release_bad")
    old_path, old = release(layout, part, current, owner)
    ff, _, _ = facts(layout, old, new_release, part, manifests(layout), old_path, Path(new_dir),
                     with_diff=layout.settings["review"])
    return {**ff, "row": row("install", ff)}


class Approval:
    """Open the approval socket only after discarding root and supplementary groups."""

    def __call__(self, operation, **fields):
        if os.geteuid() != 0:
            raise Refusal("park_identity_missing")
        try:
            who = pwd.getpwnam(paths.JOBS_INSTALL_USER)
        except KeyError:
            raise Refusal("park_identity_missing") from None
        if not who.pw_uid:
            raise Refusal("park_identity_missing")
        read_fd, write_fd = os.pipe()
        try:
            pid = os.fork()
        except OSError:
            os.close(read_fd)
            os.close(write_fd)
            raise door.ParkUnavailable("could not start approval client") from None
        if pid == 0:
            try:
                os.close(read_fd)
                try:
                    os.setgroups([])
                    os.setresgid(who.pw_gid, who.pw_gid, who.pw_gid)
                    os.setresuid(who.pw_uid, who.pw_uid, who.pw_uid)
                except OSError:
                    answer = {"error": "identity"}
                else:
                    try:
                        answer = {"answer": getattr(door, operation)(**fields)}
                    except door.ParkRefused:
                        answer = {"error": "refused"}
                    except door.ParkUnavailable:
                        answer = {"error": "unavailable"}
                with os.fdopen(write_fd, "wb") as out:
                    out.write(json_bytes(answer))
            finally:
                os._exit(0)
        os.close(write_fd)
        try:
            with os.fdopen(read_fd, "rb") as reply:
                answer = json.loads(reply.read(door.LINE_MAX * 2))
        except ValueError:
            raise door.ParkUnavailable("invalid approval client response") from None
        finally:
            os.waitpid(pid, 0)
        if answer.get("error") == "identity":
            raise Refusal("park_identity_missing")
        if answer.get("error") == "refused":
            raise door.ParkRefused("refused")
        if "answer" not in answer:
            raise door.ParkUnavailable("approval service unavailable")
        return answer["answer"]


@dataclass
class InstallPart:
    path: Path
    tree: jobs_tree.Release
    old_path: Path | None
    old: jobs_tree.Release | None


class Installer:
    def __init__(self, layout, *, system=None, approve=None, send=send_alert, owner=0, queue_gid=None,
                 part_groups=None, reviewer=None, clock=time.time, wait=WAIT):
        self.p = layout
        self.system = system or System(proc=layout.proc)
        self.approve = approve or Approval()
        self.send = send
        self.owner = owner
        self.queue_gid = queue_gid
        self.part_groups = part_groups if part_groups is not None else {}
        self.reviewer = reviewer
        self.clock = clock
        self.wait = wait
        self.state_file = layout.state / "state.json"
        self.records = layout.state / "records"
        self.log_file = layout.state / "log.jsonl"

    def load(self):
        checked_dir(self.p.state, self.owner, 0o700)
        try:
            self.state = read_json(self.state_file, STATE_LIMIT, self.owner)
        except FileNotFoundError:
            self.state = {"v": 1, "requests": {}, "last": None, "refusals": {}}
        if self.state.get("v") != 1:
            raise Refusal("state_bad")

    def save(self):
        records = self.state["requests"]
        finished = sorted(rid for rid, r in records.items() if r["state"] not in LIVE)
        for rid in finished[:-200]:
            del records[rid]
        atomic(self.state_file, json_bytes(self.state))

    def log(self, event, **fields):
        try:
            if self.log_file.stat().st_size >= 4 << 20:
                os.replace(self.log_file, self.log_file.with_suffix(".jsonl.1"))
        except FileNotFoundError:
            pass
        with self.log_file.open("ab") as out:
            out.write(json_bytes({"event": event, "time": int(self.clock()), **fields}))

    def refuse_intake(self, reason):
        counts = self.state["refusals"]
        counts[reason] = counts.get(reason, 0) + 1

    def alert(self, **counts):
        try:
            self.send({"kind": "check", "unit": f"{self.p.site.prefix}-jobs-install.service", "counts": counts})
        except (OSError, ValueError):
            self.log("alert_unavailable")

    def status(self):
        checked_dir(self.p.queue, self.owner, 0o3770, self.queue_gid)
        data = {"v": 1, "requests": [], "refusals": self.state["refusals"], "parts": {}}
        for name in self.p.settings["private_parts"]:
            try:
                commit = pointer(self.p.part_store(name), "current")
            except Refusal:
                commit = None
            data["parts"][name] = {"current": commit}
        records = self.state["requests"]
        for rid in sorted(records, reverse=True)[:20]:
            rec = records[rid]
            keys = ("id", "kind", "from", "to", "state", "reason", "row", "link")
            out = {k: rec[k] for k in keys if k in rec}
            if rec["part"]:
                out["part"] = rec["part"]
                if out.get("reason"):
                    out["reason"] = "see_private_record"
            else:
                out["classes"] = rec.get("facts", {}).get("classes", [])
                if "diag" in rec:
                    out["diag"] = rec["diag"]
            data["requests"].append(out)
        atomic(self.p.queue / "status.json", json_bytes(data), mode=0o640, group=self.queue_gid)

    def finish(self, rec, state, reason=None):
        rec.update(state=state, reason=reason)
        self.save()
        self.log(state, request=rec["id"], reason=reason)
        self.records.mkdir(mode=0o700, exist_ok=True)
        atomic(self.records / (rec["id"] + ".json"), json_bytes(rec))
        for path in sorted(self.records.glob("*.json"))[:-500]:
            path.unlink()
        if state not in LIVE:
            self.clean_input(rec)
            stage = self.staged(rec)
            if stage is not None and stage.exists():
                shutil.rmtree(stage)

    def group(self, part):
        if not part:
            return None
        if part not in self.p.settings["private_parts"]:
            raise Refusal("bad_name")
        if part not in self.part_groups:
            try:
                self.part_groups[part] = grp.getgrnam("job-" + part).gr_gid
            except KeyError:
                raise Refusal("no_store") from None
        return self.part_groups[part]

    def store(self, part):
        group = self.group(part)
        store = self.p.part_store(part)
        if part:
            checked_dir(self.p.private_store, self.owner, 0o755)
        for p, mode in ((store, 0o750 if part else 0o755),
                        (store / "releases", 0o750 if part else 0o755), (store / "staging", 0o700)):
            checked_dir(p, self.owner, mode, group if p.name != "staging" else None)
        return store

    def get_release(self, part, commit):
        return release(self.p, part, commit, self.owner, self.group(part))

    def staged(self, rec):
        if rec["kind"] == "install":
            return self.p.part_store(rec["part"]) / "staging" / rec["id"]
        return None

    def clean_input(self, rec):
        if rec.get("input"):
            (self.p.review_in / (rec["input"] + ".json")).unlink(missing_ok=True)

    def new(self, kind, part, *, source="queue"):
        now = int(self.clock())
        rid = "j" + time.strftime("%Y%m%d%H%M%S", time.gmtime(now)) + "-" + secrets.token_hex(4)
        return {"id": rid, "kind": kind, "state": "reviewing", "part": part, "source": source,
                "created": now, "renewed": now, "retried": False}

    def room(self, size=0):
        live = [r for r in self.state["requests"].values() if r["state"] in LIVE]
        if len(live) >= MAX_LIVE or size + sum(r.get("size", 0) for r in live) > MAX_STAGING:
            raise Refusal("too_many")
        return live

    def prepare(self, rec, old_path, old, new_path, new):
        part = rec["part"]
        staged = self.staged(rec) is not None
        if part:
            self.store(None)
            _, public = self.get_release(None, pointer(self.p.store, "current"))
            if public is None:
                raise Refusal("no_store")
            rec["public_pin"] = {"from": public.commit, "to": public.commit, "tree_sha256": public.tree_sha256}
        ff, diff, opaque = facts(self.p, old, new, part, manifests(self.p), old_path, new_path,
                                 with_diff=staged and self.p.settings["review"])
        rec.update({"from": old.commit if old else None, "base_sha256": old.tree_sha256 if old else None,
                    "to": new.commit, "tree_sha256": new.tree_sha256, "facts": ff, "row": row(rec["kind"], ff),
                    "size": sum(e[2] for e in new.files.values()) if staged else 0})
        if staged and self.p.settings["review"]:
            self.review_input(rec, diff, opaque)
        ff.pop("paths")
        self.state["requests"][rec["id"]] = rec
        self.save()
        self.log("staged", request=rec["id"], kind=rec["kind"], row=rec["row"])

    def review_input(self, rec, diff, opaque):
        part = rec["part"]
        checked_dir(self.p.review_in, self.owner, 0o755)
        ff = rec["facts"]
        details = {k: rec[k] for k in ("from", "to", "tree_sha256")}
        details.update(paths=ff["paths"], affected=ff["classes"], long_running=ff["long_running"],
                       watch=ff["watch"], watch_why=ff["watch_why"], opaque=opaque)
        if part:
            if self.reviewer is None:
                raise Refusal("review_identity_missing")
            details["private"] = part
        data = json_bytes({"v": 1, "kind": "jobs-diff-private" if part else "jobs-diff", "request": rec["id"],
                           "facts": details, "diff": diff})
        if len(data) > STATE_LIMIT:
            raise Refusal("too_big")
        rec["input"] = hashlib.sha256(data).hexdigest()
        atomic(self.p.review_in / (rec["input"] + ".json"), data,
               mode=0o640 if part else 0o644, group=self.reviewer[1] if part else None)

    def review(self, rec):
        if not rec.get("input"):
            return "skipped" if rec["kind"] != "rollback" else "not needed"
        if self.reviewer is None:
            return None
        iid, part = rec["input"], rec["part"]
        folder = self.p.review_private_out if part else self.p.review_out
        kind = "jobs-diff-private" if part else "jobs-diff"
        try:
            verdict = read_json(folder / (iid + ".json"), 64 << 10, self.reviewer[0])
        except (OSError, ValueError):
            return None
        if (type(verdict.get("v")) is not int or verdict["v"] != 1 or verdict.get("kind") != kind or
                verdict.get("input") != iid or verdict.get("verdict") not in ("ok", "fail", "pass", "block")):
            return None
        return "BLOCK" if rec["facts"]["opaque"] or verdict["verdict"] in ("fail", "block") else "ok"

    def ensure_new(self, part, commit, live):
        if any(r.get("part") == part and r.get("to") == commit for r in live):
            raise Refusal("already_parked")
        if pointer(self.p.part_store(part), "current") == commit:
            raise Refusal("nothing_new")

    def objects(self, file, commit, part):
        live = self.room(file.lstat().st_size)
        store = self.store(part)
        self.ensure_new(part, commit, live)
        old_path, old = self.get_release(part, pointer(store, "current"))
        rec = self.new("install", part)
        stage = self.staged(rec)
        try:
            remaining = MAX_STAGING - sum(r.get("size", 0) for r in live)
            objects = jobs_tree.load_objects(file, max_bytes=min(64 << 20, remaining))
            new = jobs_tree.build_tree(objects, commit, old.commit if old else None, stage,
                                       run_id=rec["id"], private=bool(part), group=self.group(part))
            if sum(entry[2] for entry in new.files.values()) > remaining:
                raise Refusal("too_many")
            self.prepare(rec, old_path, old, stage, new)
        except (OSError, Refusal, jobs_tree.TreeRefused):
            if rec["id"] not in self.state["requests"]:
                self.clean_input(rec)
                if stage.exists():
                    shutil.rmtree(stage)
            raise

    def released(self):
        store = self.store(None)
        live = self.room()
        rec = self.new("install", None, source="release")
        stage = self.staged(rec)
        try:
            got = snapshot(self.p.spool, stage, pwd.getpwnam("job-jobs-release").pw_uid,
                           self.p.settings["repository"], self.p.settings["release_tag_re"])
            if got is None:
                return
            commit, tree = got
            self.ensure_new(None, commit, live)
            if sum(entry[2] for entry in tree.files.values()) + sum(r.get("size", 0) for r in live) > MAX_STAGING:
                raise Refusal("too_many")
            old_path, old = self.get_release(None, pointer(store, "current"))
            self.prepare(rec, old_path, old, stage, tree)
        except BaseException:
            if rec["id"] not in self.state["requests"]:
                self.clean_input(rec)
                if stage.exists():
                    shutil.rmtree(stage)
            raise

    def rollback(self):
        live = self.room()
        last = self.state["last"]
        if not last or last.get("rolled_back") or any(r["kind"] == "rollback" for r in live):
            raise Refusal("rollback_refused")
        part = last["part"]
        store = self.store(part)
        old_commit, new_commit = pointer(store, "current"), pointer(store, "previous")
        if old_commit != last["to"] or not new_commit or new_commit != last["from"]:
            raise Refusal("rollback_refused")
        old_path, old = self.get_release(part, old_commit)
        new_path, new = self.get_release(part, new_commit)
        rec = self.new("rollback", part)
        rec["reverses"] = last["id"]
        rec["pointers"] = self.pointer_snapshot()
        self.prepare(rec, old_path, old, new_path, new)

    def pointer_snapshot(self):
        return {name: {k: pointer(self.p.part_store(name or None), k) for k in ("current", "previous")}
                for name in ("", *self.p.settings["private_parts"])}

    def retry(self, rid):
        rec = self.state["requests"].get(rid)
        if not rec or rec["state"] != "busy" or rec["retried"]:
            raise Refusal("retry_refused")
        rec.update(state="reviewing", renewed=int(self.clock()), retried=True, reason=None)
        for name in ("approval", "link", "diag"):
            rec.pop(name, None)
        self.save()

    def intake(self):
        checked_dir(self.p.queue, self.owner, 0o3770, self.queue_gid)
        touched = 0
        with os.scandir(self.p.queue) as entries:
            for entry in entries:
                name = entry.name
                if not name.endswith((".objs", ".request", ".retry")):
                    continue
                file = Path(entry.path)
                try:
                    if match := OBJECTS.fullmatch(name):
                        self.objects(file, *match.groups())
                    else:
                        st = file.lstat()
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size:
                            raise Refusal("file_unsafe")
                        if name == "rollback.request":
                            self.rollback()
                        elif name.endswith(".retry") and REQUEST.fullmatch(file.stem):
                            self.retry(file.stem)
                        else:
                            raise Refusal("bad_name")
                except (Refusal, jobs_tree.TreeRefused) as exc:
                    self.refuse_intake(exc.reason)
                except OSError:
                    self.refuse_intake("file_unsafe")
                try:
                    file.unlink(missing_ok=True)
                except IsADirectoryError:
                    # Never recurse into a queue writer's directory.
                    try:
                        file.rmdir()
                    except OSError:
                        pass
                touched += 1
                if touched == MAX_SCAN:
                    break
        if touched:
            self.save()
            now = int(self.clock())
            if now - self.state.get("last_refusal_log", 0) >= 3600 and self.state["refusals"]:
                self.log("intake_refused", counts=self.state["refusals"])
                self.state["last_refusal_log"] = now
                self.save()

    def args(self, rec):
        fields = {k: rec[k] for k in ("from", "to", "tree_sha256")}
        part = rec["part"]
        args = dict(rec["public_pin"]) if part else fields
        args["private"] = dict(fields, name=part) if part else None
        return args

    def summary(self, rec):
        ff = rec["facts"]
        start = "Roll back" if rec["kind"] == "rollback" else "Install"
        what = "private part " + rec["part"] if rec["part"] else "job code"
        base = rec["from"][:7] if rec["from"] else "empty store"
        names = ", ".join(ff["classes"][:3]) or "none"
        if len(ff["classes"]) > 3:
            names += f" (+{len(ff['classes']) - 3})"
        first = f"{start} {what} {rec['to'][:7]} (from {base}): {sum(ff['counts'].values())} files"
        second = f"Classes: {names}" + ("; WATCH" if rec["row"] == "jobs-install-watch" else "")
        third = "Review: " + rec["review"] + (f"; opaque: {ff['opaque']} files" if ff["opaque"] else "")
        third += "; Source: " + ("release handoff" if rec["source"] == "release" else "local staging")
        return door.summary([first[:120], second[:120], third[:120]])

    def park(self, rec):
        age = self.clock() - rec["renewed"]
        if "review" not in rec:
            verdict = self.review(rec)
            if age >= REVIEW_AGE and rec.get("input"):
                self.finish(rec, "expired", "reviews_missing")
                return
            if verdict is None:
                return
            rec["review"] = verdict
            if verdict == "BLOCK":
                rec["row"] = "jobs-install-watch"
        digest = door.args_sha256(DOOR, rec["kind"], self.args(rec))
        rec["args_sha256"] = digest
        rec["summary"] = self.summary(rec)
        answer = self.approve("park", door=DOOR, actions=[rec["row"]], args_sha256=digest, summary=rec["summary"])
        watch = rec["row"] == "jobs-install-watch"
        if answer["verdict"] == "park" and (not watch or answer["tier"] == "touch"):
            rec.update(state="parked", approval=answer["request"], link=answer["link"], reason=None)
            self.save()
            self.clean_input(rec)
        elif (answer["verdict"] == "run" and not watch and answer["tier"] == "window" and rec["review"] != "BLOCK"):
            self.spend(rec, use=False)
        else:
            self.finish(rec, "refused", "park_refused")

    def status_approval(self, rec):
        state = self.approve("status", request=rec["approval"])["state"]
        if state == "granted" or (state == "window" and rec["row"] != "jobs-install-watch" and rec["review"] != "BLOCK"):
            self.spend(rec, use=True)
        elif state == "expired":
            self.finish(rec, "expired", "grant_expired")
        elif state in ("refused", "declined", "used", "unknown", "window"):
            self.finish(rec, "refused", "park_refused")

    def spend(self, rec, *, use):
        # If the process dies before or during use, a later pass cannot spend that approval again.
        rec["state"] = "spent"
        self.save()
        if use:
            try:
                self.approve("use", request=rec["approval"], args_sha256=rec["args_sha256"])
            except (door.ParkUnavailable, Refusal):
                self.finish(rec, "refused", "use_refused")
                return
        try:
            with lock(self.p.lock, self.owner, wait=self.wait):
                self.activate(rec)
        except (Refusal, jobs_tree.TreeRefused) as exc:
            if rec["state"] == "installing":
                raise
            self.finish(rec, "busy" if exc.reason == "busy" else "refused", exc.reason)

    def recheck(self, rec):
        part = rec["part"]
        store = self.store(part)
        if pointer(store, "current") != rec["from"]:
            raise Refusal("moved")
        if rec["kind"] == "rollback":
            last = self.state["last"]
            if (not last or last["id"] != rec["reverses"] or last.get("rolled_back") or
                    self.pointer_snapshot() != rec["pointers"]):
                raise Refusal("moved")
        old_path, old = self.get_release(part, rec["from"])
        if (old.tree_sha256 if old else None) != rec["base_sha256"]:
            raise Refusal("changed")
        if part:
            pin = rec["public_pin"]
            if pointer(self.p.store, "current") != pin["from"]:
                raise Refusal("moved")
            _, public = self.get_release(None, pin["from"])
            if public.tree_sha256 != pin["tree_sha256"]:
                raise Refusal("changed")
        stage = self.staged(rec)
        if stage is not None and rec.get("published"):
            stage = None
        if stage is None:
            path, new = self.get_release(part, rec["to"])
        else:
            path = stage
            try:
                new = jobs_tree.verify_release(path, owner_uid=self.owner, private=bool(part), group=self.group(part))
            except jobs_tree.TreeRefused:
                raise Refusal("changed") from None
        if new.commit != rec["to"] or new.tree_sha256 != rec["tree_sha256"]:
            raise Refusal("changed")
        return store, InstallPart(path, new, old_path, old)

    def activate(self, rec):
        store, prepared = self.recheck(rec)
        part = rec["part"]
        classes = manifests(self.p)
        ff, _, _ = facts(self.p, prepared.old, prepared.tree, part, classes, prepared.old_path, prepared.path,
                         with_diff=False)
        fresh_row = "jobs-install-watch" if rec["review"] == "BLOCK" else row(rec["kind"], ff)
        if (fresh_row != rec["row"] or ff["classes"] != rec["facts"]["classes"] or
                ff["long_running"] != rec["facts"]["long_running"]):
            raise Refusal("reclassified")
        affected = [classes[n] for n in rec["facts"]["classes"]]
        candidates = {part or "": prepared.path}
        # An unaffected private store must also have a valid candidate if an affected TEST binds it.
        others = {m.private_code for m in affected if m.private_code and m.private_code != part}
        if part:
            others.add("")
        for name in sorted(others):
            other = self.store(name or None)
            commit = pointer(other, "current")
            if commit is None or pointer(other, "candidate") != commit:
                raise Refusal("code_roots_missing")
            candidates[name], _ = self.get_release(name or None, commit)
        check_entry_points(self.p, affected, candidates)
        tests = {m.test_unit: m.runtime_max_sec + 60 for m in affected}
        daemons = {}
        for m in affected:
            if m.long_running and self.system.show(m.unit).get("ActiveState") in ACTIVE:
                daemons[m.unit] = m.private_code
        self.system.check_bindings(affected, self.p)
        self.system.idle(sorted({u for m in affected for u in m.units if u not in daemons}), self.wait)
        target = store / "releases" / rec["to"]
        if os.path.lexists(target):
            _, existing = self.get_release(part, rec["to"])
            if existing.tree_sha256 != rec["tree_sha256"]:
                raise Refusal("changed")
        elif self.staged(rec) is not None:
            os.rename(prepared.path, target)
            sync_dir(target.parent)
            sync_dir(prepared.path.parent)
        rec["published"] = True
        old = pointers(store)
        rec.update(state="installing", activation={"old": old, "tests": sorted(tests), "daemons": daemons,
                                                   "phase": "testing", "cause": "interrupted"})
        self.save()
        set_pointer(store, "candidate", rec["to"])
        failure = "test_failed"
        try:
            for unit, timeout in tests.items():
                diag = self.system.test(unit, timeout)
                if diag:
                    rec["diag"] = [diag]
                    raise Refusal("test_failed")
            rec["activation"]["phase"] = "switching"
            self.save()
            failure = "restart_failed"
            set_pointer(store, "previous", old["current"])
            set_pointer(store, "current", rec["to"])
            failed = self.restart(daemons)
            if failed:
                rec["diag"] = failed
                raise Refusal(failure)
        except (Refusal, OSError, subprocess.SubprocessError) as exc:
            rec["activation"]["cause"] = "busy" if isinstance(exc, Refusal) and exc.reason == "busy" else failure
            self.save()
            self.restore(rec)
            return
        rec["activation"]["phase"] = "done"
        self.save()
        self.installed(rec)
        self.prune()

    def expected(self, private):
        expected = {self.p.run: pointer(self.p.store, "current")}
        if private:
            expected[self.p.run + "/" + private] = pointer(self.p.part_store(private), "current")
        if not all(expected.values()):
            raise Refusal("release_bad")
        return expected

    def restart(self, daemons):
        failures = []
        for unit, private in sorted(daemons.items()):
            try:
                info = self.system.restart(unit, self.expected(private))
            except (Refusal, OSError, subprocess.SubprocessError):
                info = System.diag(unit, {}, "restart_failed")
            if info:
                failures.append(info)
        return failures

    def installed(self, rec):
        if rec["kind"] == "rollback":
            self.state["last"]["rolled_back"] = True
        else:
            self.state["last"] = {k: rec[k] for k in ("id", "part", "from", "to")}
        rec.pop("activation", None)
        self.finish(rec, "installed")
        self.alert(jobs_installed=1)

    def restore(self, rec):
        activation = rec["activation"]
        if activation["phase"] == "done":
            self.installed(rec)
            return
        if any(self.system.show(unit).get("ActiveState") in ACTIVE for unit in activation["tests"]):
            if not activation.get("waiting"):
                activation["waiting"] = True
                self.save()
                self.alert(jobs_test_stuck=1)
            return
        store = self.store(rec["part"])
        for k in POINTERS:
            set_pointer(store, k, activation["old"][k])
        if activation["phase"] == "switching":
            failed = self.restart(activation["daemons"])
            if failed:
                if not activation.get("restore_bad"):
                    activation["restore_bad"] = True
                    rec.setdefault("diag", []).extend(failed)
                    self.save()
                    self.alert(jobs_restore_bad=1)
                return
        why = activation["cause"]
        rec.pop("activation", None)
        self.finish(rec, "busy" if why == "busy" else "failed", why)
        if why != "busy":
            self.alert(jobs_install_failed=1)

    def prune(self):
        mounted = mounted_releases(self.p.proc)
        for part in (None, *self.p.settings["private_parts"]):
            try:
                store = self.store(part)
            except Refusal:
                continue
            keep = set(pointers(store).values()) | mounted.keys()
            keep |= {r["to"] for r in self.state["requests"].values() if r["state"] in LIVE and r["part"] == part}
            releases = [(st.st_mtime_ns, p) for p in (store / "releases").iterdir()
                        if COMMIT.fullmatch(p.name) and stat.S_ISDIR((st := p.lstat()).st_mode) and st.st_uid == self.owner]
            for _, path in sorted(releases, reverse=True)[KEEP_RELEASES:]:
                if path.name not in keep:
                    shutil.rmtree(path)
            sync_dir(store / "releases")

    def sweep_staging(self):
        live = {rec["id"] for rec in self.state["requests"].values() if rec["state"] in LIVE}
        for part in (None, *self.p.settings["private_parts"]):
            try:
                staging = self.store(part) / "staging"
            except Refusal:
                continue
            for path in staging.iterdir():
                if REQUEST.fullmatch(path.name) and path.name not in live and path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)

    def run(self, *, from_release=False):
        if not self.p.settings["enabled"]:
            raise Refusal("disabled")
        with lock(self.p.lock.with_name("jobs-store.lock"), self.owner, wait=self.wait):
            self.load()
            for rec in list(self.state["requests"].values()):
                if rec["state"] == "installing":
                    with lock(self.p.lock, self.owner, wait=self.wait):
                        self.restore(rec)
                elif rec["state"] == "spent":
                    self.finish(rec, "refused", "interrupted")
                elif rec["state"] == "busy" and self.clock() - rec["renewed"] >= PARK_AGE:
                    self.finish(rec, "expired", "busy")
            if any(r["state"] == "installing" for r in self.state["requests"].values()):
                self.status()
                return
            active_inputs = {r.get("input") for r in self.state["requests"].values() if r["state"] == "reviewing"}
            for path in self.p.review_in.glob("*.json"):
                if re.fullmatch(r"[0-9a-f]{64}", path.stem) and path.stem not in active_inputs:
                    path.unlink(missing_ok=True)
            self.sweep_staging()
            if from_release:
                try:
                    self.released()
                except Refusal as exc:
                    if exc.reason not in ("already_parked", "nothing_new"):
                        raise
            self.intake()
            for rec in list(self.state["requests"].values()):
                try:
                    if rec["state"] == "reviewing":
                        if self.clock() - rec["renewed"] >= PARK_AGE:
                            self.finish(rec, "expired", "park_unavailable")
                        else:
                            self.park(rec)
                    elif rec["state"] == "parked":
                        self.status_approval(rec)
                except door.ParkRefused:
                    self.finish(rec, "refused", "park_refused")
                except door.ParkUnavailable:
                    if self.clock() - rec["renewed"] >= PARK_AGE:
                        self.finish(rec, "expired", "park_unavailable")
                except Refusal as exc:
                    if rec["state"] == "installing":
                        raise
                    self.finish(rec, "refused", exc.reason)
                if rec["state"] == "installing":
                    break
            self.status()


def init_private(installer):
    """Create group-readable private stores once the corresponding class groups exist."""
    p = installer.p
    if not p.settings["private_parts"]:
        return
    p.private_store.mkdir(mode=0o755, exist_ok=True)
    checked_dir(p.private_store, installer.owner, 0o755)
    for part in p.settings["private_parts"]:
        store, group = p.part_store(part), installer.group(part)
        for path, mode in ((store, 0o750), (store / "releases", 0o750), (store / "staging", 0o700)):
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                checked_dir(path, installer.owner, mode, group if path.name != "staging" else None)
            else:
                if path.name != "staging":
                    os.chown(path, -1, group)
                path.chmod(mode)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("run", "release", "init-private"))
    parser.add_argument("--site", metavar="FILE")
    args = parser.parse_args(argv)
    if args.site:
        config.use(args.site)
    if os.geteuid() != 0:
        parser.error("the installer must run as root")
    try:
        p = Layout()
        if not p.settings["enabled"]:
            raise Refusal("disabled")
        try:
            reviewer = pwd.getpwnam("job-script-review") if p.settings["review"] else None
        except KeyError:
            reviewer = None
        installer = Installer(p, queue_gid=grp.getgrnam("q-" + paths.JOBS_INSTALL_USER).gr_gid,
                              reviewer=(reviewer.pw_uid, reviewer.pw_gid) if reviewer else None)
        if args.operation == "init-private":
            init_private(installer)
        else:
            if args.operation == "release" and not p.settings["repository"]:
                raise Refusal("repository_missing")
            installer.run(from_release=args.operation == "release")
    except (OSError, ValueError, KeyError, Refusal, jobs_tree.TreeRefused, subprocess.SubprocessError) as exc:
        print(f"{DOOR}: {getattr(exc, 'reason', type(exc).__name__)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
