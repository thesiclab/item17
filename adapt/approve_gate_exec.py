"""The root executor's gate: window, grants, tier list, keys, and lock up (docs/approve.md).

Mixed into adapt/approve_exec.Executor, so it shares the one state lock, the verifier wrapper (clone signal) and
the config. Verbs (one call each, from the approval service in the same root process):

  gate          envelope (record v2 of a gate kind + proof): touch -> grants/<request>.json; window-open ->
                window.json (now + window_s); tier-change -> tiers.json (loosen, never a fixed row); key-add ->
                approvers.json (through the enrolment module); key-remove -> revoked.json and approvers.json;
                sas-on -> start the local Sas service
  lock_up       no proof (it only removes power): under the state lock, lockup.json is written before closing the
                window; every approval made before `at` is refused from then on (a record at commit, a grant at
                spend, the window as the doors read it). Only then, with the lock released, is Sas Mode turned off
  sas_off       no proof: turn Sas Mode off without touching the window or grants
  tier_tighten  no proof (it only removes power): one row gets stricter
  grant_use     a door spends a grant once (tiers_decide.grant_matches decides whether it matches)
  gate_state    read for the operator, plus housekeeping: an expired window is closed here

Gate state lives in /var/lib/<prefix>-approve/gate (root 0755; files root 0644, canonical JSON, written atomically)
so the doors and the session hook (other uids) can read it; only this process writes it. The tier list is
/etc/<prefix>/approve/tiers.json.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess

from adapt import approve_operator_wire as operator_wire
from common import approve_canon as canon
from common import approve_enroll as enroll
from common import approve_verify as av
from common import tiers as tiersmod
from common import tiers_decide
from sasmode import ceremony as sas_ceremony, service as sas_service

BY_RE = re.compile(r"^[a-z0-9-]{1,32}$")
GATE_FILE_MAX = 64 * 1024
GRANT_KEEP_S = 7 * 86400

GATE_HEADERS = {
    "gate": {"v", "verb", "envelope_bytes"},
    "lock_up": {"v", "verb", "by"},
    "sas_off": {"v", "verb"},
    "tier_tighten": {"v", "verb", "row", "to", "by"},
    "tier_status": {"v", "verb"},
    "grant_use": {"v", "verb", "request", "args_sha256"},
    "gate_state": {"v", "verb"},
}


def check_gate_header(h: dict, refuse) -> None:
    """The fields only the gate verbs carry (approve_exec.check_header calls this for them)."""
    if "by" in h and not (isinstance(h["by"], str) and BY_RE.fullmatch(h["by"])):
        raise refuse("bad_shape", "header by")
    if "row" in h and not (isinstance(h["row"], str) and av.ROW_RE.fullmatch(h["row"])):
        raise refuse("bad_shape", "header row")
    if "to" in h and h["to"] not in av.TIERS:
        raise refuse("bad_shape", "header to")
    if "from" in h and h["from"] not in av.TIERS:
        raise refuse("bad_shape", "header source tier")
    if "request" in h and not (isinstance(h["request"], str) and av.REQUEST_RE.fullmatch(h["request"])):
        raise refuse("bad_shape", "header request")
    if "args_sha256" in h and not av._hex64(h["args_sha256"]):
        raise refuse("bad_shape", "header args_sha256")


def _peek(env: bytes) -> dict:
    """The record's kind and subject before verification (only to choose what to expect; verify parses again)."""
    try:
        d = canon.parse(bytes(env))
        rec = d["record"]
        return {"kind": rec["kind"], "subject": rec["subject"], "target": rec["target_credential"]}
    except (canon.CanonError, KeyError, TypeError):
        return {"kind": None, "subject": None, "target": None}


def read_gate_file(path: str, owner_uid: int) -> dict:
    """The shared checked read of one gate state file (this executor's _gate_read and adapt/approve_gate.py's
    Gate): opened with O_NOFOLLOW, nonblocking, a regular file with one link, owned by owner_uid, mode 0644, at
    most GATE_FILE_MAX, canonical JSON and an object. Missing: FileNotFoundError (the caller decides what that
    means); every other defect: ValueError (canon.CanonError is one) or OSError. Never returns None."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner_uid or \
                stat.S_IMODE(st.st_mode) != 0o644 or st.st_size > GATE_FILE_MAX:
            raise ValueError(f"{os.path.basename(path)}: owner, mode or size")
        data = os.read(fd, GATE_FILE_MAX + 1)
    finally:
        os.close(fd)
    doc = canon.parse_canonical(data)
    if not isinstance(doc, dict):
        raise ValueError(f"{os.path.basename(path)}: not a JSON object")
    return doc


def _grant_before_lockup(g: dict, lk: int | None) -> bool:
    """This grant was made at or before the last lock up, or its `granted` is malformed. A grant and a
    lock up in the same second count as before: both run under the state lock, but the clock steps once a second,
    so the order inside a step is unknown (fail closed)."""
    return lk is not None and (type(g.get("granted")) is not int or g["granted"] <= lk)


class GateExec:
    """Mixin: needs self.p (Paths with gate_dir, tiers, master, master_attempts, approvers), self.owner (the uid
    that owns the tier list: root), self.state, self.now(), self.ev(), self.alert(), self._config(), self._verify(),
    self._commit(), self._start_sas(), self.sas_lifecycle, and the module's Refuse (self.R)."""

    # -------------------------------------------------------------- files

    def _gate_path(self, *names: str) -> str:
        return os.path.join(self.p.gate_dir, *names)

    def _gate_read(self, path: str):
        """A gate file written by this process, through read_gate_file: missing -> None, any defect -> bad_shape
        (fail closed)."""
        try:
            return read_gate_file(path, os.geteuid())
        except FileNotFoundError:
            return None
        except (ValueError, OSError):
            raise self.R("bad_shape", f"{os.path.basename(path)} unreadable, wrong owner or mode, "
                                      f"or not canonical JSON") from None

    def _gate_write(self, lock, path: str, doc: dict) -> None:
        if lock is None or not lock.held:
            raise self.R("bad_shape", "gate state written without the lock")
        self._pub_atomic(path, canon.canonical(doc))

    def _pub_atomic(self, path: str, data: bytes) -> None:
        d = os.path.dirname(path)
        tmp = os.path.join(d, f".{os.path.basename(path)}.tmp.{os.getpid()}")
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
        try:
            os.fchmod(fd, 0o644)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def _gate_remove(self, lock, path: str) -> bool:
        if lock is None or not lock.held:
            raise self.R("bad_shape", "gate state removed without the lock")
        try:
            os.unlink(path)
        except FileNotFoundError:
            return False
        dfd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        try:          # a lock up that was answered survives a crash
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return True

    def _gate_dirs(self) -> None:
        for d in (self.p.gate_dir, self._gate_path("grants")):
            try:
                st = os.lstat(d)
            except FileNotFoundError:
                os.mkdir(d, 0o755)
                os.chmod(d, 0o755)
                continue
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o755:
                raise self.R("bad_shape", f"{d} is not a root 0755 folder")

    def _tiers(self) -> dict:
        try:
            return tiersmod.read(self.p.tiers, self.owner)
        except tiersmod.TierError as e:
            raise self.R("bad_shape", f"tiers.json: {e.detail or e.reason}") from None

    def _tiers_write(self, doc: dict) -> None:
        self._pub_atomic(self.p.tiers, tiersmod.dumps(doc))

    @staticmethod
    def _by(v: av.Verified) -> str:
        return "master" if v.proof == "master" else f"touch:{v.credential.label}"

    # -------------------------------------------------------------- the recovery phrase

    def _master_check(self, v: av.Verified) -> None:
        """Before commit, inside the state lock. Every wrong try alerts."""
        if v.proof != "master":
            return
        try:
            enroll.master_check(self.p.master, self.p.master_attempts, v.master_password, self.now())
        except enroll.EnrollRefused as e:
            reason = e.reason if e.reason in ("master_wrong", "master_locked", "master_unset", "master_spent") \
                else "master_wrong"
            self.ev("exec_master", ok=False, reason=reason, record_kind=v.record["kind"])
            if reason in ("master_wrong", "master_locked"):
                self.alert({reason: 1})
            raise self.R(reason, "recovery phrase refused") from None

    def _master_spend(self, v: av.Verified) -> None:
        """Before the commit that uses the recovery phrase: spent first (a new one is made at the terminal). A spend
        that fails refuses the whole approval, so a used phrase can never stay valid."""
        if v.proof != "master":
            return
        try:
            enroll.master_spend(self.p.master, self.now(), v.record["kind"])
        except (enroll.EnrollRefused, OSError) as e:
            self.ev("exec_master_spend_failed", why=type(e).__name__)
            raise self.R("not_eligible", "the recovery phrase could not be marked spent: nothing done") from None

    def _lockup_at(self) -> int | None:
        """The last lock up's `at`, or None when there is no lockup.json. A marker that is present but has no int
        `at` (a string, null, true: bool is not an int here) refuses bad_shape, like any unreadable marker."""
        lk = self._gate_read(self._gate_path("lockup.json"))
        if lk is None:
            return None
        if type(lk.get("at")) is not int:
            raise self.R("bad_shape", "lockup.json has no int at")
        return lk["at"]

    def _before_lockup(self, v: av.Verified) -> None:
        """Lock up revokes every approval signed before it: a record issued at or before the last lock up is refused,
        whatever its kind, so a touch made before the operator left cannot land after they locked up."""
        lk = self._lockup_at()
        if lk is not None and v.record["issued"] <= lk:
            raise self.R("expired", "signed before the last lock up")

    def _master_state(self) -> dict | None:
        try:
            ms = enroll.master_status(self.p.master, self.p.master_attempts, self.now())
        except (enroll.EnrollRefused, OSError):
            return None
        return {"set": bool(ms.set), "created": ms.created, "spent_at": ms.spent_at,
                "locked_until": int(ms.locked_until)}

    # -------------------------------------------------------------- gate: one verified record

    def v_gate(self, h: dict, env: bytes) -> tuple[list[str], int]:
        c = self._config()
        pk = _peek(env)
        kind = pk["kind"]
        if kind not in av.GATE_KINDS:
            raise self.R("bad_shape", "not a gate record")
        self._gate_dirs()
        expect = av.Expect()
        if kind == "tier-change":
            subj = pk["subject"] if isinstance(pk["subject"], dict) else {}
            r = tiersmod.row(self._tiers(), str(subj.get("row")))
            if r is None:
                raise self.R("not_eligible", "no such row in the tier list")
            expect = av.Expect(tier_now=r["tier"], fixed=r["fixed"])
        if kind == "touch":
            # Only used for a batch proof: the touch may join one only when every row the call matched is in the tier
            # list and none is fixed, so a fixed row never shares another action's touch.
            subj = pk["subject"] if isinstance(pk["subject"], dict) else {}
            acts = subj.get("actions") if isinstance(subj.get("actions"), list) else [None]
            doc = self._tiers()
            rows = [tiersmod.row(doc, str(a)) for a in acts]
            expect = av.Expect(fixed=any(r is None or r["fixed"] for r in rows))
        if kind == "sas-on" and sas_ceremony.enabled():
            return self._start_sas_vault(env) + ["RESULT - ok test=skip undo=none"], 0
        v = self._verify(env, expect, c)
        if v.record["kind"] != kind:
            raise self.R("bad_shape", "record kind changed")
        new = self._parse_new_key(v, c) if kind == "key-add" else None     # before commit: no nonce spent on it
        if kind == "sas-on":
            lines = self._start_sas(v)
        else:
            with self.state.locked() as lock:
                if kind == "tier-change":    # again inside the lock, before the nonce is spent
                    r = tiersmod.row(self._tiers(), v.record["subject"]["row"])
                    if r is None or r["tier"] != v.record["subject"]["from"]:
                        raise self.R("tier_moved", "the row changed since the request was made")
                self._commit(v, lock, self.now())
                lines = self._gate_act(v, lock, c, new)
        self.ev("exec_gate", record_kind=kind, request=v.record["request"], by=self._by(v),
                batch=v.batch[:8] if v.batch else "-")
        return lines + ["RESULT - ok test=skip undo=none"], 0

    def _parse_new_key(self, v: av.Verified, c: dict) -> enroll.NewCredential:
        subj, nk = v.record["subject"], v.new_key or {}
        if nk.get("credential_id") != subj["credential_id"]:
            raise self.R("key_mismatch", "the new key's id differs from the approved one")
        try:
            new = enroll.parse_new_credential(nk["credential_id"], nk["attestation_object"], nk["client_data_json"],
                                              challenge=av.enroll_challenge(subj["enroll_token"]),
                                              rp_id=c["rp_id"], origin=c["origin"])
        except enroll.EnrollRefused as e:
            raise self.R(e.reason if e.reason in av.REASONS else "bad_shape", "new key: " + e.detail) from None
        if new.id != subj["credential_id"] or new.spki_sha256 != subj["spki_sha256"]:
            raise self.R("key_mismatch", "the new key is not the one the operator approved")
        return new

    def _gate_act(self, v: av.Verified, lock, c: dict, new) -> list[str]:
        rec, kind, now, by = v.record, v.record["kind"], self.now(), self._by(v)
        subj = rec["subject"]
        if kind == "touch":
            g = {"v": 1, "request": rec["request"], "action": subj["action"], "args_sha256": subj["args_sha256"],
                 "door": subj["door"], "granted": now, "not_after": now + c["grant_life_s"], "used": None,
                 "by": by, "proof": v.proof}
            self._gate_write(lock, self._gate_path("grants", rec["request"] + ".json"), g)
            return [f"GRANT {rec['request']} {subj['action']}"]
        if kind == "window-open":
            w = {"v": 1, "opened": now, "not_after": now + subj["window_s"], "by": by, "proof": v.proof,
                 "request": rec["request"], "record_b64u": canon.b64u_encode(v.record_bytes),
                 "credential_id": None if v.proof == "master" else v.credential.id}
            self._gate_write(lock, self._gate_path("window.json"), w)
            return [f"WINDOW open until {w['not_after']}"]
        if kind == "tier-change":
            try:
                doc, entry = tiersmod.change(self._tiers(), subj["row"], subj["to"], by=by, now=now,
                                             record_sha256=canon.sha256_hex(v.record_bytes),
                                             expect_from=subj["from"])
            except tiersmod.TierError as e:
                raise self.R(e.reason if e.reason in av.REASONS else "not_eligible", e.detail) from None
            self._tiers_write(doc)
            return [f"TIER {subj['row']} {entry['from']} -> {entry['to']}"]
        if kind == "key-add":
            try:
                enroll.add_credential(self.p.approvers, new, subj["label"], now, enrolled_by="page")
            except enroll.EnrollRefused as e:
                raise self.R(e.reason if e.reason in av.REASONS else "bad_shape", e.detail) from None
            self.alert({"approver_enrolled": 1})
            return [f"KEY_ADDED {subj['label']} {new.spki_sha256[:8]}"]
        if kind == "key-remove":
            try:
                gone = enroll.remove_credential(self.p.approvers, rec["target_credential"], allow_last=False)
            except enroll.EnrollRefused as e:
                raise self.R(e.reason if e.reason in av.REASONS else "bad_shape", e.detail) from None
            self.alert({"approver_revoked": 1})
            label = gone.get("label", "?") if isinstance(gone, dict) else "?"
            return [f"KEY_REMOVED {label}"]
        raise self.R("bad_shape", "kind")

    # -------------------------------------------------------------- free verbs: they only remove power

    def v_lock_up(self, h: dict, _p: bytes) -> tuple[list[str], int]:
        sas_failed = False
        vault = sas_ceremony.enabled()
        with self.sas_ceremony.stop() if vault else self.sas_lifecycle:
            try:
                marker_written, had, left = self._revoke_gate(h["by"])
            finally:
                # The approval state flock is released before contacting the Sas actor.
                try:
                    if vault:
                        sas_service.stop()
                    else:
                        operator_wire.lock_up()
                except FileNotFoundError:
                    sas_failed = vault  # no legacy actor is normal; systemd is required for the broker
                except (OSError, ValueError, RuntimeError, RecursionError, subprocess.SubprocessError):
                    sas_failed = True
        if not marker_written:
            raise self.R("bad_shape", "lock up could not write its marker")
        if sas_failed:
            raise self.R("busy", "locked up, but Sas Mode could not be turned off", code=1)
        self.ev("exec_lock_up", by=h["by"], window_left_s=left if had else None)
        return [f"LOCKED window={'closed-now' if had else 'was-closed'} left_s={left if had else 0}",
                "RESULT - ok test=skip undo=none"], 0

    def _revoke_gate(self, by: str) -> tuple[bool, bool, int]:
        """Write the Lock up marker and close the window; do not contact the Sas actor under the state flock."""
        self._gate_dirs()
        with self.state.locked() as lock:
            # the clock is read only now, under the lock, so `at` cannot predate a grant already committed; and the
            # marker goes to disk before the window is touched, so a window removal that fails, or a window a door
            # read a moment before, still leaves every approval made before the lock up refused
            now = self.now()
            try:
                previous = self._lockup_at()
            except self.R:
                previous = None    # replace an unreadable marker rather than letting it prevent lock up
            at = max(now, previous) if previous is not None else now
            marker_written = False
            try:
                self._gate_write(lock, self._gate_path("lockup.json"), {"v": 1, "at": at, "by": by})
                marker_written = True
            except OSError:
                pass               # still close the window and turn Sas Mode off before answering the failure
            try:
                w = self._gate_read(self._gate_path("window.json"))
            except self.R:
                w = None           # a window this process cannot read still goes: lock up only removes power
            left = max(0, w["not_after"] - now) if isinstance(w, dict) and isinstance(w.get("not_after"), int) \
                else 0
            had = self._gate_remove(lock, self._gate_path("window.json"))
        return marker_written, had, left

    def v_tier_status(self, _h: dict, _p: bytes) -> tuple[list[str], int]:
        self._tiers()  # Verify the executor can read its policy, without touching state or the approval queue.
        return ["TIER_EDIT 1", "RESULT - ok test=skip undo=none"], 0

    def v_tier_tighten(self, h: dict, _p: bytes) -> tuple[list[str], int]:
        with self.state.locked() as _lock:
            try:
                current = self._tiers()
                if "from" in h:
                    row = tiersmod.row(current, h["row"])
                    if row is None or row["tier"] != h["from"]:
                        raise self.R("tier_moved", "the row changed before tightening")
                doc, e = tiersmod.change(current, h["row"], h["to"], by=f"tighten:{h['by']}",
                                         record_sha256=None, now=self.now())
            except tiersmod.TierError as x:
                if x.reason == "bad_shape" and "free" in x.detail:
                    raise self.R("not_loosening", "that change loosens: it needs a touch on the page") from None
                raise self.R(x.reason if x.reason in av.REASONS else "not_eligible", x.detail) from None
            self._tiers_write(doc)
        self.ev("exec_tier_tighten", row=h["row"], frm=e["from"], to=e["to"], by=h["by"])
        return [f"TIER {h['row']} {e['from']} -> {e['to']}", "RESULT - ok test=skip undo=none"], 0

    # -------------------------------------------------------------- grants

    def v_grant_use(self, h: dict, _p: bytes) -> tuple[list[str], int]:
        path = self._gate_path("grants", h["request"] + ".json")
        with self.state.locked() as lock:
            now = self.now()          # the clock at the locked consume
            g = self._gate_read(path)
            if not isinstance(g, dict):
                raise self.R("not_eligible", "no grant for this request")
            if g.get("used") is not None:
                raise self.R("grant_used", "spent already")
            lk = self._lockup_at()
            if _grant_before_lockup(g, lk):
                self.ev("exec_grant_refused", request=h["request"], why="lockup")
                raise self.R("grant_expired", "granted before the last lock up")
            ok = tiers_decide.grant_matches(g, h["request"], str(g.get("action")), h["args_sha256"], now)
            if not ok:
                raise self.R("grant_mismatch" if g.get("args_sha256") != h["args_sha256"] else "grant_expired",
                             "the grant does not cover this call")
            g["used"] = now
            self._gate_write(lock, path, g)
        self.ev("exec_grant_used", request=h["request"], action=g.get("action"))
        return [f"GRANT_USED {h['request']}", "RESULT - ok test=skip undo=none"], 0

    # -------------------------------------------------------------- state for the page, plus housekeeping

    def v_gate_state(self, h: dict, _p: bytes) -> tuple[list[str], int]:
        self._gate_dirs()
        now = self.now()
        events = []
        with self.state.locked() as lock:
            lk = self._lockup_at()
            w = self._gate_read(self._gate_path("window.json"))
            if isinstance(w, dict):
                # the doors' rule (adapt/approve_gate.read_window): a window opened at or before the last lock up
                # is closed, even when the lock up stopped before it removed window.json
                why = "time" if not (isinstance(w.get("not_after"), int) and w["not_after"] > now) else \
                    "lockup" if lk is not None and not (type(w.get("opened")) is int and w["opened"] > lk) else None
                if why:
                    self._gate_remove(lock, self._gate_path("window.json"))
                    events.append({"event": "window_closed", "why": why, "opened": w.get("opened")})
                    self.ev("exec_window_closed", why=why)
                    w = None
            grants_live = 0
            gdir = self._gate_path("grants")
            for n in sorted(os.listdir(gdir)):
                if not re.fullmatch(r"q[0-9]{14}-[0-9a-f]{8}\.json", n):
                    continue
                try:
                    g = self._gate_read(os.path.join(gdir, n))
                except self.R:
                    continue
                if not isinstance(g, dict):
                    continue
                end = g.get("used") or g.get("not_after") or 0
                if isinstance(end, int) and end + GRANT_KEEP_S < now:
                    self._gate_remove(lock, os.path.join(gdir, n))
                elif g.get("used") is None and isinstance(g.get("not_after"), int) and g["not_after"] > now \
                        and not _grant_before_lockup(g, lk):
                    grants_live += 1
        st = {"v": 1, "now": now,
              "window": None if w is None else {"opened": w["opened"], "not_after": w["not_after"], "by": w["by"]},
              "master": self._master_state(), "grants_live": grants_live, "events": events}
        return ["GATE_STATE " + canon.canonical(st).decode("utf-8"), "RESULT - ok test=skip undo=none"], 0


def parse_gate_state(lines: list[str]) -> dict | None:
    """The adapter's reading of a gate_state answer."""
    for ln in lines:
        if ln.startswith("GATE_STATE "):
            try:
                d = json.loads(ln[len("GATE_STATE "):])
            except ValueError:
                return None
            return d if isinstance(d, dict) and d.get("v") == 1 else None
    return None

