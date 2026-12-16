"""The laptop executor: the only code that writes tiers, the window and grants, and it writes them only after a
verified proof (docs/approve.md). It starts Sas Mode only after a verified Sas On proof.

It runs inside the root approval service (adapt/approve_gate.py) and is called in-process: call(header, payload)
takes a verb of adapt/approve_gate_exec.py (including gate, lock_up and sas_off) and
answers an Answer. Every approval goes through common/approve_verify.py: pure checks first, then one locked section
that refuses a record signed before the last lock up, checks the recovery phrase when that is the proof (enrolment
only), writes the nonce and the counter, and spends the phrase before anything acts. Any doubt refuses; nothing
here retries a step that changes state.
"""

from __future__ import annotations

import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from adapt import approve_operator_wire as operator_wire
from adapt.approve_gate_exec import GATE_HEADERS, GateExec, check_gate_header
from common import approve_verify as av
from common import config, paths
from common import tiers as tiersmod
from common.log import Log
from sasmode import ceremony as sas_ceremony, service as sas_service, status as sas_status
from sasmode.lease import DEFAULT_MINUTES, DurationError, Terms

GRANT_LIFE_RANGE = (300, 7200)     # tiers_decide.grant_matches refuses a grant that lives longer
OPTIONAL_HEADERS = {"tier_tighten": {"from"}}   # the tier the operator saw; a row that moved since is refused


class Refuse(Exception):
    def __init__(self, reason: str, detail: str = "", code: int = 126):
        if reason not in av.REASONS:
            detail, reason = f"unknown reason {reason}", "bad_shape"
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason, self.detail, self.code = reason, detail, code


@dataclass(frozen=True)
class Paths:
    state: str                  # the verifier's state folder (root 0700)
    gate_dir: str               # window, lock up marker, grants (root 0755, files 0644)
    tiers: str
    approvers: str
    master: str
    master_attempts: str
    desk_pub: str

    @classmethod
    def site(cls, root: str = "") -> "Paths":
        """The site's paths (common/paths.py), under `root` (a test or simulation prefix)."""
        etc, var = root + paths.APPROVE_ETC, root + paths.APPROVE_STATE
        return cls(state=f"{var}/exec", gate_dir=f"{var}/gate", tiers=root + paths.TIERS,
                   approvers=f"{etc}/approvers.json", master=f"{etc}/master.json",
                   master_attempts=f"{var}/exec/master_attempts.json", desk_pub=f"{etc}/desk.pub")


@dataclass(frozen=True)
class Answer:
    outcome: str                # "ok" | "refused"
    lines: list
    reason: str | None = None
    error: str | None = None    # set when the call could not be answered at all


class Executor(GateExec):
    R = Refuse

    def __init__(self, p: Paths, cfg: dict, *, owner: int = 0, clock: Callable[[], float] = time.time,
                 log: Log | None = None, alert: Callable[[dict], None] | None = None):
        """cfg: host, rp_id, window_s, grant_life_s (the site's [approve] and [operator] host_label). owner: the
        uid that owns approvers.json, tiers.json and desk.pub (root; a test passes its own)."""
        if not GRANT_LIFE_RANGE[0] <= cfg["grant_life_s"] <= GRANT_LIFE_RANGE[1]:
            raise ValueError("grant_life_s must be 300..7200")
        self.p, self.owner, self.clock = p, owner, clock
        self.cfg = dict(cfg, origin="https://" + cfg["rp_id"])
        av.Config(host=cfg["host"], rp_id=cfg["rp_id"], origin=self.cfg["origin"], window_s=cfg["window_s"]).check()
        self.log = log or Log("approve-exec")
        self.alert_fn = alert or (lambda counts: None)
        self.state = av.State(p.state)
        # Keep Sas transitions ordered without holding the approval state flock during a systemd or wire call.
        self.sas_lifecycle = threading.Lock()
        self.sas_ceremony = sas_ceremony.Ceremony()
        self.sas_registry = sas_ceremony.Registry(owner=owner)

    # -------------------------------------------------------------- what the gate mixin needs

    def now(self) -> int:
        return int(self.clock())

    def ev(self, name: str, **fields) -> None:
        self.log.event(name, **fields)

    def alert(self, counts: dict) -> None:
        try:
            self.alert_fn(counts)
        except Exception as e:  # noqa: BLE001 - an alert that fails is logged, never retried
            self.ev("exec_alert_failed", why=type(e).__name__)

    def _config(self) -> dict:
        return self.cfg

    def _approvers(self) -> dict:
        try:
            raw = av.read_checked(self.p.approvers, self.owner, av.APPROVERS_MAX)
        except av.FileCheck as e:
            raise Refuse("unknown_credential", f"approvers.json: {e}") from None
        return av.load_approvers(raw, self.cfg["rp_id"])

    def _desk_key(self) -> bytes | None:
        """The touch service's Ed25519 public key (desk.pub, root-owned), or None when there is no touch service."""
        try:
            der = av.pem_to_der(av.read_checked(self.p.desk_pub, self.owner, 4096).decode("ascii"))
        except (av.FileCheck, av.Refused, UnicodeDecodeError):
            return None
        return der if av.spki_matches_alg(der, av.ALG_EDDSA) else None

    def _verify(self, env: bytes, expect: av.Expect, c: dict) -> av.Verified:
        cfg = av.Config(host=c["host"], rp_id=c["rp_id"], origin=c["origin"], window_s=c["window_s"])
        return av.verify(env, cfg, self._approvers(), self.state, expect, self.now(), desk_spki_der=self._desk_key())

    def _commit(self, v: av.Verified, lock, now: int) -> av.Committed:
        """approve_verify.commit, plus what it leaves to its caller: a record signed at or before the last lock up
        is refused; the recovery phrase is for enrolment only (kind key-add: enrol a key when yours is lost) and is
        checked (guess limit) before the commit, then spent after the commit's checks pass and before anything acts,
        so a record the commit refuses never burns it and a phrase that cannot be spent approves nothing; a clone
        signal (counter not moving forward) is logged and alerted."""
        if v.proof == "master" and v.record["kind"] != "key-add":
            raise Refuse("not_eligible", "the recovery phrase only enrols a key")
        self._before_lockup(v)
        self._master_check(v)
        try:
            done = av.commit(v, self.state, lock, now)
        except av.Refused as r:
            if r.reason == "clone_signal" or r.alert:
                self.ev("exec_clone_signal", credential_label=v.credential.label)
                self.alert({"clone_signal": 1})
            raise
        self._master_spend(v)
        if v.proof == "master":
            self.ev("exec_master", ok=True, reason="-", record_kind=v.record["kind"])
            self.alert({"master_used": 1})
        return done

    def _sas_choices(self) -> dict[str, sas_ceremony.Choice]:
        rp = self.cfg["rp_id"]
        try:
            raw = av.read_checked(self.p.approvers, self.owner, av.APPROVERS_MAX)
        except av.FileCheck as e:
            if not e.missing:
                raise
            ordinary = {}
        else:
            ordinary = av.load_approvers(raw, rp)
        return self.sas_registry.choices(rp, self.cfg["origin"], ordinary, self.state)

    @contextmanager
    def _sas_enrollment(self):
        try:
            with self.sas_registry.locked():
                yield
        except BlockingIOError:
            raise Refuse("busy", "Sas Mode enrollment is being installed") from None
        except (OSError, ValueError, av.FileCheck):
            raise Refuse("not_eligible", "Sas Mode enrollment unavailable") from None

    @staticmethod
    def _sas_terms(record):
        fields = record["subject"].get("terms")
        settings = sas_service.policy()
        terms = Terms.parse(fields) if fields is not None else Terms("on", DEFAULT_MINUTES)
        try:
            settings.check(terms.minutes)
        except DurationError as e:
            raise Refuse(e.reason, str(e)) from None
        return terms

    @staticmethod
    def _renew_sas(terms, **factor_context):
        try:
            reply = sas_service.renew(terms, **factor_context)
        except (FileNotFoundError, ConnectionRefusedError):
            raise Refuse("sas_off", "Sas Mode is off; use /sas on") from None
        if reply != {"v": 1, "ok": True}:
            raise Refuse(reply.get("reason", "busy"), "Sas Mode renewal refused")

    def _start_sas_vault(self, payload: bytes) -> list[str]:
        env = av.parse_envelope(payload)
        cfg = av.Config(host=self.cfg["host"], rp_id=self.cfg["rp_id"], origin=self.cfg["origin"],
                        window_s=self.cfg["window_s"])
        ceremony = self.sas_ceremony
        with ceremony.claim(env.record) as ticket, self._sas_enrollment():
            v, proof = sas_ceremony.verify_record(env, cfg, ticket.choice, ticket.challenge, self.now(),
                                                 self._desk_key() if ticket.choice.desk else None)
            terms = self._sas_terms(v.record)
            with self.state.locked() as lock:
                if terms.purpose == "on" and sas_status.operator_status()["on"]:
                    raise Refuse("sas_on", "Sas Mode is already on")
                if tiersmod.row(self._tiers(), "sas-on") is None:
                    raise Refuse("not_eligible", "Sas On is missing from the tier list")
                if ticket.choice.credential.id in av.revoked_ids(self.state):
                    raise Refuse("revoked")
                choice = self._sas_choices().get(ticket.choice.credential.id)
                if choice != ticket.choice:
                    raise Refuse("not_eligible", "Sas Mode enrollment changed")
                envelope = self.sas_registry.envelope(choice)
                factor = ceremony.consume(ticket, proof, envelope)
                self._commit(v, lock, self.now())

            def still_current() -> bool:
                if not ceremony.current(ticket):
                    return False
                try:
                    return v.credential.id not in av.revoked_ids(self.state)
                except (av.Refused, OSError):
                    return False  # an unreadable revocation state cannot authorize activation

            try:
                if terms.purpose == "renew":
                    with ceremony.committing(ticket):
                        if not still_current():
                            raise Refuse("expired", "Sas Mode renewal no longer current")
                        self._renew_sas(terms, session=ticket.session, factor=factor,
                                        factor_id=envelope.metadata.factor_id)
                else:
                    sas_service.start(ticket.activation, envelope, factor, session=ticket.session,
                                      still_current=still_current, commit_guard=lambda: ceremony.committing(ticket),
                                      minutes=terms.minutes)
                    if not still_current():
                        sas_service.stop()
                        raise Refuse("expired", "Sas Mode activation no longer current")
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
                self.ev("exec_sas_start_failed", why=type(e).__name__)
                raise Refuse("busy", "Sas Mode transition failed") from None
        self.ev("exec_gate", record_kind="sas-on", request=v.record["request"], by=self._by(v), batch="-",
                sas_action=terms.purpose, minutes=terms.minutes)
        return ["SAS renewed" if terms.purpose == "renew" else "SAS on"]

    def _start_sas(self, v: av.Verified) -> list[str]:
        terms = self._sas_terms(v.record)
        with self.sas_lifecycle:
            with self.state.locked() as lock:
                if terms.purpose == "on" and sas_status.operator_status()["on"]:
                    raise Refuse("sas_on", "Sas Mode is already on")
                if tiersmod.row(self._tiers(), "sas-on") is None:
                    raise Refuse("not_eligible", "Sas On is missing from the tier list")
                self._commit(v, lock, self.now())
            try:
                if terms.purpose == "renew":
                    self._renew_sas(terms)
                else:
                    sas_service.start(minutes=terms.minutes)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as e:
                self.ev("exec_sas_start_failed", why=type(e).__name__)
                raise Refuse("busy", "Sas Mode transition failed") from None
        self.ev("exec_sas", request=v.record["request"], by=self._by(v), action=terms.purpose, minutes=terms.minutes)
        return ["SAS renewed" if terms.purpose == "renew" else "SAS on"]

    def v_sas_off(self, _h: dict, _p: bytes) -> tuple[list[str], int]:
        if sas_ceremony.enabled():
            try:
                with self.sas_ceremony.stop():
                    sas_service.stop()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                raise Refuse("busy", "Sas Mode could not be turned off") from None
            return ["SAS off", "RESULT - ok test=skip undo=none"], 0
        with self.sas_lifecycle:
            try:
                operator_wire.off()
            except FileNotFoundError:
                pass
            except (OSError, ValueError, RecursionError):
                raise Refuse("busy", "Sas Mode could not be turned off") from None
        return ["SAS off", "RESULT - ok test=skip undo=none"], 0

    # -------------------------------------------------------------- the one entry point

    def call(self, header: dict, payload: bytes = b"") -> Answer:
        """One verb. Never raises: a refusal is Answer("refused", ["refused: <reason> <detail>", RESULT], reason)."""
        try:
            verb = header.get("verb") if isinstance(header, dict) else None
            if verb not in GATE_HEADERS or header.get("v") != 1 or \
                    not GATE_HEADERS[verb] <= set(header) <= GATE_HEADERS[verb] | OPTIONAL_HEADERS.get(verb, set()):
                raise Refuse("bad_shape", "header")
            check_gate_header(header, Refuse)
            if verb == "gate":
                if header["envelope_bytes"] != len(payload):
                    raise Refuse("bad_shape", "envelope length")
            elif payload:
                raise Refuse("bad_shape", "this verb takes no payload")
            lines, _code = getattr(self, "v_" + verb)(header, payload)
            return Answer("ok", lines)
        except (Refuse, av.Refused) as e:
            self.ev("exec_refused", verb=str(header.get("verb") if isinstance(header, dict) else "-")[:20],
                    reason=e.reason)
            return Answer("refused", [f"refused: {e.reason} {e.detail}".rstrip(), f"RESULT - {e.reason}"], e.reason)
        except Exception as e:  # noqa: BLE001 - fail closed: an unexpected error approves nothing
            self.ev("exec_error", err=type(e).__name__)
            return Answer("refused", ["refused: bad_shape", "RESULT - bad_shape"], "bad_shape", type(e).__name__)


def site_config() -> dict:
    """The executor's settings from this site's config (common/config.py [approve], [operator] host_label)."""
    s = config.site()
    return {"host": s.v("operator", "host_label") or s.name, "rp_id": s.v("approve", "rp_id"),
            "window_s": s.v("approve", "window_s"), "grant_life_s": s.v("approve", "grant_life_s")}
