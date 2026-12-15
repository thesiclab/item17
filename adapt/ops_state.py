"""Decision, durable request lifecycle and single-attempt runner."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import time

from adapt.approve_gate import read_window
from adapt.ops_audit import Audit, KEEP
from adapt.ops_base import Context, OUTPUT_MAX, Refusal
from adapt.ops_store import Store, atomic
from adapt import ops_verbs as verbs
from alert.sender import send_alert
from common import approve_canon as canon, approve_verify as av, config, door, tiers, tiers_decide
from common.log import Log

SECRET_OUTPUT = frozenset(("cred-decrypt",))
NONCE_SIZE = 32
PAYLOAD_TOTAL_MAX = 1 << 30


def decision(verdict, text, *, tier=None, rows=None, reason=None, request=None):
    return dict(verdict=verdict, text=text, tier=tier, rows=rows or [], reason=reason, request=request)


class Service:
    def __init__(self, park_client, root="", owner=0, *, site=None, clock=time.time, prepare=verbs.prepare,
                 alert=None, journal=None, caller_uids=None):
        self.site = site or config.site()
        self.name = f"{self.site.prefix}-ops"
        self.store = Store(self.site, root, owner)
        self.park, self.clock, self.prepare = park_client, clock, prepare
        self.caller_uids = caller_uids or (lambda: verbs.caller_uids(self.site))
        self.journal = journal or Log(self.name)
        self.audit = Audit(self.store.path("OPS_LOG"), owner)
        self.alert = alert or (lambda counts: send_alert({"kind": "check", "counts": counts},
                                                         str(self.store.path("ALERT_SOCKET"))))
        self.approval_state = self.store.path("APPROVE_STATE")
        self.last_prune = self.last_expire = None

    def now(self):
        return int(self.clock())

    def context(self, caller, uid, pid, unit=None, request=None):
        return Context(caller, uid, pid, unit, self.store.root, self.store.owner, site=self.site,
                       now=self.now(), request=request)

    def _alert(self, key, count=1):
        try:
            self.alert({key: count})
        except (OSError, ValueError) as e:
            self.journal.event("ops_alert_failed", error=type(e).__name__)

    def _burst(self, key, threshold):
        now = self.now()
        with self.store.lock():
            path = self.store.state / (key + ".json")
            try:
                state = canon.parse_canonical(path.read_bytes())
            except FileNotFoundError:
                state = {"times": [], "sent": None}
            times = [t for t in state["times"] if now - 600 <= t <= now][-threshold:] + [now]
            notify = len(times) >= threshold and (state["sent"] is None or state["sent"] <= now - 3600)
            atomic(path, canon.canonical({"times": times, "sent": now if notify else state["sent"]}))
        if notify:
            self._alert(key, len(times))

    def _record(self, ctx, msg, code, out=b"", err=b""):
        digest = None
        if msg["verdict"] == "run" and not (getattr(ctx, "verb", None) in SECRET_OUTPUT or
                                               getattr(ctx, "secret_result", False)):
            hashed = hashlib.sha256(out)
            hashed.update(err)
            digest = hashed.hexdigest()
        head = self.audit.append(dict(at=self.now(), caller=ctx.caller, uid=ctx.uid, pid=ctx.pid, unit=ctx.unit,
                                      verb=getattr(ctx, "verb", None), argv=getattr(ctx, "argv", []),
                                      stdin_len=getattr(ctx, "stdin_len", 0), stdin_sha256=None,
                                      rows=msg["rows"], tier=msg["tier"],
                                      verdict=msg["verdict"], reason=msg["reason"], request=msg["request"],
                                      args_sha256=getattr(ctx, "bound", None),
                                      window_request=getattr(ctx, "window_request", None), code=code,
                                      out_bytes=len(out) + len(err), out_sha256=digest,
                                      ms=(time.monotonic_ns() - getattr(ctx, "started", time.monotonic_ns())) // 1000000))
        self.journal.event("ops_call", verb=getattr(ctx, "verb", None), verdict=msg["verdict"],
                           request=msg["request"], code=code, audit_head=head)

    def refuse(self, ctx, exc):
        msg = decision("refused", exc.text, reason=exc.reason)
        self._record(ctx, msg, exc.code)
        if exc.reason == "not_caller":
            self._burst("ops_not_caller", 1)
        if exc.code == 77 or exc.reason == "not_caller":
            self._burst("ops_refused_burst", 10)
        return msg, exc.code, b"", b""

    def _policy(self):
        try:
            return tiers.read(str(self.store.path("TIERS")), self.store.owner)
        except (tiers.TierError, OSError):
            raise Refusal("the tier list is unreadable; ask the operator", 77, "tiers_unreadable") from None

    def _window(self):
        gate = self.approval_state / "gate"
        w = read_window(str(gate / "window.json"), str(gate / "lockup.json"), self.store.owner, self.now())
        return w if tiers_decide.window_is_open(w, self.now()) else None

    def _gate_lock(self):
        return av.State(str(self.approval_state / "exec")).locked()

    def _bind(self, ctx, verb, argv, body, nonce):
        p = self.prepare(ctx, verb, argv, body)
        if verb == "bundle-submit":
            return p, []
        rows = verbs.checked_rows(ctx, verb, p)
        digest = hmac.digest(nonce, body, "sha256").hex() if body else None
        ctx.bound = door.args_sha256(self.name, verb, {"caller": ctx.caller, "uid": ctx.uid, "table": ctx.lane,
                                                      "argv": argv, "stdin_sha256": digest, "facts": p.facts})
        return p, rows

    def _tier(self, rows, policy):
        picked = tiers_decide.decide(rows, policy, None, self.now())
        if picked.tier != "touch" and (verbs.CRED_REPLACE_ROW in rows or verbs.REQUESTER_ROW in rows):
            raise Refusal("this operation requires Touch; ask the operator to restore its row", 77, "touch_required")
        # If the requester row was lowered, a separate Touch disk row is not enough to let the policy drift.
        requester = tiers.row(policy, verbs.REQUESTER_ROW) if verbs.REQUESTER_ROW in rows else None
        if requester and requester["tier"] != "touch":
            raise Refusal("the requester disk row must stay Touch", 77, "touch_required")
        return picked.tier

    def _execute(self, ctx, plan):
        ctx.cut = 0
        try:
            code, out, err = plan.execute()
        except Refusal as exc:
            code, out, err = exc.code, b"", (exc.text + "\n").encode()
        limit = min(ctx.output_cap, OUTPUT_MAX)
        if len(out) + len(err) > limit:
            ctx.cut += len(out) + len(err) - limit
            out, err = out[:limit], err[:max(0, limit - len(out))]
        return code, out, err

    def _start(self, ctx, msg):
        self._record(ctx, dict(msg, verdict="running", reason="authorized"), None)

    def _complete(self, ctx, plan, msg):
        code, out, err = self._execute(ctx, plan)
        self._record(ctx, msg, code, out, err)
        if msg["tier"] == "touch":
            self._alert("ops_touch_ran")
        return msg, code, out, err

    def _withdraw(self, rid):
        try:
            self.park.cancel(rid)
        except door.ParkUnavailable:
            self.journal.event("ops_cancel_unconfirmed", request=rid)

    def _housekeeping(self, ctx, verb, argv, policy):
        if verb == "verbs" and not argv:
            return 0, verbs.describe(ctx, policy), b""
        if verb == "history" and (not argv or (len(argv) == 2 and argv[0] == "-n" and
                argv[1].isdigit() and len(argv[1]) <= 4 and 1 <= int(argv[1]) <= 1000)):
            return 0, b"".join(self.audit.read(uid=ctx.uid, n=int(argv[1]) if argv else 20)), b""
        if verb not in ("status", "result", "cancel") or (len(argv) != 1 and (verb != "status" or argv)):
            raise Refusal(f"use {verb} with its documented arguments")
        with self.store.lock():
            if verb == "status":
                records = [self.store.owned(ctx, argv[0])] if argv else [r for r in self.store.requests()
                                                                       if (r["uid"], r["caller"]) == (ctx.uid, ctx.caller)]
                keys = ("request", "tier", "state", "parked_at", "not_after", "note")
                return 0, b"".join(canon.canonical({k: r[k] for k in keys} |
                             {"age": max(0, self.now() - r["parked_at"])}) + b"\n" for r in records), b""
            record = self.store.owned(ctx, argv[0])
            if verb == "result" and record["state"] in ("done", "failed"):
                ctx.secret_result = record["verb"] in SECRET_OUTPUT
                return self.store.result(record, OUTPUT_MAX, self.now())
            if verb != "cancel" or record["state"] != "parked":
                raise Refusal("no eligible request", 77, "not_eligible")
            self.store.finish(record, "cancelled", "cancelled by caller", self.now())
        self._withdraw(record["request"])
        return 0, b"cancelled\n", b""

    def _save_parked(self, ctx, verb, argv, body, nonce, plan, msg):
        rid = msg["request"]
        with self.store.lock():
            try:
                existing = self.store.request(rid)
            except FileNotFoundError:
                if body and self.store.payload_bytes() + len(nonce) + len(body) > PAYLOAD_TOTAL_MAX:
                    raise Refusal("too much parked input; cancel a request or let it expire", 77, "busy")
                now = self.now()
                atomic(self.store.file("payload", rid), nonce + body if nonce else body)
                self.store.save(dict(request=rid, caller=ctx.caller, uid=ctx.uid, pid=ctx.pid, unit=ctx.unit,
                                     verb=verb, argv=argv, args_sha256=ctx.bound, rows=msg["rows"], tier=msg["tier"],
                                     house_lock=plan.house_lock, parked_at=now, order=time.monotonic_ns() // 1000,
                                     not_after=now + self.site.v("approve", "request_life_s"),
                                     state="parked", note=msg["reason"]))
            else:
                if (existing["uid"], existing["caller"], existing["args_sha256"], existing["state"]) != (
                        ctx.uid, ctx.caller, ctx.bound, "parked"):
                    raise Refusal("request id collision; ask again", 77, "request_collision")

    def call(self, ctx, verb, argv, body):
        ctx.started = time.monotonic_ns()
        verbs.validate(ctx, verb, argv, len(body))
        ctx.verb = verb
        ctx.stdin_len = len(body)
        # Keep audit history free of caller-supplied text and potential secrets for failed operand checks.
        policy = self._policy()
        if verb in verbs.HOUSEKEEPING and verb != "bundle-submit":
            code, out, err = self._housekeeping(ctx, verb, argv, policy)
            msg = decision("run", "caller-scoped operation", reason="caller_only")
            self._record(ctx, msg, code, out, err)
            return msg, code, out, err
        nonce = os.urandom(NONCE_SIZE) if body else b""
        plan, rows = self._bind(ctx, verb, argv, body, nonce)
        ctx.argv = argv
        if verb == "bundle-submit":
            msg = decision("run", "submit bundle for operator review", reason="caller_only")
            self._start(ctx, msg)
            return self._complete(ctx, plan, msg)
        tier = self._tier(rows, policy)
        # Every call parks, Free too: the approval service checks signed denials and Lock up even for a Free row, so
        # an approval service that does not answer authorizes nothing (69).
        shown = [f"{ctx.caller} asks: {plan.summary[0]}", *plan.summary[1:]]
        try:
            reply = self.park.park(self.name, rows, ctx.bound, door.summary(shown))
        except door.ParkRefused as e:
            if e.reason == "not_eligible":
                raise Refusal("approval socket is not configured for this door", 69, "park_unavailable") from None
            raise Refusal("the approval service refused the request", 77, e.reason) from None
        except door.ParkUnavailable:
            raise Refusal("the approval service did not confirm a request", 69, "park_unavailable") from None
        if reply["verdict"] == "refused":
            raise Refusal("the approval service refused the request", 77, reply["reason"])
        if reply["tier"] != tier or (tier == "touch" and reply["verdict"] != "park"):
            if reply["verdict"] == "park":
                self._withdraw(reply["request"])
            raise Refusal("the tier changed while parking; ask again", 77, "tier_moved")
        if reply["verdict"] == "park":
            rid = reply["request"]
            msg = decision("park", f"parked {rid}; needs {tier}", reason=reply["reason"], tier=tier,
                           rows=rows, request=rid)
            try:
                self._save_parked(ctx, verb, argv, body, nonce, plan, msg)
            except (OSError, ValueError, Refusal) as error:
                if not isinstance(error, Refusal) or error.reason != "request_collision":
                    self._withdraw(rid)
                raise
            self._record(ctx, msg, 75)
            return msg, 75, b"", b""
        msg = decision("run", f"run: {tier}", tier=tier, rows=rows,
                       reason="free" if tier == "free" else "window_open")
        try:
            with self.store.lock("install") if plan.house_lock else contextlib.nullcontext():
                with self._gate_lock() if tier == "window" else contextlib.nullcontext():
                    if self._tier(rows, self._policy()) != tier:
                        raise Refusal("the tier changed before execution; ask again", 77, "tier_moved")
                    if tier == "window":
                        w = self._window()
                        if not w:
                            self._alert("ops_window_disagree")
                            raise Refusal("the window is closed; ask again", 77, "window_closed")
                        ctx.window_request = w["request"]
                    self._start(ctx, msg)
                return self._complete(ctx, plan, msg)
        except (BlockingIOError, av.Refused):
            raise Refusal("an install or approval update is in progress; ask again", 77, "busy") from None

    def _finish(self, ctx, record, state, note, *, code=None, out=b"", err=b""):
        self.store.finish(record, state, note, self.now())
        self._record(ctx, decision("run" if code is not None else state, note, tier=record["tier"],
                                  rows=record["rows"], reason=state, request=record["request"]), code, out, err)

    def _tick_one(self, rid, users, startup):
        with contextlib.ExitStack() as operation, contextlib.ExitStack() as state:
            state.enter_context(self.store.lock())
            r = self.store.request(rid)
            with self.context(r["caller"], r["uid"], r["pid"], r["unit"], rid) as ctx:
                ctx.verb, ctx.argv, ctx.bound = r["verb"], r["argv"], r["args_sha256"]
                finish = lambda status, why, **kw: self._finish(ctx, r, status, why, **kw)
                if startup and r["state"] == "running":
                    finish("unknown", "runner restarted; operation will not be replayed")
                    self._alert("ops_unknown_state")
                    return
                if r["state"] != "parked":
                    return
                if users.get(ctx.uid) != ctx.caller:
                    finish("refused", "caller is no longer authorized")
                    self._withdraw(rid)
                    return
                if self.now() >= r["not_after"]:
                    finish("expired", "request expired")
                    return
                try:
                    data = self.store.read("payload", rid, verbs.MAX_STDIN + NONCE_SIZE)
                except FileNotFoundError:
                    finish("expired", "payload lost at reboot")
                    self._withdraw(rid)
                    return
                try:
                    status = self.park.status(rid)["state"]
                except door.ParkRefused as e:
                    if e.reason == "not_eligible":
                        finish("refused", "approval service no longer knows this request")
                    return
                except door.ParkUnavailable:
                    return  # querying can wait; spending can never be repeated
                if status in ("expired", "refused", "declined", "used", "unknown", "using"):
                    finish("unknown" if status == "using" else status, "approval service: " + status)
                    return
                if status not in ("window", "granted"):
                    return
                try:
                    if r["house_lock"]:
                        operation.enter_context(self.store.lock("install"))
                except BlockingIOError:
                    return
                nonce, body = (data[:NONCE_SIZE], data[NONCE_SIZE:]) if data else (b"", b"")
                ctx.stdin_len = len(body)
                try:
                    verbs.validate(ctx, ctx.verb, ctx.argv, len(body))
                    plan, rows = self._bind(ctx, ctx.verb, ctx.argv, body, nonce)
                    if (ctx.bound, rows, plan.house_lock) != (r["args_sha256"], r["rows"], r["house_lock"]):
                        raise Refusal("facts changed")
                    if self._tier(rows, self._policy()) != r["tier"]:
                        raise Refusal("tier changed")
                except (Refusal, OSError):
                    finish("stale", "operands, caller table or tier changed; ask again")
                    self._withdraw(rid)
                    return
                with contextlib.ExitStack() as gate:
                    if status == "window":
                        try:
                            gate.enter_context(self._gate_lock())
                        except av.Refused:
                            return
                        w = self._window()
                        if r["tier"] != "window" or not w:
                            finish("refused", "window closed; ask again")
                            self._alert("ops_window_disagree")
                            return
                        try:
                            if self._tier(rows, self._policy()) != "window":
                                raise Refusal("tier changed")
                        except Refusal:
                            finish("stale", "tier changed; ask again")
                            return
                        ctx.window_request = w["request"]
                    elif r["tier"] != "touch":
                        finish("refused", "grant does not match the parked tier")
                        return
                    # Persist uncertainty BEFORE sending use. A crash or lost reply cannot cause a second use.
                    r.update(state="running", note="attempting grant use; never replay")
                    self.store.save(r)
                    msg = decision("run", "authorized", rows=rows, tier=r["tier"], request=rid)
                    self._start(ctx, msg)
                    try:
                        if self.park.use(rid, ctx.bound).get("ok") is not True:
                            raise door.ParkUnavailable("use not confirmed")
                    except door.ParkUnavailable:
                        finish("refused", "grant use was not confirmed; never replayed")
                        return
                if status != "window":
                    # The public Touch spend acquires its own state lock. Recheck a tier edit that raced the spend.
                    try:
                        with self._gate_lock():
                            if self._tier(rows, self._policy()) != r["tier"]:
                                raise Refusal("tier changed")
                    except (av.Refused, Refusal):
                        finish("stale", "could not confirm the tier after grant use; never replayed")
                        return
                state.close()
                try:
                    code, out, err = self._execute(ctx, plan)
                    self.store.save_result(rid, code, out, err, secret=ctx.verb in SECRET_OUTPUT)
                except (OSError, ValueError):
                    state.enter_context(self.store.lock())
                    finish("unknown", "operation outcome unknown; never replayed")
                    self._alert("ops_unknown_state")
                    return
                state.enter_context(self.store.lock())
                finish("done" if code == 0 else "failed", "completed" if code == 0 else f"failed: exit {code}",
                       code=code, out=out, err=err)
                if r["tier"] == "touch":
                    self._alert("ops_touch_ran")

    def expire_temp(self, only=None):
        from adapt.ops_system import expire_temp_rules
        try:
            with self.store.lock("install"), self.context(None, 0, os.getpid()) as ctx:
                return expire_temp_rules(ctx, self.now(), only)
        except BlockingIOError:
            return []  # the periodic sweep will try on its next tick
        except (OSError, Refusal) as exc:
            self.journal.event("ops_firewall_expiry_unavailable", error=type(exc).__name__)
            return []

    def reboot_now(self, rid):
        from adapt.ops_system import reboot_now
        try:
            with self.store.lock("install"), self.context(None, 0, os.getpid(), request=rid) as ctx:
                code, why = reboot_now(ctx)
        except (BlockingIOError, OSError, Refusal):
            code, why = 77, "install lock held or reboot no longer eligible"
        self.journal.event("ops_reboot", request=rid, code=code, why=why)
        return code

    def tick(self, startup=False):
        if self.last_expire is None or self.now() >= self.last_expire + 60:
            self.expire_temp()
            self.last_expire = self.now()
        with self.store.lock():
            records = self.store.requests()
            self.store.clean_runtime(records, self.now())
            ids = [r["request"] for r in records if r["state"] == "parked" or startup and r["state"] == "running"]
        users = self.caller_uids() if ids else {}
        for rid in ids:
            self._tick_one(rid, users, startup)
        day = self.now() // 86400
        if day != self.last_prune:
            self.audit.read(prune_before=self.now() - KEEP)
            self.last_prune = day
