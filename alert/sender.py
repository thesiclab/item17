"""i17-alert: the root-owned alert path. Not behind the gateway.

Its own Telegram bot, its own Unix socket. Callers (notify-fail@, the 05:30 probe, the nightly
check, gateway health) send ONE JSON line:

  {"kind": "job-failed"|"probe-failed"|"check"|"gateway", "unit": "x.service",
   "exit_code": 1, "counts": {"refusals": 3}, "hop": "gate"}

Everything is sanitized to: kind (enum), unit name (strict regex), exit code (int), up to 10
counts (name regex, int values), hop (enum). Anything else is dropped. Job-controlled free text
never reaches Telegram. Per-unit and global rate limits and a dedupe window keep one flooding
caller from burying others or spamming the operator. Every limit is kept per sender (the kernel uid from
SO_PEERCRED, never anything in the message): the socket is 0666, so a job may submit, but what it submits
counts only against its own uid's budget and can never use up the budget of root, the alert user
(notify-fail@) or another job.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import paths  # noqa: E402
from common.log import Log  # noqa: E402

KINDS = ("job-failed", "probe-failed", "check", "gateway", "approve-away", "approve-push", "heal-alert",
         "heal-daily")
ROOT_KINDS = ("approve-away", "approve-push")     # only the root approval service may send these
REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
EPOCH_MIN, EPOCH_MAX = 1_600_000_000, 4_000_000_000
HOPS = ("mint", "bridge", "gate", "agentgateway", "upstream", "telegram", "nft", "unknown")
UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\\@-]{0,200}\.(service|timer)$")
COUNT_RE = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
MAX_COUNTS = 10
MAX_LINE = 4096

# The healer (heal/, docs/heal.md) sends two more kinds, accepted only from the kernel uid of user <prefix>-heal:
#   {"kind": "heal-alert", "unit": "x.service", "cause": "exit-code", "action": "none-one-shot", "since": 1796400000,
#    "exit_code": 1, "restarts": 0}
#   {"kind": "heal-daily", "healed": 2, "items": [{"unit": "x.service", "verb": "restart", "at": 1796400000}],
#    "more": 0, "lost": [{"unit": "x.service", "at": 1796400000}], "holding": ["y.service"], "paused": false,
#    "scans": 288, "since": 1796300000}
# Every field is an enum, a unit name, a bool or a bounded int; the line is rendered from them (no free text).
HEAL_KINDS = ("heal-alert", "heal-daily")
HEAL_CAUSES = ("stopped-during-package-run", "start-limit-hit", "exit-code", "signal", "core-dump", "oom-kill", "timeout",
               "watchdog", "dependency-failed", "credentials-failed", "no-run-token", "exec-failed", "unit-file-stale",
               "unit-gone", "unknown")
# the healer's action words and the fixed text each renders as
HEAL_ACTIONS = {
    "none-one-shot": "none (one-shot, never re-run)",
    "not-listed": "none (not on the repair list)",
    "holding": "restart limit reached, holding (no more restarts for 24 quiet hours)",
    "lost-report": "none; its failure report was lost (the alert service was down)",
    "waiting-mint": "waiting (the mint is down: that is the cause)",
    "waiting-gate": "waiting (the gate is down: that is the cause)",
    "inactive": "none (stopped, the healer never starts a stopped unit)",
    "unit-gone": "none (its unit file is gone; root clears it: systemctl reset-failed)",
    "refused": "repair refused (polkit or systemd said no)",
    "repair-failed": "repair failed",
    "clear-limit": "none (20 reports cleared today: something else is wrong)",
    "storm": "healer paused for 6 h: 6 repairs in an hour",
    "config": "healer stopped: its unit list does not parse",
    "healer-silent": "the heal agent gave no verdict in 1 h (journalctl -u <prefix>-job-heal-agent)",
}
HEAL_VERBS = {"clear-report": "report cleared", "restart": "restarted", "reload": "reload"}


class Rejected(Exception):
    pass


def sanitize(msg) -> dict:
    """Return a clean alert dict or raise Rejected. Never echoes input text in the error."""
    if not isinstance(msg, dict):
        raise Rejected("not an object")
    kind = msg.get("kind")
    if kind not in KINDS:
        raise Rejected("bad kind")
    if kind in HEAL_KINDS:
        return _sanitize_heal(msg, kind)
    out: dict = {"kind": kind}
    if kind == "approve-away":
        # the approval service's away reminder: a request id, when it started waiting, how many more wait; no text
        if set(msg) != {"kind", "request", "since", "more"}:
            raise Rejected("bad approve-away")
        rid, since, more = msg["request"], msg["since"], msg["more"]
        if not (rid is None or (isinstance(rid, str) and REQUEST_RE.fullmatch(rid))) or \
                not isinstance(since, int) or isinstance(since, bool) or not EPOCH_MIN <= since <= EPOCH_MAX or \
                not isinstance(more, int) or isinstance(more, bool) or not 0 <= more <= 1000:
            raise Rejected("bad approve-away")
        return {"kind": kind, "request": rid, "since": since, "more": more}
    if kind == "approve-push":
        # a phone turned phone alerts on or off on the approval page (the subscription's 8-hex id only)
        if set(msg) != {"kind", "on", "id"} or not isinstance(msg["on"], bool) or not isinstance(msg["id"], str) or \
                not re.fullmatch(r"[0-9a-f]{8}", msg["id"]):
            raise Rejected("bad approve-push")
        return {"kind": kind, "on": msg["on"], "id": msg["id"]}
    unit = msg.get("unit")
    if unit is not None:
        if not isinstance(unit, str) or not UNIT_RE.fullmatch(unit):
            raise Rejected("bad unit")
        out["unit"] = unit
    elif kind == "job-failed":
        raise Rejected("job-failed needs unit")
    ec = msg.get("exit_code")
    if ec is not None:
        if not isinstance(ec, int) or isinstance(ec, bool) or not -1 <= ec <= 65535:
            raise Rejected("bad exit_code")
        out["exit_code"] = ec
    counts = msg.get("counts")
    if counts is not None:
        if not isinstance(counts, dict):
            raise Rejected("bad counts")
        clean = {}
        for k, v in list(counts.items())[:MAX_COUNTS]:
            if isinstance(k, str) and COUNT_RE.fullmatch(k) and isinstance(v, int) and not isinstance(v, bool):
                clean[k] = max(-10**9, min(v, 10**9))
        if clean:
            out["counts"] = clean
    hop = msg.get("hop")
    if hop is not None:
        out["hop"] = hop if hop in HOPS else "unknown"
    return out


def _int(v, lo: int, hi: int, what: str) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise Rejected(f"bad {what}")
    return v


def _unit(v, what: str = "unit") -> str:
    if not isinstance(v, str) or not UNIT_RE.fullmatch(v):
        raise Rejected(f"bad {what}")
    return v


def _sanitize_heal(msg: dict, kind: str) -> dict:
    out: dict = {"kind": kind}
    if kind == "heal-alert":
        if set(msg) - {"kind", "unit", "cause", "action", "since", "exit_code", "restarts"}:
            raise Rejected("unknown field")
        if msg.get("unit") is not None:
            out["unit"] = _unit(msg["unit"])
        if msg.get("cause") is not None:
            if msg["cause"] not in HEAL_CAUSES:
                raise Rejected("bad cause")
            out["cause"] = msg["cause"]
        if msg.get("action") not in HEAL_ACTIONS:
            raise Rejected("bad action")
        out["action"] = msg["action"]
        if msg.get("since") is not None:
            out["since"] = _int(msg["since"], EPOCH_MIN, EPOCH_MAX, "since")
        if msg.get("exit_code") is not None:
            out["exit_code"] = _int(msg["exit_code"], -1, 65535, "exit_code")
        if msg.get("restarts") is not None:
            out["restarts"] = _int(msg["restarts"], 0, 10**6, "restarts")
        if "unit" not in out and out["action"] not in ("storm", "config"):
            raise Rejected("heal-alert needs unit")
        return out
    if set(msg) - {"kind", "healed", "items", "more", "lost", "holding", "paused", "scans", "since"}:
        raise Rejected("unknown field")
    for k in ("healed", "more", "scans"):
        out[k] = _int(msg.get(k, 0), 0, 10**6, k)
    out["since"] = _int(msg.get("since"), EPOCH_MIN, EPOCH_MAX, "since")
    paused = msg.get("paused", False)
    if not isinstance(paused, bool):
        raise Rejected("bad paused")
    out["paused"] = paused
    items, lost, holding = msg.get("items", []), msg.get("lost", []), msg.get("holding", [])
    if not all(isinstance(x, list) and len(x) <= 5 for x in (items, lost, holding)):
        raise Rejected("bad list")
    out["items"] = []
    for it in items:
        if not isinstance(it, dict) or set(it) != {"unit", "verb", "at"} or it["verb"] not in HEAL_VERBS:
            raise Rejected("bad item")
        u = it["unit"] if it["unit"] == "systemd" and it["verb"] == "reload" else _unit(it["unit"])
        out["items"].append({"unit": u, "verb": it["verb"], "at": _int(it["at"], EPOCH_MIN, EPOCH_MAX, "at")})
    out["lost"] = []
    for it in lost:
        if not isinstance(it, dict) or set(it) != {"unit", "at"}:
            raise Rejected("bad lost")
        out["lost"].append({"unit": _unit(it["unit"]), "at": _int(it["at"], EPOCH_MIN, EPOCH_MAX, "at")})
    out["holding"] = [_unit(u) for u in holding]
    return out


def _uid_label(uid: int) -> str:
    try:
        import pwd
        return f"{pwd.getpwuid(uid).pw_name}({uid})"
    except (KeyError, ImportError):
        return f"uid {uid}"


def _host_label() -> str:
    from common import config
    return config.site().v("operator", "host_label")


def _heal_action(action: str) -> str:
    return HEAL_ACTIONS[action].replace("<prefix>", paths.PREFIX)


def _short(unit: str) -> str:
    """score for <prefix>-job-score.service (the daily line's names)."""
    job = f"{paths.PREFIX}-job-"
    if unit.startswith(job):
        unit = unit[len(job):]
    return unit[:-len(".service")] if unit.endswith(".service") else unit


def _hm(t: int, fmt: str = "%H:%M") -> str:
    return time.strftime(fmt, time.localtime(t))


def render_heal(alert: dict, host: str, peer_uid: int | None) -> str:
    frm = "from=" + (_uid_label(peer_uid) if isinstance(peer_uid, int) else "unknown")
    if alert["kind"] == "heal-alert":
        if "unit" not in alert:
            return f"[{host}] heal: {_heal_action(alert['action'])} (journalctl -u {paths.PREFIX}-heal) {frm}"
        u = alert["unit"]
        parts = [f"[{host}] heal: {u}", "stopped" if alert["action"] == "inactive" else "failed"]
        if "since" in alert:
            parts.append("since " + _hm(alert["since"]))
        if "cause" in alert:
            parts.append(f"cause={alert['cause']}")
        if "exit_code" in alert:
            parts.append(f"exit={alert['exit_code']}")
        if "restarts" in alert:
            parts.append(f"restarts={alert['restarts']}")
        parts.append(f"action={_heal_action(alert['action'])}")
        since = f' --since "{_hm(alert["since"], "%Y-%m-%d %H:%M")}"' if "since" in alert else ""
        parts.append(f"read: journalctl -u {u}{since}")
        parts.append(frm)
        return " ".join(parts)
    n = alert["healed"]
    head = f"[{host}] healed {n} thing{'' if n == 1 else 's'} since {_hm(alert['since'], '%a %H:%M')}"
    names = [f"{_short(i['unit'])} ({HEAL_VERBS[i['verb']]} {_hm(i['at'])})" for i in alert["items"]]
    line = head + (": " + ", ".join(names) if names else "")
    if alert["more"]:
        line += f" and {alert['more']} more (/var/lib/{paths.PREFIX}-heal/ledger.jsonl)"
    if alert["lost"]:
        line += "; lost reports (the alert service was down): " + ", ".join(
            f"{_short(i['unit'])} failed {_hm(i['at'])}" for i in alert["lost"])
    if alert["holding"]:
        line += "; holding: " + ", ".join(_short(u) for u in alert["holding"])
    if alert["paused"]:
        line += "; PAUSED (storm stop)"
    line += f"; {alert['scans']} scans {frm}"
    return line


def _page() -> str:
    from common import config
    return config.site().v("approve", "rp_id")


def render(alert: dict, host: str | None = None, peer_uid: int | None = None, page: str | None = None) -> str:
    """Fixed template; every piece is already sanitized. The sender's kernel uid (SO_PEERCRED) is always
    shown, because the socket is 0666 and any local process can submit (review): a job forging an
    alert about another unit is visible as such. page: the approval page's host name ([approve] rp_id)."""
    host = _host_label() if host is None else host
    if alert["kind"] == "approve-away":
        page = _page() if page is None else page
        line = f"[{host}] approval: a touch has waited since {time.strftime('%H:%M', time.localtime(alert['since']))}"
        if alert["more"]:
            line += f" (+{alert['more']} more)"
        if page:
            line += f". Open: https://{page}/" + (f"r/{alert['request']}" if alert["request"] else "")
        return line
    if alert["kind"] in HEAL_KINDS:
        return render_heal(alert, host, peer_uid)
    if alert["kind"] == "approve-push":
        return f"[{host}] approval: phone alerts {'on' if alert['on'] else 'off'} for phone {alert['id']}"
    parts = [f"[{host}] {alert['kind']}"]
    if "unit" in alert:
        parts.append(alert["unit"])
    if "exit_code" in alert:
        parts.append(f"exit={alert['exit_code']}")
    if "hop" in alert:
        parts.append(f"hop={alert['hop']}")
    for k, v in sorted(alert.get("counts", {}).items()):
        parts.append(f"{k}={v}")
    parts.append("from=" + (_uid_label(peer_uid) if isinstance(peer_uid, int) else "unknown"))
    return " ".join(parts)


class _Budget:
    """One sender's windows: per key, overall, and the dedupe fingerprints."""

    def __init__(self):
        self.keys: dict[str, deque] = {}
        self.all: deque = deque()
        self.seen: dict[str, float] = {}


class Limiter:
    """Per-key and global sliding-window limits plus a dedupe window on identical alerts, all kept per sender.

    The sender is the caller's kernel uid. Alerts from one uid never count against another uid's limits or match
    another uid's dedupe fingerprints, so a job that floods the socket, or sends the same alert first, silences only
    itself. The global limit is per uid too."""

    def __init__(self, per_key: int = 3, global_max: int = 20, window: float = 600.0, dedupe: float = 900.0,
                 clock: Callable[[], float] = time.time):
        self.per_key, self.global_max, self.window, self.dedupe = per_key, global_max, window, dedupe
        self.clock = clock
        self.senders: dict[int | None, _Budget] = {}
        self.suppressed = 0
        self.lock = threading.Lock()

    def allow(self, key: str, fingerprint: str, sender: int | None = None) -> bool:
        now = self.clock()
        with self.lock:
            for b in self.senders.values():
                for q in [b.all, *b.keys.values()]:
                    while q and q[0] < now - self.window:
                        q.popleft()
                for fp in [f for f, t in b.seen.items() if t < now - self.dedupe]:
                    del b.seen[fp]
            b = self.senders.setdefault(sender, _Budget())
            if fingerprint in b.seen:
                self.suppressed += 1
                return False
            q = b.keys.setdefault(key, deque())
            if len(q) >= self.per_key or len(b.all) >= self.global_max:
                self.suppressed += 1
                return False
            q.append(now)
            b.all.append(now)
            b.seen[fingerprint] = now
            return True


class TelegramSender:
    def __init__(self, token_file: str, chat_id: str, topic: int = 0, base_url: str = "https://api.telegram.org",
                 timeout: float = 10.0):
        self.token_file, self.chat_id, self.topic = token_file, chat_id, topic
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _token(self) -> str:
        with open(self.token_file) as f:  # read per send: rotation needs no restart, nothing cached
            tok = f.read().strip()
        if not re.fullmatch(r"^[0-9]{5,20}:[A-Za-z0-9_-]{20,80}$", tok):
            raise RuntimeError("alert bot credential has an unexpected shape")
        return tok

    def send_message(self, text: str, *, reply_to: int | None = None) -> int:
        """Send a notice and return the message ID for a later reply, or raise on failure."""
        status, result = self._send(text, reply_to=reply_to, want_id=True)
        if not 200 <= status < 300 or not isinstance(result, dict) or result.get('ok') is not True:
            raise RuntimeError('Telegram did not accept the notice')
        msg = result.get('result')
        message_id = msg.get('message_id') if isinstance(msg, dict) else None
        if type(message_id) is not int or not 0 < message_id < 2**52:
            raise RuntimeError('Telegram did not return a message id')
        return message_id

    def send(self, text: str, topic: int | None = None) -> int:
        """topic: the message thread for this line; None = the default topic."""
        return self._send(text, topic=topic)[0]

    def _send(self, text, *, topic=None, reply_to=None, want_id=False):
        body = {"chat_id": self.chat_id, "text": text[:3500],
                "link_preview_options": {"is_disabled": True}, "disable_notification": False}
        topic = self.topic if topic is None else topic
        if topic:
            body["message_thread_id"] = topic
        if reply_to is not None:
            body['reply_parameters'] = {'message_id': reply_to, 'allow_sending_without_reply': True}
        req = urllib.request.Request(
            f"{self.base_url}/bot{self._token()}/sendMessage", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, json.loads(r.read(65536)) if want_id else None
        except urllib.error.HTTPError as e:
            e.close()
            return e.code, None


class JournalSender:
    """[alert] sender = "journal": the sanitized alert line goes to the journal (stderr of the unit, priority warning
    via the sd-daemon prefix "<4>"). No account and no credential; read it with journalctl -u <prefix>-alert."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stderr

    def send(self, text: str, topic: int | None = None) -> int:
        line = " | ".join(text[:3500].splitlines())
        self.stream.write(f"<4>ALERT {line}\n")
        self.stream.flush()
        return 200


def _heal_uid() -> int | None:
    """The healer's uid: the only sender of the heal kinds."""
    try:
        import pwd
        return pwd.getpwnam(f"{paths.PREFIX}-heal").pw_uid
    except (KeyError, ImportError):
        return None


class AlertService:
    def __init__(self, sender, limiter: Limiter | None = None, log: Log | None = None, host: str | None = None,
                 topics: dict | None = None, heal_uid: Callable[[], int | None] = _heal_uid):
        """topics: alert kind -> Telegram topic id ([alert.telegram] topics); a kind not listed goes to the default."""
        self.heal_uid = heal_uid
        self.sender = sender
        self.limiter = limiter or Limiter()
        self.log = log or Log(f"{paths.PREFIX}-alert")
        self.host = _host_label() if host is None else host
        self.topics = dict(topics or {})

    def handle(self, raw: bytes, peer_uid: int | None) -> dict:
        try:
            msg = json.loads(raw.split(b"\n", 1)[0] or b"null")
            alert = sanitize(msg)
        except (ValueError, Rejected) as e:
            reason = str(e) if isinstance(e, Rejected) else "bad json"
            self.log.event("reject", peer_uid=peer_uid, reason=reason)
            return {"ok": False, "error": reason}
        if alert["kind"] in ROOT_KINDS and peer_uid != 0:
            self.log.event("reject", peer_uid=peer_uid, reason=f"{alert['kind']} only from root")
            return {"ok": False, "error": f"{alert['kind']} only from root"}
        if alert["kind"] in HEAL_KINDS:
            hu = self.heal_uid()
            if hu is None or peer_uid != hu:
                self.log.event("reject", peer_uid=peer_uid, reason="heal kinds only from the healer")
                return {"ok": False, "error": "heal kinds only from the healer"}
        key = alert.get("unit") or alert["kind"]
        fp = json.dumps(alert, sort_keys=True)
        if not self.limiter.allow(key, fp, peer_uid):
            self.log.event("suppress", peer_uid=peer_uid, key=key)
            return {"ok": True, "sent": False, "reason": "rate-limited or duplicate"}
        text = render(alert, self.host, peer_uid)
        topic = self.topics.get(alert["kind"])
        try:
            status = self.sender.send(text, topic) if topic else self.sender.send(text)
            if topic and status != 200:
                # the kind's own topic was refused (a wrong or deleted topic): the line goes to the default topic
                self.log.event("topic-refused", peer_uid=peer_uid, key=key, topic=topic, status=status)
                status = self.sender.send(text)
        except Exception as e:  # noqa: BLE001 - log the type, never the credential
            self.log.event("send-error", peer_uid=peer_uid, key=key, error=type(e).__name__)
            return {"ok": False, "error": "send failed"}
        self.log.event("sent", peer_uid=peer_uid, key=key, status=status)
        return {"ok": status == 200, "sent": status == 200, "status": status}


def _peer_uid(conn: socket.socket) -> int | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", raw)[1]
    except OSError:
        return None


def serve(service: AlertService, path: str, stop: threading.Event | None = None) -> None:
    stop = stop or threading.Event()
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o666)
    s.listen(32)
    s.settimeout(0.5)

    def one(conn):
        with conn:
            conn.settimeout(3)
            uid = _peer_uid(conn)
            data = b""
            try:
                while b"\n" not in data and len(data) < MAX_LINE:
                    chunk = conn.recv(1024)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                return
            resp = service.handle(data[:MAX_LINE], uid)
            try:
                conn.sendall(json.dumps(resp).encode() + b"\n")
            except OSError:
                pass

    try:
        while not stop.is_set():
            try:
                conn, _ = s.accept()
            except socket.timeout:
                continue
            threading.Thread(target=one, args=(conn,), daemon=True).start()
    finally:
        s.close()


def send_alert(msg: dict, path: str | None = None, timeout: float = 5.0) -> dict:
    """Client helper used by notify_fail, probe and the nightly check."""
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(timeout)
    try:
        c.connect(path or paths.ALERT_SOCKET)
        c.sendall(json.dumps(msg).encode() + b"\n")
        line = c.makefile("rb").readline()
        return json.loads(line or b"{}")
    finally:
        c.close()


TOPIC_KIND_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")


def check_topics(topics) -> dict:
    """{kind: topic id}: alert kind names (shape only: a topic for a kind nobody sends is harmless) to positive ids."""
    if not isinstance(topics, dict) or not all(
            isinstance(k, str) and TOPIC_KIND_RE.fullmatch(k) and isinstance(v, int) and not isinstance(v, bool)
            and 0 < v < 2 ** 31 for k, v in topics.items()):
        raise ValueError("topics: alert kind -> a positive topic id")
    return dict(topics)


def load_config(path: str) -> dict:
    """Small JSON config: {"chat_id": "-100...", "topic": 0, "host": "<label>"[, "topics": {kind: id}]} for the
    telegram sender, or {"sender": "journal", "host": "<label>"} for the journal sender."""
    with open(path) as f:
        cfg = json.load(f)
    if cfg.get("sender", "telegram") not in ("telegram", "journal"):
        raise SystemExit('config: sender must be "telegram" or "journal"')
    if cfg.get("sender") == "journal":
        return cfg
    if not isinstance(cfg.get("chat_id"), str) or not re.fullmatch(r"^-?[0-9]{1,20}$", cfg["chat_id"]):
        raise SystemExit("config: chat_id must be a numeric string")
    try:
        cfg["topics"] = check_topics(cfg.get("topics", {}))
    except ValueError as e:
        raise SystemExit(f"config: {e}") from None
    return cfg


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=f"{paths.PREFIX}-alert")
    ap.add_argument("--socket", default=paths.ALERT_SOCKET)
    ap.add_argument("--config", default=f"{paths.ETC}/alert.json")
    ap.add_argument("--credential", default=None, help="default: $CREDENTIALS_DIRECTORY/bot (sealed under the name bot)")
    ap.add_argument("--base-url", default="https://api.telegram.org")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    if cfg.get("sender") == "journal":
        backend = JournalSender()
    else:
        cred = a.credential or os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"), "bot")
        if not os.path.isfile(cred):
            print("alert-bot credential missing", file=sys.stderr)
            return 1
        backend = TelegramSender(cred, cfg["chat_id"], int(cfg.get("topic", 0)), a.base_url)
    svc = AlertService(backend, host=str(cfg.get("host", _host_label()))[:20], topics=cfg.get("topics"))
    svc.log.event("start", socket=a.socket)
    serve(svc, a.socket)
    return 0


if __name__ == "__main__":
    sys.exit(main())
