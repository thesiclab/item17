# SPDX-License-Identifier: Apache-2.0
"""approve-push: one Web Push to each opted-in phone when something new waits for a touch (docs/approve.md, Phone
alerts). The job class approve-push (examples/classes/approve-push/job.toml), a long-running service. Every LOOP_S
seconds it reads:

  - the touch circle's state ($APPROVE_PUSH_INDICATOR, /srv/pub/<prefix>-approve/indicator.json, written by the desk
    touch service): fresh = `at` at most 60 s old and at most 30 s in the future;
  - the subscriptions ($APPROVE_PUSH_SUBSCRIPTIONS, /srv/pub/<prefix>-approve-push/subscriptions.json, written by the
    approval service after a passkey-signed opt-in on the page): at most 8; a bad entry is skipped and logged.

When the circle is fresh and red and a request id waits that a subscription has not been told about, it waits until
the first such id has been seen for COALESCE_S (a burst gives one push), then sends ONE push to that subscription
(never more than one per SLOT_S) and marks every waiting id announced ($APPROVE_PUSH_STATE_DIR/pushed.json; an id is
forgotten 24 h after it left the queue).

A push is POST <gateway>/webpush/<endpoint path> with no body, Authorization "vapid t=<JWT>, k=<public key>"
(RFC 8292), TTL 900, Urgency high, Topic <prefix>-approve. The phone's service worker asks the approval page what
waits; the push carries no approval power. 200/201/202: sent. 404/410: the subscription is gone (gone.json; never sent
to again). Anything else (413, 429, 5xx, no answer): logged, not retried, and the subscription rests RETRY_S.

The VAPID key is $CREDENTIALS_DIRECTORY/vapid-key (PEM, EC P-256), sealed for this class only; the JWT is signed with
/usr/bin/openssl (argument lists, an empty environment but PATH and LC_ALL, timeouts) and reused until an hour before
it expires. Neither the key nor the JWT is ever logged.

  push.py                    the service
  push.py --test             counts and freshness of both files, the key's public half, one JWT built and verified;
                             sends nothing; exit 0 only when the key loads and the JWT verifies
  push.py --public-key PEM   print the base64url uncompressed public key (65 bytes) of a PEM private key
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

FW_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (FW_ROOT, os.path.join(FW_ROOT, "client")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from common.log import Log  # noqa: E402
from item17_client import env_name, heartbeat, prefix  # noqa: E402

OPENSSL = "/usr/bin/openssl"
OPENSSL_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
OPENSSL_TIMEOUT_S = 10
OUT_MAX = 64 * 1024
SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")

PUSH_HOST = "fcm.googleapis.com"
AUD = "https://" + PUSH_HOST
DEFAULT_SUB = "mailto:approvals@example.invalid"
JWT_LIFE_S = 43200                # 12 h (RFC 8292 allows up to 24 h)
JWT_RENEW_S = 3600                # a new JWT an hour before the old one expires
TTL_S = 900                       # after 15 minutes the Telegram reminder takes over; an older push is useless
URGENCY = "high"
TOPIC = f"{prefix()}-approve"[:32]    # a newer push replaces one the phone has not received yet

LOOP_S = 2.0
COALESCE_S = 3
SLOT_S = 20
RETRY_S = 60
FORGET_S = 86400
FRESH_S = 60
FUTURE_S = 30
SEND_TIMEOUT_S = 15
FILE_MAX = 64 * 1024
SUBS_MAX = 8

PATH_RE = re.compile(r"^/(fcm/send|wp)/[A-Za-z0-9_:-]{16,1024}$")
SUB_ID_RE = re.compile(r"^[0-9a-f]{8}$")
LABEL_RE = re.compile(r"^[a-z0-9-]{1,32}$")
REQUEST_RE = re.compile(r"^q[0-9]{14}-[0-9a-f]{8}$")
GW_HTTP_RE = re.compile(r"^http://127\.0\.0\.1:([0-9]{2,5})/?$")
GW_UNIX_RE = re.compile(r"^unix:(/[A-Za-z0-9._/-]+)$")
IND_KEYS = {"v", "state", "text", "more", "request", "since", "window_until", "touch", "at", "waiting"}
WAITING_MAX = 50


class PushError(Exception):
    pass


# ------------------------------------------------------------------ small helpers


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _strict_json(b: bytes):
    def pairs(ps):
        out = {}
        for k, v in ps:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out
    return json.loads(b.decode("utf-8"), object_pairs_hook=pairs)


def read_small(path: str, cap: int = FILE_MAX) -> bytes | None:
    """The file's bytes (None when it does not exist). Never follows a link; a file over the cap raises."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        b = os.read(fd, cap + 1)
    finally:
        os.close(fd)
    if len(b) > cap:
        raise PushError("file over the size cap")
    return b


def atomic_write(path: str, obj) -> None:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(path) + ".")
    try:
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            os.close(fd)
        if os.path.exists(tmp):
            os.unlink(tmp)


# ------------------------------------------------------------------ openssl and the VAPID JWT


def openssl(args: list[str], data: bytes = b"", run=subprocess.run) -> bytes:
    try:
        p = run([OPENSSL, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(OPENSSL_ENV),
                timeout=OPENSSL_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PushError(f"openssl: {type(e).__name__}") from None
    if p.returncode != 0:
        raise PushError(f"openssl {args[0]} exited {p.returncode}")
    if len(p.stdout) > OUT_MAX:
        raise PushError("openssl output over the cap")
    return p.stdout


def public_key_raw(key_path: str, run=subprocess.run) -> bytes:
    """The 65-byte uncompressed P-256 point of a PEM EC private key (PKCS#8 or SEC1)."""
    der = openssl(["pkey", "-in", key_path, "-pubout", "-outform", "DER"], run=run)
    if len(der) != len(SPKI_P256_PREFIX) + 64 or not der.startswith(SPKI_P256_PREFIX):
        raise PushError("the VAPID key is not an EC P-256 key")
    return der[len(SPKI_P256_PREFIX) - 1:]       # 0x04 || X || Y


def _der_len(b: bytes, i: int) -> tuple[int, int]:
    if i >= len(b):
        raise PushError("DER: truncated")
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    if k == 0 or k > 2 or i + 1 + k > len(b):
        raise PushError("DER: bad length")
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def der_to_raw(der: bytes, size: int = 32) -> bytes:
    """ECDSA-Sig-Value SEQUENCE { INTEGER r, INTEGER s } -> r || s, each left-padded to `size` bytes (JOSE ES256)."""
    if len(der) < 8 or der[0] != 0x30:
        raise PushError("DER: not a sequence")
    n, i = _der_len(der, 1)
    if i + n != len(der):
        raise PushError("DER: sequence length")
    out = b""
    for _ in range(2):
        if i >= len(der) or der[i] != 0x02:
            raise PushError("DER: not an integer")
        n, i = _der_len(der, i + 1)
        v = der[i:i + n]
        i += n
        if len(v) != n or n == 0:
            raise PushError("DER: integer length")
        v = v.lstrip(b"\x00")
        if len(v) > size:
            raise PushError("DER: integer too large")
        out += v.rjust(size, b"\x00")
    if i != len(der):
        raise PushError("DER: trailing bytes")
    return out


def raw_to_der(raw: bytes) -> bytes:
    """r || s -> DER (for verifying a JWT with openssl)."""
    if len(raw) != 64:
        raise PushError("raw signature length")

    def integer(x: bytes) -> bytes:
        x = x.lstrip(b"\x00") or b"\x00"
        if x[0] & 0x80:
            x = b"\x00" + x
        return b"\x02" + bytes([len(x)]) + x
    body = integer(raw[:32]) + integer(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


def jwt_signing_input(now: int, sub: str) -> tuple[str, int]:
    exp = int(now) + JWT_LIFE_S
    h = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"aud": AUD, "exp": exp, "sub": sub}, separators=(",", ":")).encode())
    return f"{h}.{p}", exp


def sign_jwt(key_path: str, now: int, sub: str, run=subprocess.run) -> tuple[str, int]:
    si, exp = jwt_signing_input(now, sub)
    der = openssl(["dgst", "-sha256", "-sign", key_path], si.encode("ascii"), run=run)
    return si + "." + b64u(der_to_raw(der)), exp


def verify_jwt(jwt: str, pub_raw: bytes, run=subprocess.run) -> bool:
    """True when the JWT's ES256 signature verifies against the public key (openssl, temp files)."""
    try:
        h, p, s = jwt.split(".")
        sig = raw_to_der(b64u_decode(s))
    except (ValueError, PushError):
        return False
    with tempfile.TemporaryDirectory() as d:
        pk, sg = os.path.join(d, "pub.der"), os.path.join(d, "sig")
        with open(pk, "wb") as f:
            f.write(SPKI_P256_PREFIX[:-1] + pub_raw)
        with open(sg, "wb") as f:
            f.write(sig)
        try:
            out = openssl(["dgst", "-sha256", "-verify", pk, "-keyform", "DER", "-signature", sg],
                          f"{h}.{p}".encode("ascii"), run=run)
        except PushError:
            return False
    return b"Verified OK" in out


class Vapid:
    """The class's VAPID identity: its public key and a cached JWT."""

    def __init__(self, key_path: str, sub: str = DEFAULT_SUB, clock=time.time, run=subprocess.run):
        self.key_path, self.sub, self.clock, self.run = key_path, sub, clock, run
        self.pub = public_key_raw(key_path, run=run)
        self._jwt: str | None = None
        self._exp = 0

    def authorization(self) -> str:
        now = int(self.clock())
        if self._jwt is None or now >= self._exp - JWT_RENEW_S:
            self._jwt, self._exp = sign_jwt(self.key_path, now, self.sub, run=self.run)
        return f"vapid t={self._jwt}, k={b64u(self.pub)}"


# ------------------------------------------------------------------ the two input files


def parse_subscriptions(raw: bytes | None, log: Log | None = None) -> list[dict]:
    """The usable subscriptions: [{"id","path","label"}]. A missing file is none; a bad file is none (logged); a bad
    entry is skipped (logged); at most SUBS_MAX."""
    if raw is None:
        return []
    try:
        d = _strict_json(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        if log:
            log.event("subscriptions_unreadable")
        return []
    if not isinstance(d, dict) or d.get("v") != 1 or not _int(d.get("v")) or set(d) != {"v", "subscriptions"} or \
            not isinstance(d["subscriptions"], list):
        if log:
            log.event("subscriptions_shape")
        return []
    out, seen = [], set()
    for i, e in enumerate(d["subscriptions"]):
        why = sub_problem(e)
        if why is None and e["id"] in seen:
            why = "duplicate id"
        if why is None and len(out) >= SUBS_MAX:
            why = f"more than {SUBS_MAX}"
        if why:
            if log:
                log.event("subscription_skipped", index=i, why=why)
            continue
        seen.add(e["id"])
        out.append({"id": e["id"], "path": e["endpoint"][len(AUD):], "label": e["label"]})
    return out


def sub_problem(e) -> str | None:
    fields = {"id", "endpoint", "label", "added"}
    if not isinstance(e, dict) or e.keys() not in (fields, fields | {"p256dh", "auth"}):
        return "entry keys"
    if not isinstance(e["id"], str) or not SUB_ID_RE.fullmatch(e["id"]):
        return "id"
    if not isinstance(e["label"], str) or not LABEL_RE.fullmatch(e["label"]):
        return "label"
    if not _int(e["added"]):
        return "added"
    ep = e["endpoint"]
    if not isinstance(ep, str) or not ep.startswith(AUD + "/"):
        return "endpoint host"
    if not PATH_RE.fullmatch(ep[len(AUD):]):
        return "endpoint path"
    return None


def parse_indicator(raw: bytes | None, now: float) -> dict | None:
    """{"state", "waiting": set} when the circle's file is well formed and fresh; None otherwise (missing, malformed,
    stale, from the future)."""
    if raw is None:
        return None
    try:
        d = _strict_json(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or set(d) != IND_KEYS or d.get("v") != 1 or not _int(d["v"]):
        return None
    if d["state"] not in ("red", "green", "grey") or not _int(d["at"]) or not isinstance(d["waiting"], list) or \
            len(d["waiting"]) > WAITING_MAX or \
            not all(isinstance(x, str) and REQUEST_RE.fullmatch(x) for x in d["waiting"]):
        return None
    if d["at"] > now + FUTURE_S or now - d["at"] > FRESH_S:
        return None
    return {"state": d["state"], "waiting": set(d["waiting"])}


# ------------------------------------------------------------------ sending


class Gateway:
    """POST /webpush/<path> to the class's bridge: http://127.0.0.1:PORT or unix:PATH ($<PREFIX>_GW)."""

    def __init__(self, gw: str):
        m, u = GW_HTTP_RE.fullmatch(gw or ""), GW_UNIX_RE.fullmatch(gw or "")
        if not m and not u:
            raise PushError("not inside the job class (no gateway)")
        self.port = int(m.group(1)) if m else None
        self.unix = u.group(1) if u else None

    def _conn(self) -> http.client.HTTPConnection:
        if self.port is not None:
            return http.client.HTTPConnection("127.0.0.1", self.port, timeout=SEND_TIMEOUT_S)
        c = http.client.HTTPConnection("localhost", timeout=SEND_TIMEOUT_S)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(SEND_TIMEOUT_S)
        try:
            s.connect(self.unix)
        except OSError:
            s.close()
            raise
        c.sock = s
        return c

    def send(self, path: str, authorization: str) -> int | None:
        """One payload-free push: nothing about a request travels; the phone asks the page what waits."""
        try:
            c = self._conn()
        except OSError:
            return None
        try:
            headers = {"Authorization": authorization, "TTL": str(TTL_S), "Urgency": URGENCY, "Topic": TOPIC,
                       "Content-Length": "0"}
            c.request("POST", "/webpush" + path, body=b"", headers=headers)
            r = c.getresponse()
            r.read(4096)
            return r.status
        except (OSError, http.client.HTTPException):
            return None
        finally:
            c.close()


class Pusher:
    """The decision: who gets a push now. Clock and sender injected (tests)."""

    def __init__(self, state_dir: str, send, log: Log, clock=time.time):
        self.state_dir, self.send, self.log, self.clock = state_dir, send, log, clock
        self.first_seen: dict[str, float] = {}       # request id -> when this process first saw it waiting
        self.last_sent: dict[str, float] = {}        # subscription id -> last push attempt
        self.rest_until: dict[str, float] = {}       # subscription id -> no push before (after an error)
        self.announced = self._load("pushed.json", "subs", dict)    # sub id -> {request id: last seen waiting}
        self.gone = set(self._load("gone.json", "gone", list))

    def _load(self, name: str, key: str, typ):
        try:
            raw = read_small(os.path.join(self.state_dir, name), 1 << 20)
            d = _strict_json(raw) if raw is not None else None
            v = d.get(key) if isinstance(d, dict) and d.get("v") == 1 else None
            return v if isinstance(v, typ) else typ()
        except (OSError, PushError, UnicodeDecodeError, ValueError):
            self.log.event("state_unreadable", file=name)
            return typ()

    def _save(self) -> None:
        try:
            atomic_write(os.path.join(self.state_dir, "pushed.json"), {"v": 1, "subs": self.announced})
            atomic_write(os.path.join(self.state_dir, "gone.json"), {"v": 1, "gone": sorted(self.gone)})
        except OSError as e:
            self.log.event("state_write_failed", err=type(e).__name__)

    def step(self, ind: dict | None, subs: list[dict]) -> int:
        """One turn; returns how many pushes were attempted."""
        now = self.clock()
        if ind is None or ind["state"] == "grey":
            return 0
        waiting = ind["waiting"] if ind["state"] == "red" else set()
        for rid in waiting:
            self.first_seen.setdefault(rid, now)
        self.first_seen = {k: v for k, v in self.first_seen.items() if k in waiting}
        changed = False
        for sid in list(self.announced):           # forget ids gone from the queue for FORGET_S
            ann = self.announced[sid]
            for rid in list(ann):
                if rid in waiting:
                    if now - ann[rid] >= 60:
                        ann[rid], changed = int(now), True
                elif now - ann[rid] >= FORGET_S:
                    del ann[rid]
                    changed = True
            if not ann:
                del self.announced[sid]
                changed = True
        sent = 0
        for s in subs:
            sid = s["id"]
            if sid in self.gone:
                continue
            ann = self.announced.get(sid, {})
            new = waiting - set(ann)
            if not new or now - min(self.first_seen[r] for r in new) < COALESCE_S:
                continue
            if now - self.last_sent.get(sid, -1e18) < SLOT_S or now < self.rest_until.get(sid, 0):
                continue
            status = self.send(s["path"])
            sent += 1
            self.last_sent[sid] = now
            ann = self.announced.setdefault(sid, {})
            for rid in waiting:
                ann[rid] = int(now)
            changed = True
            if status in (200, 201, 202):
                self.log.event("pushed", subscription=sid, label=s["label"], waiting=len(waiting), new=len(new))
            elif status in (404, 410):
                self.gone.add(sid)
                self.log.event("subscription_gone", subscription=sid, label=s["label"], status=status)
            else:
                self.rest_until[sid] = now + RETRY_S
                self.log.event("push_failed", subscription=sid, label=s["label"],
                               status=status if status is not None else "no answer")
        if changed:
            self._save()
        return sent


# ------------------------------------------------------------------ entry points


def key_path_from_env(environ) -> str:
    d = environ.get("CREDENTIALS_DIRECTORY") or ""
    if not d.startswith("/"):
        raise PushError("no CREDENTIALS_DIRECTORY: the unit loads no vapid-key")
    p = os.path.join(d, "vapid-key")
    if not os.path.isfile(p):
        raise PushError("vapid-key missing")
    return p


def run_test(environ, log: Log) -> int:
    now = time.time()
    ok = True
    for name, env in (("indicator", "APPROVE_PUSH_INDICATOR"), ("subscriptions", "APPROVE_PUSH_SUBSCRIPTIONS")):
        p = environ.get(env) or ""
        try:
            raw = read_small(p) if p else None
        except (OSError, PushError) as e:
            print(f"{name}: unreadable ({type(e).__name__})")
            continue
        if name == "indicator":
            ind = parse_indicator(raw, now)
            print(f"indicator: {'missing' if raw is None else 'fresh ' + ind['state'] if ind else 'stale or malformed'}"
                  + (f", {len(ind['waiting'])} waiting" if ind else ""))
        else:
            subs = parse_subscriptions(raw, log)
            print(f"subscriptions: {'none (no file)' if raw is None else len(subs)}")
    try:
        v = Vapid(key_path_from_env(environ), environ.get("APPROVE_PUSH_SUB") or DEFAULT_SUB)
        print(f"vapid key: P-256, public sha256 {hashlib.sha256(v.pub).hexdigest()[:8]}, public {b64u(v.pub)}")
        jwt = v.authorization().split("t=", 1)[1].split(",", 1)[0]
        if verify_jwt(jwt, v.pub):
            print("jwt: built and verified with openssl (nothing sent)")
        else:
            print("jwt: DOES NOT VERIFY")
            ok = False
    except PushError as e:
        print(f"vapid key: {e}")
        ok = False
    return 0 if ok else 1


def serve(environ, log: Log) -> int:
    state_dir = environ.get("APPROVE_PUSH_STATE_DIR") or ""
    if not state_dir.startswith("/"):
        log.event("refused_to_start", why="no APPROVE_PUSH_STATE_DIR")
        return 78
    try:
        vapid = Vapid(key_path_from_env(environ), environ.get("APPROVE_PUSH_SUB") or DEFAULT_SUB)
        gw = Gateway(environ.get(env_name("GW")) or "")
    except PushError as e:
        log.event("refused_to_start", why=str(e))
        return 78
    pusher = Pusher(state_dir, lambda path: gw.send(path, vapid.authorization()), log)
    ind_p, sub_p = environ.get("APPROVE_PUSH_INDICATOR") or "", environ.get("APPROVE_PUSH_SUBSCRIPTIONS") or ""
    log.event("start", public=hashlib.sha256(vapid.pub).hexdigest()[:8])
    while True:
        t0 = time.monotonic()
        try:
            ind = parse_indicator(read_small(ind_p), time.time())
        except (OSError, PushError):
            ind = None
        try:
            subs = parse_subscriptions(read_small(sub_p), None)
        except (OSError, PushError):
            subs = []
        try:
            pusher.step(ind, subs)
        except Exception as e:  # noqa: BLE001 - one bad turn must not stop the heartbeat
            log.event("step_failed", err=type(e).__name__)
        heartbeat.beat()
        time.sleep(max(0.1, LOOP_S - (time.monotonic() - t0)))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="approve-push")
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--public-key", metavar="PEM")
    a = ap.parse_args(argv)
    log = Log("approve-push")
    if a.public_key:
        try:
            print(b64u(public_key_raw(a.public_key)))
        except PushError as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
        return 0
    if a.test:
        return run_test(os.environ, log)
    return serve(os.environ, log)


if __name__ == "__main__":
    sys.exit(main())
