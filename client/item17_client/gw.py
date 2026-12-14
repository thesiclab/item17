"""The gateway, as seen from a job.

A job class has no network but its own loopback. The framework's bridge listens there and says where in $<PREFIX>_GW
(http://127.0.0.1:<bridge port>, or "unix:<path>" for a bridge on a Unix socket). Every call goes
job -> bridge -> gate -> agentgateway -> upstream, and the gate builds the upstream request from a fixed verb:

  POST /telegram/send  {"text", "topic", "reply_to"}   chat and topics come from the class's manifest, not from here
  POST /telegram/react {"message_id", "emoji"}         the bot's own reaction (emoji on the class's list)
  POST /fetch          {"url": "https://host/path"}    GET/HEAD only, exact hosts from the manifest, no client headers
  POST /wallet-subs/list | /wallet-subs/pay-due {}    the wallet signer's subscriptions (wallet_subs())
  POST /<route>/<verb> {...arguments...}               an adapter route of the site (call()): the adapter holds the
                                                       login, the job sends a fixed verb; the routes are the site's
                                                       (stamped at install, _stamp.ADAPTER_ROUTES)
  the site's gateway routes                            verbs of the site package's own client module (site_gw.py,
                                                       copied in at install): gw.<name> for each name it exports

No credential is ever handled here: the bridge adds the run token, agentgateway adds the upstream credential.
When $<PREFIX>_GW is not set (the operator's own units), active() is False and callers keep their old path.

Answers: the gate relays what came back from upstream with the header X-<Prefix>-Hop. An answer WITHOUT it is the
gate's (or the bridge's) own refusal: that raises Refused, never looks like an upstream status, so a job cannot
mistake a broken gateway for "the site is down, try tomorrow". Standard library only.
"""
import http.client
import json
import os
import urllib.parse

from item17_client import _stamp, env_name, header_name

ENV = env_name("GW")
HOP_HEADER = header_name("Hop")   # set on every answer that came from upstream; absent on the gate's own refusal
FINAL_URL_HEADER = header_name("Final-Url")   # set by the gate when it followed a redirect
TG_CHUNK_BYTES = 3800   # the gate caps a message at 4096 bytes (and the class's own max_bytes)


class Refused(Exception):
    """The gateway itself refused or could not be reached (not an upstream answer)."""

    def __init__(self, status, error, hop):
        super().__init__(f"gateway refused ({hop or 'bridge'} {status}): {error}")
        self.status, self.error, self.hop = status, error, hop


class AdapterError(Exception):
    """call(): the login adapter or its upstream answered something other than 200 (status, error text)."""

    def __init__(self, status, error):
        super().__init__(f"adapter answered {status}: {error}")
        self.status, self.error = status, error


class HTTPStatus(Exception):
    """open_url(): the upstream answered something other than 200."""

    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status = status


def active():
    return bool(os.environ.get(ENV))


def _base():
    url = os.environ.get(ENV, "")
    if url.startswith("unix:/") and ".." not in url.split("/"):
        return "unix", url[len("unix:"):]
    p = urllib.parse.urlsplit(url)
    if p.scheme != "http" or p.hostname not in ("127.0.0.1", "localhost") or not p.port:
        raise Refused(0, f"{ENV} is not a loopback http URL", "bridge")
    return p.hostname, p.port


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP over a Unix stream socket (the bridge's --listen-unix)."""

    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self._path)
        except BaseException:
            s.close()
            raise
        self.sock = s


def _conn(timeout):
    host, port = _base()
    if host == "unix":
        return UnixHTTPConnection(port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


FETCH_BUSY_WAIT = 90.0   # seconds a fetch waits in total for a free gate connection slot


def _gate_busy(e):
    """The gate's own 429 for the class's connection cap: refused at accept, before the request was read, so
    nothing went upstream."""
    return e.status == 429 and e.hop == "gate" and str(e.error).startswith("too many connections")


def _post(path, obj, timeout):
    """(connection, response). The caller reads the body and closes the connection.

    The fetch route (GET/HEAD only) waits for a free slot when the gate answers that the class has all its
    connections open (a job that reads many sources side by side can open more than the class's max_connections).
    Only that refusal, only the fetch route: the gate refuses it at accept, before reading the request, so nothing
    reached upstream. Every other route and refusal raises as before.
    """
    if path != "/fetch":
        return _post_once(path, obj, timeout)
    import random
    import time
    deadline = time.monotonic() + FETCH_BUSY_WAIT
    pause = 0.2
    while True:
        try:
            return _post_once(path, obj, timeout)
        except Refused as e:
            if not _gate_busy(e) or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause * (0.5 + random.random()))
        pause = min(pause * 2, 3.0)


def _post_once(path, obj, timeout):
    body = json.dumps(obj, ensure_ascii=False).encode()
    c = _conn(timeout)
    try:
        c.request("POST", path, body=body, headers={"Content-Type": "application/json", "Connection": "close"})
        r = c.getresponse()
    except (ConnectionRefusedError, FileNotFoundError):
        c.close()
        raise Refused(0, "the bridge is not listening", "bridge") from None
    except BaseException:
        c.close()
        raise
    if r.getheader(HOP_HEADER) is None:
        raw = r.read(65536)
        c.close()
        try:
            d = json.loads(raw)
        except ValueError:
            d = {}
        raise Refused(r.status, str(d.get("error", "no reason given"))[:200], d.get("hop"))
    return c, r


def fetch(url, timeout=30, max_bytes=None):
    """(status, body bytes) of one GET of `url` through the fetch route. A body over max_bytes raises ValueError.
    Network trouble on the way to the bridge raises OSError (as urllib did); a gateway refusal raises Refused."""
    c, r = _post("/fetch", {"url": url, "method": "GET"}, timeout)
    try:
        data = r.read() if max_bytes is None else r.read(max_bytes + 1)
        if max_bytes is not None and len(data) > max_bytes:
            raise ValueError("answer too large")
        return r.status, data
    finally:
        c.close()


class _Answer:
    """open_url()'s answer: read(n) and a context manager, like urllib's (closes the connection)."""

    def __init__(self, conn, resp):
        self._c, self._r = conn, resp
        self.status = resp.status

    def read(self, n=-1):
        return self._r.read() if n is None or n < 0 else self._r.read(n)

    def close(self):
        self._c.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def open_url(url, timeout=120):
    """A streamed GET through the fetch route (large files: the gate streams above 16 MiB). Raises HTTPStatus
    when the upstream did not answer 200, Refused when the gateway refused."""
    c, r = _post("/fetch", {"url": url, "method": "GET"}, timeout)
    if r.status != 200:
        c.close()
        raise HTTPStatus(r.status)
    return _Answer(c, r)


def _chunks(text, limit=TG_CHUNK_BYTES):
    """Split on character boundaries so that every piece is at most `limit` UTF-8 bytes."""
    out, cur, size = [], [], 0
    for ch in text:
        n = len(ch.encode())
        if size + n > limit and cur:
            out.append("".join(cur))
            cur, size = [], 0
        cur.append(ch)
        size += n
    if cur:
        out.append("".join(cur))
    return out or [""]


def telegram_send(text, timeout=20, topic=None, reply_to=None):
    """Send `text` (split into pieces of at most 3800 bytes) to the class's own chat and topic. Returns the
    message ids. Raises RuntimeError when Telegram refuses, Refused when the gate does (e.g. a word outside a
    restricted class's list). `topic` (an id from the class's manifest list) and `reply_to` (the first piece replies
    to that message; the class's manifest must allow replies) are checked by the gate."""
    ids = []
    for n, chunk in enumerate(_chunks(text)):
        obj = {"text": chunk}
        if topic is not None:
            obj["topic"] = int(topic)
        if reply_to is not None and n == 0:
            obj["reply_to"] = int(reply_to)
        c, r = _post("/telegram/send", obj, timeout)
        try:
            raw = r.read(65536)
        finally:
            c.close()
        try:
            d = json.loads(raw)
        except ValueError:
            d = {}
        if r.status != 200 or not d.get("ok"):
            raise RuntimeError(f"telegram said: {d.get('description') or r.status}")
        res = d.get("result")
        if isinstance(res, dict) and isinstance(res.get("message_id"), int):
            ids.append(res["message_id"])
    return ids


def wallet_subs(verb, timeout=120):
    """The wallet signer's subscriptions (route wallet-subs, docs/wallet.md): verb "list" -> {"subscriptions",
    "due"}, "pay-due" -> {"results": [...]}, one per due subscription. Raises AdapterError when the signer refused,
    Refused when the gate did."""
    if verb not in ("list", "pay-due"):
        raise ValueError(f"gw.wallet_subs: bad verb {verb}")
    c, r = _post(f"/wallet-subs/{verb}", {}, timeout)
    d = json_answer(c, r, 256 * 1024)
    if r.status != 200 or not isinstance(d, dict):
        err = d.get("error") if isinstance(d, dict) else None
        raise AdapterError(r.status, str(err or "answer is not JSON")[:200])
    return d


def telegram_react(message_id, emoji, timeout=20):
    """Set the bot's own reaction on one message of the class's chat (the gate's react verb; the emoji must
    be on the class's list). Returns True. Raises RuntimeError when Telegram refuses, Refused when the gate does."""
    c, r = _post("/telegram/react", {"message_id": int(message_id), "emoji": emoji}, timeout)
    try:
        raw = r.read(65536)
    finally:
        c.close()
    try:
        d = json.loads(raw)
    except ValueError:
        d = {}
    if r.status != 200 or not d.get("ok"):
        raise RuntimeError(f"telegram said: {d.get('description') or r.status}")
    return True


def fetch_page(url, timeout=30, max_bytes=None):
    """One GET through the fetch route with what a page reader needs: (status, content type,
    the final URL the gate landed on, body bytes). A body over max_bytes raises ValueError; a gateway refusal raises
    Refused. The gate follows redirects only within the class's hosts. The gate sends X-<Prefix>-Final-Url exactly
    when it followed a redirect (and refuses the fetch when it cannot say where it landed), so a missing header
    means the answer is from `url` itself. max_bytes None reads what the gate passes, which the route's max_bytes
    caps."""
    c, r = _post("/fetch", {"url": url, "method": "GET"}, timeout)
    try:
        data = r.read() if max_bytes is None else r.read(max_bytes + 1)
        if max_bytes is not None and len(data) > max_bytes:
            raise ValueError("answer too large")
        return r.status, (r.getheader("content-type") or ""), (r.getheader(FINAL_URL_HEADER) or url), data
    finally:
        c.close()


def adapter_routes():
    """The site's adapter routes a job may call (stamped at install from the site package's registry)."""
    return tuple(_stamp.ADAPTER_ROUTES)


ADAPTER_ROUTES = adapter_routes()


def call(route, verb, args=None, timeout=60):
    """One adapter verb: POST /<route>/<verb> with the arguments as JSON. Returns the adapter's JSON answer.
    Raises AdapterError when the adapter or its upstream refused (e.g. 503 while the upstream refuses logins),
    Refused when the gate did (a verb or argument outside the class's manifest), ValueError for a route that is not
    one of the site's adapter routes."""
    if route not in ADAPTER_ROUTES or not isinstance(verb, str) or not verb.replace("_", "").isalnum():
        raise ValueError(f"gw.call: bad route or verb {route}/{verb}")
    c, r = _post(f"/{route}/{verb}", args or {}, timeout)
    try:
        raw = r.read(64 * 1024 * 1024)
    finally:
        c.close()
    try:
        d = json.loads(raw)
    except ValueError:
        d = None
    if r.status != 200:
        err = d.get("error") if isinstance(d, dict) else None
        raise AdapterError(r.status, str(err or "no reason given")[:200])
    if d is None:
        raise AdapterError(r.status, "answer is not JSON")
    return d


# ---------------------------------------------------------------- the site's own client verbs

def json_answer(c, r, cap=64 * 1024 * 1024):
    """Read a whole answer (capped) and close the connection: the decoded JSON, or None when it is not JSON. For the
    site's client module (site_gw.py)."""
    try:
        raw = r.read(cap)
    finally:
        c.close()
    try:
        return json.loads(raw)
    except ValueError:
        return None


def __getattr__(name):
    """gw.<name> for every name in site_gw.__all__ (the site package's client module; an unstamped tree has none).
    Looked up when asked for, not at import: site_gw imports gw itself, so either may be imported first."""
    from item17_client import site_gw
    exported = getattr(site_gw, "__all__", ())
    g = globals()
    for n in exported:
        if not isinstance(n, str) or n.startswith("_") or n in g:
            raise AttributeError(f"site_gw exports {n!r}: a new public name, not one of gw's own")
    if name in exported:
        return getattr(site_gw, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
