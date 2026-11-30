"""urllib.request.urlopen over the gateway's fetch route, for code that was written against urllib.

Under a job class ($<PREFIX>_GW set) a job has no network but the bridge. `install()` swaps urllib.request.urlopen
for `urlopen` below in this process only, so code that reads feeds, APIs and pages with urllib keeps its own code,
retries and limits and simply goes out through the gate. Outside a class (no $<PREFIX>_GW) `install()` does nothing
and urllib is untouched.

What changes for the caller under the gateway (all by the gate's design):
- GET and HEAD only; a request with a body raises urllib.error.URLError ("fetch route: GET or HEAD only").
- https only: an http:// URL is asked for as https://.
- The gate follows redirects itself, only to hosts on the class's list; off the list is a refusal. It names where it
  landed (X-<Prefix>-Final-Url), and geturl() returns that, so a caller's own same-site and robots.txt checks still
  see a redirect.
- The class's own request headers (User-Agent, Accept, ...) are not sent: the fetch shim sends its own.
- Hosts not in the class manifest are refused by the gate (raised here as URLError with the gate's reason).
- Statuses other than 2xx raise urllib.error.HTTPError with the upstream status, as urllib does.
"""

from __future__ import annotations

import email.message
import io
import os
import urllib.error
import urllib.request

from item17_client import gw

_ORIGINAL = urllib.request.urlopen


class Response(io.BufferedIOBase):
    """What urlopen returns: read/read1/readline, status, getcode(), headers, geturl(), a context manager."""

    def __init__(self, conn, resp, url):
        super().__init__()
        self._c, self._r, self.url = conn, resp, url
        self.status = self.code = resp.status
        self.reason = getattr(resp, "reason", "")
        self.headers = self.msg = resp.msg if isinstance(getattr(resp, "msg", None), email.message.Message) \
            else email.message.Message()

    def read(self, n=-1):
        return self._r.read() if n is None or n < 0 else self._r.read(n)

    def read1(self, n=-1):
        return self.read(65536 if n is None or n < 0 else n)

    def readline(self, limit=-1):
        return self._r.readline() if limit is None or limit < 0 else self._r.readline(limit)

    def readable(self):
        return True

    def getcode(self):
        return self.status

    def geturl(self):
        final = self.headers.get(gw.FINAL_URL_HEADER) if self.headers is not None else None
        if isinstance(final, str) and final.startswith("https://") and not any(c in final for c in "\r\n "):
            return final
        return self.url

    def info(self):
        return self.headers

    def getheader(self, name, default=None):
        return self.headers.get(name, default)

    def close(self):
        try:
            self._c.close()
        finally:
            super().close()


def _url_and_method(req):
    if isinstance(req, urllib.request.Request):
        if req.data is not None:
            raise urllib.error.URLError("fetch route: GET or HEAD only (a request body was given)")
        method = req.get_method()
        url = req.full_url
    else:
        method, url = "GET", str(req)
    if method not in ("GET", "HEAD"):
        raise urllib.error.URLError(f"fetch route: GET or HEAD only (not {method})")
    if url.startswith("http://"):
        url = "https://" + url[len("http://"):]
    return url, method


def urlopen(req, data=None, timeout=60, **_kw):
    """urllib.request.urlopen through the gateway's fetch route (signature compatible; extra keywords ignored)."""
    if data is not None:
        raise urllib.error.URLError("fetch route: GET or HEAD only (a request body was given)")
    url, method = _url_and_method(req)
    try:
        c, r = gw._post("/fetch", {"url": url, "method": method}, timeout)
    except gw.Refused as e:
        raise urllib.error.URLError(f"gateway refused ({e.hop or 'gate'}): {e.error}") from None
    if not 200 <= r.status < 300:
        status, msg = r.status, r.msg
        try:
            body = io.BytesIO(r.read(65536))
        finally:
            c.close()
        raise urllib.error.HTTPError(url, status, getattr(r, "reason", "") or "upstream error", msg, body)
    return Response(c, r, url)


def install(environ=None):
    """Swap urllib.request.urlopen for the gateway version when this process runs as a job class. Idempotent.
    Returns True when installed."""
    env = os.environ if environ is None else environ
    if not env.get(gw.ENV):
        return False
    urllib.request.urlopen = urlopen
    return True


def uninstall():
    urllib.request.urlopen = _ORIGINAL
