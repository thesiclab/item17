"""Send only the approval gate's prepared requests over an outbound connection."""

import http.client
import os
import socket
import struct
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import approve_canon as canon, approve_mobile as wire, paths  # noqa: E402


class NoRedirects(HTTPRedirectHandler):
    # Host transport proofs bind the exact path; never forward one to another origin.
    def redirect_request(self, *args, **kwargs):
        return None


def local(path, op, body, *, owner=0):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(15)
        peer.connect(os.fspath(path))
        _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != owner:
            raise OSError("untrusted approval service peer")
        peer.sendall(canon.canonical({"v": 1, "op": op, "body": body}) + b"\n")
        with peer.makefile("rb") as response:
            line = response.readline(64 * 1024 + 1)
    if not line.endswith(b"\n") or len(line) > 64 * 1024:
        raise OSError("invalid approval service response")
    return canon.parse(line[:-1])


def exchange(opener, task):
    raw = canon.b64u_decode(task["body_b64u"]) if task["body_b64u"] else None
    # Cloudflare's browser integrity check refuses urllib's default User-Agent (error 1010).
    request = Request(task["url"], data=raw, headers={"Authorization": task["authorization"], "User-Agent": "item17-host/1",
                      "Content-Type": "application/json", "Accept": "application/json"}, method=task["method"])
    try:
        with opener.open(request, timeout=8) as response:
            data = response.read(wire.RELAY_LIMIT + 1)
            if len(data) <= wire.RELAY_LIMIT:
                return response.status, canon.parse(data)
    except HTTPError as e:
        e.close()
        return e.code, None
    except (OSError, URLError, http.client.HTTPException, ValueError):
        pass
    return 0, None


def main():
    opener = build_opener(NoRedirects(), ProxyHandler({}))
    while True:
        task, status = None, 0
        try:
            answer = local(paths.APPROVE_SOCKET, "mobile/next", {})
            task = answer.get("task") if answer.get("ok") is True else None
            if task:
                status, data = exchange(opener, task)
                local(paths.APPROVE_SOCKET, "mobile/receive", {"id": task["id"], "status": status, "response": data})
                if status == 200 and task["method"] != "GET":
                    continue
        except (OSError, ValueError):
            pass  # the socket may be between restarts; the gate owns the durable state
        time.sleep(0.5 if task and task["method"] == "GET" and status == 200 else 2)


if __name__ == "__main__":
    main()
