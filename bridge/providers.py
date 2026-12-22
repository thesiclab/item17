"""Stock model-client loopback entry into the existing Item 17 operator bridge."""

import os
import pwd
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bridge import bridge
from common import config, doors, paths
from common.httpmini import HttpError, parse_head
from common.log import Log
from common.peer import accepting_uid
from tools.door import door_pass
from sasmode.service import ready

PORT = 18453
MODES = {"chat_completions": frozenset({("GET", "/v1/models"), ("POST", "/v1/chat/completions")}),
         "anthropic_messages": frozenset({("GET", "/v1/models"), ("POST", "/v1/messages"),
                                          ("POST", "/v1/messages/count_tokens")})}


def request_token(client, head, uid):
    if accepting_uid(client, wait=0) != uid:
        raise HttpError(403, "provider relay requires the Item 17 operator account")
    method, target, _, headers = parse_head(head)
    hosts = [value for name, value in headers if name == "host"]
    if hosts != [f"127.0.0.1:{PORT}"] or any(name in {"origin", "sec-fetch-site", "cookie"} for name, _ in headers):
        raise HttpError(403, "provider relay is not a browser endpoint")
    name, sep, path = target[1:].partition("/")
    if not target.startswith("/") or not sep or not doors.NAME_RE.fullmatch(name):
        raise HttpError(404, "not a provider route")
    try:
        door = doors.load(Path(paths.DOORS_DIR, name + ".json"), installed=True)
    except (OSError, ValueError):
        raise HttpError(404, "not an installed provider door") from None
    if (method, "/" + path.partition("?")[0]) not in MODES.get(door.doc.get("api_mode"), ()):
        raise HttpError(404, "not a provider route")
    try:
        return door_pass()
    except (OSError, ValueError):
        raise HttpError(502, "Item 17 mint unavailable") from None


def main():
    site = config.site()
    uid = pwd.getpwnam(site.operator).pw_uid
    if os.getuid() != uid or not uid:
        raise SystemExit("Run the provider relay as the configured Item 17 operator")
    # The job bridge already handles bounded HTTP headers and streaming in both
    # directions. Only the local caller policy and token source differ here.
    import threading
    bridge.serve(("127.0.0.1", PORT), paths.GATE_SOCKET, None, Log("provider-relay"), threading.Event(),
                 authorize=lambda client, head: request_token(client, head, uid), on_listen=ready)


if __name__ == "__main__":
    main()
