"""The Slack Socket Mode door's route: one verb, `connect`, for the one class the site names in [slack_socket] class.

Pure (the mint and the gate import it): the verb check, the manifest parameters and the registry entry. The receiver
service itself is adapt/slack_socket.py. The door is on when the site sets [slack_socket] class and [ports]
slack_socket (the receiver's loopback port, held by its .socket unit; nft lets only agentgateway reach it).

  POST /slack-socket/connect  {}               open Slack's WebSocket unless the reader already runs (200 either way)
  POST /slack-socket/connect  {"fresh": true}  open a new one; 409 while the reader runs (the class's start check)
"""

from __future__ import annotations

import json

from common import config
from common.registry import Adapter, VerbError

ROUTE = "slack-socket"
VERBS = ("connect",)
PORT_NAME = "slack_socket"
SERVICE = "slack-socket"
CREDENTIAL = "app-token"


def body(fresh: bool) -> bytes:
    """The exact request body the gate sends and the receiver accepts."""
    return json.dumps({"fresh": True} if fresh else {}, separators=(",", ":")).encode()


def validate(verb: str, args, allow: dict) -> dict:
    """Normalized arguments, or VerbError: {} or {"fresh": true}, nothing else."""
    if verb not in VERBS:
        raise VerbError(404, f"{ROUTE}: unknown verb {str(verb)[:40]!r}")
    if not isinstance(args, dict) or set(args) - {"fresh"}:
        raise VerbError(400, f"{ROUTE}/connect: arguments are {{}} or {{\"fresh\": true}}")
    if "fresh" in args and args["fresh"] is not True:
        raise VerbError(400, f"{ROUTE}/connect: fresh must be true when given")
    return {"fresh": True} if args else {}


def params(d: dict, where: str) -> dict:
    """[routes.slack-socket] of a manifest: no keys (manifest/schema.py allows it only for [slack_socket] class)."""
    from manifest.schema import check_keys
    check_keys(d, set(), where)
    return {}


def consumer(s: "config.Site | None" = None) -> str:
    """The class that receives the events, or "" when the door is off (common/config.py: class and port together)."""
    return (s or config.site()).v("slack_socket", "class")


def events(s: "config.Site | None" = None) -> tuple[str, ...]:
    s = s or config.site()
    return tuple(s.v("slack_socket", "events"))


def adapters(s: "config.Site") -> list[Adapter]:
    """The framework's own adapter entry for this door (common/registry.py), or nothing when it is off."""
    if not consumer(s):
        return []
    return [Adapter(ROUTE, VERBS, validate, params, response_cap=256, upstream=PORT_NAME, service=SERVICE,
                    credential=CREDENTIAL)]
