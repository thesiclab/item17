"""A loopback-only, read-only MCP Streamable HTTP relay for one OAuth grant."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request

from agentgateway.oauth_mcp import DIRECT, GrantStore, OAuthError, TokenManager, lock_grant, server_spec, upstream_url
from common import config, paths


REQUEST_CAP = 256 * 1024
RESPONSE_CAP = 16 * 1024 * 1024
METHODS = {"initialize", "notifications/initialized", "tools/list", "tools/call"}
SESSION = re.compile(r"[A-Za-z0-9._:-]{1,128}")
VERSION = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


class Refused(Exception):
    def __init__(self, status):
        self.status = status


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid_constant(_value):
    raise ValueError


TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# With no read_tools listed for the server, the upstream's own hints decide (readOnlyHint true AND destructiveHint
# false); a tool that states neither must have a read-verb name and no write-verb prefix.
READ_NAME = re.compile(r"(?:(?:get|list|describe|search)(?:_[A-Za-z0-9_.-]*)?|[A-Za-z0-9_.-]*_report)")
WRITE_PREFIX = re.compile(r"(?:create|update|delete|clone|manage|preview|query)_")


def _text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit


def read_only_tool(name, hints) -> bool:
    if not isinstance(hints, dict):
        return False
    if "readOnlyHint" in hints or "destructiveHint" in hints:
        return hints.get("readOnlyHint") is True and hints.get("destructiveHint") is False
    return READ_NAME.fullmatch(name) is not None and WRITE_PREFIX.match(name) is None


def validate_request(body: bytes) -> dict:
    """The client's request rebuilt from known fields only: initialize keeps protocolVersion and clientInfo (no client
    capabilities: this relay supports neither callbacks nor a server-to-client stream), tools/call keeps name and
    arguments, tools/list keeps cursor; client _meta is never forwarded."""
    try:
        obj = json.loads(body, object_pairs_hook=_unique, parse_constant=_invalid_constant)
        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0" or obj.keys() - {"jsonrpc", "method", "id", "params"}:
            raise ValueError
        method = obj.get("method")
        if not isinstance(method, str) or method not in METHODS:
            raise Refused(403)
        if method == "notifications/initialized":
            if "id" in obj:
                raise ValueError
        elif type(obj.get("id")) not in (str, int):
            raise ValueError
        params = obj.get("params", {})
        if not isinstance(params, dict):
            raise ValueError
        if method == "initialize":
            version, info = params.get("protocolVersion"), params.get("clientInfo")
            if (not isinstance(version, str) or not VERSION.fullmatch(version) or not isinstance(info, dict)
                    or not all(_text(info.get(k), 256) for k in ("name", "version"))):
                raise ValueError
            params = {"protocolVersion": version, "capabilities": {},
                      "clientInfo": {"name": info["name"], "version": info["version"]}}
        elif method == "tools/call":
            name = params.get("name")
            if (params.keys() - {"name", "arguments", "_meta"} or not isinstance(name, str)
                    or not TOOL_NAME.fullmatch(name) or not isinstance(params.get("arguments", {}), dict)):
                raise ValueError
            params = {k: params[k] for k in ("name", "arguments") if k in params}
        else:
            keys = {"cursor", "_meta"} if method == "tools/list" else {"_meta"}
            if params.keys() - keys or not isinstance(params.get("cursor", ""), str):
                raise ValueError
            params.pop("_meta", None)
        out = {k: obj[k] for k in ("jsonrpc", "id", "method") if k in obj}
        if params:
            out["params"] = params
        if len(json.dumps(out, separators=(",", ":"), allow_nan=False)) > REQUEST_CAP:
            raise ValueError
        return out
    except (ValueError, RecursionError):
        raise Refused(400) from None


def _initialize(result) -> dict:
    version, info, caps = result.get("protocolVersion"), result.get("serverInfo"), result.get("capabilities")
    if (not isinstance(version, str) or not VERSION.fullmatch(version) or not isinstance(info, dict)
            or not all(_text(info.get(k), 256) for k in ("name", "version")) or not isinstance(caps, dict)):
        raise ValueError
    return {"protocolVersion": version, "capabilities": {"tools": {}} if "tools" in caps else {},
            "serverInfo": {"name": info["name"], "version": info["version"]}}


def _journal(text: str) -> None:
    """One journal line (names and counts only); the unit's stdout is closed. A missing journal is not an error."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as j:
            j.sendto(f"SYSLOG_IDENTIFIER={paths.PREFIX}-oauth-mcp\nPRIORITY=5\nMESSAGE={text}\n".encode("ascii", "replace"),
                     "/run/systemd/journal/socket")
    except OSError:
        pass


def connecting_uid(sock) -> int | None:
    """Use the kernel's UID for the live client socket, not the accepted server socket."""
    def address(pair):
        ip, port = pair
        return f"{struct.unpack('=I', socket.inet_aton(ip))[0]:08X}:{port:04X}"

    source, target = address(sock.getpeername()), address(sock.getsockname())
    try:
        with open("/proc/self/net/tcp", encoding="ascii") as tcp:
            next(tcp)
            for row in tcp:
                fields = row.split()
                if fields[1:4] == [source, target, "01"] and fields[9] != "0":
                    return int(fields[7])
    except (OSError, ValueError):
        return None
    return None


@dataclass
class Session:
    upstream_id: str | None
    protocol: str | None
    advertised: set = field(default_factory=set)   # tools this session's tools/list showed (the only callable ones)


class Sessions:
    def __init__(self):
        self.entries = OrderedDict()
        self.lock = threading.Lock()

    def add(self, session):
        key = secrets.token_urlsafe(24)
        with self.lock:
            self.entries[key] = (session, time.monotonic() + 3600)
            if len(self.entries) > 1024:
                self.entries.popitem(last=False)
        return key

    def get(self, key):
        with self.lock:
            entry = self.entries.get(key)
            if entry is None or entry[1] <= time.monotonic():
                self.entries.pop(key, None)
                raise Refused(404)
            return entry[0]

    def remove(self, key):
        with self.lock:
            self.entries.pop(key, None)


def _one(headers, name):
    values = headers.get_all(name, [])
    if len(values) > 1:
        raise Refused(400)
    return values[0] if values else None


def _matching_response(body, request_id):
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if (isinstance(obj, dict) and obj.get("jsonrpc") == "2.0" and "method" not in obj
            and type(obj.get("id")) is type(request_id) and obj["id"] == request_id
            and ("result" in obj or "error" in obj)):
        return obj
    return None


def _event_response(response, request_id):
    # A POST event stream may stay open after the response. Read only through the matching reply.
    wire = bytearray()
    data = []
    while (line := response.readline(RESPONSE_CAP - len(wire) + 1)):
        wire.extend(line)
        if len(wire) > RESPONSE_CAP:
            break
        line = line.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))
        elif not line and data:
            reply = _matching_response(b"\n".join(data), request_id)
            if reply is not None:
                return wire, reply
            data.clear()
    raise Refused(502)


class Relay:
    def __init__(self, upstream: str, tools, hop: bytes, tokens: TokenManager, opener=DIRECT):
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}", hop):
            raise OAuthError("invalid OAuth relay credential")
        self.upstream = upstream
        self.tools = frozenset(tools)          # [mcp.servers.<name>] read_tools; empty: the upstream's hints decide
        self.hop = hop
        self.tokens = tokens
        self.opener = opener
        self.sessions = Sessions()
        self.blocked: set[str] = set()         # a tool refused once stays refused until a restart

    def allowed(self, name: str, hints) -> bool:
        if self.tools:
            return name in self.tools
        return read_only_tool(name, hints)

    def _discovery(self, result) -> tuple[dict, set]:
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise ValueError
        kept, denied, invalid = {}, set(), 0
        for tool in tools:
            name = tool.get("name") if isinstance(tool, dict) else None
            if not isinstance(name, str) or not TOOL_NAME.fullmatch(name):
                invalid += 1
                continue
            hints = tool.get("annotations", {})
            if not self.allowed(name, hints):
                denied.add(name)
                continue
            schema = tool.get("inputSchema")
            if isinstance(schema, dict) and schema.get("type") == "object" and name not in kept:
                entry = {"name": name, "inputSchema": schema}
                if isinstance(tool.get("description"), str):
                    entry["description"] = tool["description"]
                if isinstance(tool.get("outputSchema"), dict) and tool["outputSchema"].get("type") == "object":
                    entry["outputSchema"] = tool["outputSchema"]
                if isinstance(hints, dict) and hints:
                    entry["annotations"] = {k: hints[k] for k in ("readOnlyHint", "destructiveHint", "idempotentHint",
                                                                  "openWorldHint") if type(hints.get(k)) is bool}
                kept[name] = entry
        clean = {"tools": [e for n, e in kept.items() if n not in self.blocked and n not in denied]}
        if "nextCursor" in result:
            if not isinstance(result["nextCursor"], str):
                raise ValueError
            clean["nextCursor"] = result["nextCursor"]
        names = sorted(e["name"] for e in clean["tools"])
        _journal(f"discovery: upstream listed {len(tools)}; kept {len(names)} [{','.join(names[:100])}]; "
                 f"refused {len(denied)} [{','.join(sorted(denied)[:100])}]; invalid names {invalid}; "
                 f"next page {'yes' if 'nextCursor' in result else 'no'}")
        return clean, denied

    def call(self, request, session_id, protocol=None):
        method = request["method"]
        initialize = method == "initialize"
        session = None
        if initialize:
            if session_id is not None:
                raise Refused(400)
        else:
            if session_id is None:
                raise Refused(400)
            session = self.sessions.get(session_id)
            if protocol != session.protocol:
                raise Refused(400)
            tool = request.get("params", {}).get("name") if method == "tools/call" else None
            if tool is not None and (tool not in session.advertised or tool in self.blocked):
                raise Refused(403)
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if session is not None:
            if session.upstream_id is not None:
                headers["Mcp-Session-Id"] = session.upstream_id
            headers["Mcp-Protocol-Version"] = session.protocol
        body = json.dumps(request, separators=(",", ":"), allow_nan=False).encode()
        token = None
        try:
            token = self.tokens.bearer()
            headers["Authorization"] = "Bearer " + token
            with self.opener.open(Request(self.upstream, body, headers), timeout=15) as response:
                status = response.status
                if status in (202, 204):
                    if method != "notifications/initialized":
                        raise Refused(502)
                    return status, None, b"", None
                if status != 200 or method == "notifications/initialized":
                    raise Refused(502)
                kinds = response.headers.get_all("Content-Type", [])
                kind = response.headers.get_content_type()
                if (len(kinds) != 1 or kind not in {"application/json", "text/event-stream"}
                        or "Content-Encoding" in response.headers):
                    raise Refused(502)
                upstream_ids = response.headers.get_all("Mcp-Session-Id", [])
                if len(upstream_ids) > 1 or (upstream_ids and not re.fullmatch(r"[!-~]{1,8192}", upstream_ids[0])):
                    raise Refused(502)
                lengths = response.headers.get_all("Content-Length", [])
                if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0])
                                or int(lengths[0]) > RESPONSE_CAP):
                    raise Refused(502)
                if kind == "text/event-stream":
                    _wire, reply = _event_response(response, request["id"])
                else:
                    payload = response.read(RESPONSE_CAP + 1)
                    if len(payload) > RESPONSE_CAP or (lengths and len(payload) != int(lengths[0])):
                        raise Refused(502)
                    reply = _matching_response(payload, request["id"])
                    if reply is None:
                        raise Refused(502)
                upstream_protocol = response.headers.get("Mcp-Protocol-Version")
        except HTTPError as exc:
            exc.close()
            if exc.code == 401 and token is not None:
                self.tokens.invalidate(token)
                raise Refused(401) from None
            if exc.code == 404 and session_id is not None:
                self.sessions.remove(session_id)
                raise Refused(404) from None
            raise Refused(502) from None
        except (OAuthError, OSError, URLError, HTTPException, ValueError, RecursionError):
            raise Refused(502) from None

        # Rebuild the answer from known fields only: an upstream error or a failed tool is one fixed line.
        clean = {"jsonrpc": "2.0", "id": request["id"]}
        denied: set = set()
        try:
            if "error" in reply:
                clean["error"] = {"code": -32603, "message": "upstream request failed"}
            else:
                result = reply["result"]
                if not isinstance(result, dict):
                    raise ValueError
                if initialize:
                    result = _initialize(result)
                    if upstream_protocol not in (None, result["protocolVersion"]):
                        raise ValueError
                elif method == "tools/list":
                    result, denied = self._discovery(result)
                elif result.get("isError") is True:
                    result = {"isError": True, "content": [{"type": "text", "text": "upstream tool failed"}]}
                clean["result"] = result
            encoded = json.dumps(clean, separators=(",", ":"), allow_nan=False).encode()
        except (ValueError, KeyError, TypeError, RecursionError):
            raise Refused(502) from None
        if len(encoded) > RESPONSE_CAP or token.encode() in encoded or self.hop in encoded:
            raise Refused(502)
        relay_id = None
        if "result" in clean:
            if initialize:
                # even a stateless upstream gets a distinct session (its own discovery scope) per client
                relay_id = self.sessions.add(Session(upstream_ids[0] if upstream_ids else None,
                                                     clean["result"]["protocolVersion"]))
            elif method == "tools/list":
                self.blocked.update(denied)
                session.advertised.update(e["name"] for e in clean["result"]["tools"])
        return 200, "application/json", encoded, relay_id


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.connection = self.request = self.server.context.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.connection.close()

    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self._reply(code)

    def _reply(self, status, kind=None, body=b"", session=None):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        if kind:
            self.send_header("Content-Type", kind)
        if session:
            self.send_header("Mcp-Session-Id", session)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        relay = self.server.relay
        try:
            if self.path != "/mcp":
                raise Refused(404)
            hop = _one(self.headers, paths.HOP_HEADER_NAME)
            if hop is None or not hop.isascii() or not secrets.compare_digest(hop.encode(), relay.hop):
                raise Refused(403)
            if _one(self.headers, "Content-Type") is None or self.headers.get_content_type() != "application/json":
                raise Refused(415)
            if "Transfer-Encoding" in self.headers or "Content-Encoding" in self.headers:
                raise Refused(400)
            length = _one(self.headers, "Content-Length")
            if length is None or not re.fullmatch(r"[0-9]{1,9}", length):
                raise Refused(400)
            size = int(length)
            if size > REQUEST_CAP:
                raise Refused(413)
            session = _one(self.headers, "Mcp-Session-Id")
            if session is not None and not SESSION.fullmatch(session):
                raise Refused(400)
            body = self.rfile.read(size)
            if len(body) != size:
                raise Refused(400)
            protocol = _one(self.headers, "Mcp-Protocol-Version")
            if protocol is not None and not VERSION.fullmatch(protocol):
                raise Refused(400)
            reply = relay.call(validate_request(body), session, protocol)
        except Refused as exc:
            self._reply(exc.status)
        else:
            self._reply(*reply)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, relay, context, uid):
        self.relay, self.context, self.uid = relay, context, uid
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(("127.0.0.1", port), Handler)

    def verify_request(self, request, client_address):
        request.settimeout(15)
        return connecting_uid(request) == self.uid

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        return 1
    name, state_dir = argv
    try:
        spec = server_spec(name)
        s = config.site()
        creds = Path(os.environ["CREDENTIALS_DIRECTORY"])
        lock = lock_grant(Path(state_dir))
        try:
            store = GrantStore(Path(state_dir), (creds / "wrap").read_bytes(), f"{s.prefix}/{name}")
            upstream = upstream_url(spec)
            tokens = TokenManager(store, spec["oauth"], upstream)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(Path(paths.OAUTH_ETC) / f"{name}.pem", creds / "tls-key")
            relay = Relay(upstream, spec["read_tools"], (creds / f"mcp-hop-{name}").read_bytes(), tokens)
            with Server(spec["oauth"]["port"], relay, context, os.getuid()) as server:
                server.serve_forever()
        finally:
            os.close(lock)
    except (OAuthError, config.SiteError, KeyError, OSError, ValueError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
