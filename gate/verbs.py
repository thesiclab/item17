"""Fixed verbs per route. No passthrough: every upstream request is BUILT here from the
job's small JSON input plus the token's tctx. Client headers are never copied, except the anthropic
route's Authorization and anthropic-beta, which pass through unchanged by design (the gateway
never adds or swaps a credential), and a door's Content-Type and Accept (common/doors.py): a door passes the
operator session's request through once its tier rows allow it.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

from common.httpmini import HttpError, Request
from common.netcheck import ip_public, system_resolver as _system_resolver


class Reject(HttpError):
    pass


@dataclass
class Upstream:
    route: str
    method: str
    path: str  # path on agentgateway, already safe
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    response_cap: int | None = None  # bytes; None = stream without a cap
    stream: bool = True
    follow_redirects_hosts: list[str] | None = None  # fetch only
    fetch_host: str | None = None
    response_headers: tuple[str, ...] = ("content-type",)
    # the gate adds x-<prefix>-class from the verified token: an adapter service behind agentgateway re-checks the
    # request against that class's manifest (always for adapter routes; a gateway route's builder may ask for it)
    class_header: bool = False


def _json_body(req: Request, cap: int) -> dict:
    if len(req.body) > cap:
        raise Reject(413, "body over the route's cap")
    ct = (req.header("content-type") or "").split(";")[0].strip().lower()
    if ct != "application/json":
        raise Reject(400, "content-type must be application/json")
    obj = req.json()
    if not isinstance(obj, dict):
        raise Reject(400, "body must be a JSON object")
    return obj


def _only(obj: dict, allowed: set[str]) -> None:
    extra = set(obj) - allowed
    if extra:
        raise Reject(400, f"unexpected field(s): {sorted(extra)}")


def _json(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


# the helpers a site package's gateway route builder uses (common/registry.py GatewayRoute.build)
json_body, only, dumps = _json_body, _only, _json
MCP_HEADER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def mcp_session_headers(req: Request) -> list[tuple[str, str]]:
    """The two MCP session headers a streamable-HTTP MCP client sends, checked, for an MCP-style upstream request."""
    out = []
    for h in ("mcp-session-id", "mcp-protocol-version"):
        v = req.header(h)
        if v is not None:
            if not MCP_HEADER_RE.fullmatch(v):
                raise Reject(400, f"bad {h}")
            out.append((h, v))
    return out


# ------------------------------------------------------------------ telegram

URL_RE = re.compile(r"^https://([a-z0-9.-]+)(/[A-Za-z0-9._~/%-]*)?(\?[A-Za-z0-9._~=&%-]*)?$")
NUM_RE = re.compile(r"^[+-]?[0-9][0-9,.]*%?$")
PUNCT = set(":,-|/()=+.#•—–>")

# Secret-shaped strings are refused in every content mode, "text" included, and in captions and document bytes: a job
# that may post prose still may not post a credential, even by accident (a token in an error message, a key in a log line).
# A site adds the shapes of the services it uses through its site package (registry entry point
# secret_patterns); secret_shaped() checks those after these.
SECRET_RES = [
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"), "an Anthropic key or token"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"), "a GitHub token"),
    # Telegram bot token: "<bot id>:<secret>", e.g. 123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11
    # (https://core.telegram.org/bots/api#authorizing-your-bot)
    (re.compile(r"\b[0-9]{6,12}:[A-Za-z0-9_-]{30,}\b"), "a Telegram bot token"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "an AWS access key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key"),
    (re.compile(r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_-]{20,}"), "a PlanetScale token"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "a JWT"),
]
LONG_OPAQUE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{40,}$")


def secret_shaped(text: str) -> str | None:
    """Return what kind of secret the text seems to hold, or None. Applies to every content mode."""
    from common import registry
    for rx, what in (*SECRET_RES, *registry.secret_patterns(use="gate")):
        if rx.search(text):
            return what
    for tok in text.split():
        t = tok.strip("()[]{}<>\"'`.,;:")
        if t.startswith("https://") or t.startswith("http://"):
            continue
        if LONG_OPAQUE_RE.fullmatch(t) and any(c.isdigit() for c in t) and any(c.isalpha() for c in t):
            return "a long opaque string (40+ characters of letters and digits)"
    return None


def restricted_text_ok(text: str, words: list[str], link_hosts: list[str]) -> str | None:
    """'counts, stage names, links only': every whitespace token must be a number, a listed word
    (case-insensitive, trailing ':' or ',' allowed), a link to a listed host, or punctuation.
    Returns None when fine, else the reason."""
    allowed = {w.lower() for w in words}
    for tok in text.split():
        t = tok.rstrip(":,;.")
        if not t or all(c in PUNCT for c in tok):
            continue
        if NUM_RE.fullmatch(t) or t.lower() in allowed:
            continue
        m = URL_RE.fullmatch(t)
        if m and m.group(1) in link_hosts:
            continue
        return f"token {t[:24]!r} is not a count, listed word or listed link"
    return None


def telegram_react(req: Request, t: dict) -> Upstream:
    """the bot's own reaction on one message of the class's chat (setMessageReaction). The chat
    comes from the token; the emoji must be on the class's list (schema TELEGRAM_REACTIONS bounds that list)."""
    if not t.get("reactions"):
        raise Reject(403, "telegram: reactions not allowed for this class")
    obj = _json_body(req, 1024)
    _only(obj, {"message_id", "emoji"})
    mid, emoji = obj.get("message_id"), obj.get("emoji")
    if not isinstance(mid, int) or isinstance(mid, bool) or not 0 < mid < 2**31:
        raise Reject(400, "telegram: message_id must be a positive message id")
    if not isinstance(emoji, str) or emoji not in t["reactions"]:
        raise Reject(403, "telegram: that reaction is not listed for this class")
    body = {"chat_id": t["chat_id"], "message_id": mid, "reaction": [{"type": "emoji", "emoji": emoji}]}
    return Upstream("telegram", "POST", "/telegram/setMessageReaction", [("content-type", "application/json")],
                    _json(body), response_cap=65536, stream=False)


def telegram(req: Request, tctx: dict) -> Upstream:
    t = tctx["telegram"]
    if req.method == "POST" and req.path == "/telegram/react" and not req.query:
        return telegram_react(req, t)
    if req.method != "POST" or req.path != "/telegram/send" or req.query:
        raise Reject(404, "telegram: POST /telegram/send (or /telegram/react) only")
    obj = _json_body(req, min(int(t["max_bytes"]) * 2 + 4096, 16_000_000))
    _only(obj, {"text", "document_name", "document_b64", "caption", "topic", "reply_to"})
    base = {"chat_id": t["chat_id"]}
    if t.get("topic"):
        base["message_thread_id"] = int(t["topic"])
    # long-running services: another topic of the SAME chat, only from the class's list; a reply to a message by id
    if "topic" in obj:
        tp = obj["topic"]
        if not isinstance(tp, int) or isinstance(tp, bool) or tp not in (t.get("topics") or []):
            raise Reject(403, "telegram: topic not listed for this class")
        base["message_thread_id"] = tp
    reply = None
    if "reply_to" in obj:
        rt = obj["reply_to"]
        if not t.get("replies") or not isinstance(rt, int) or isinstance(rt, bool) or not 0 < rt < 2**31:
            raise Reject(403, "telegram: replies not allowed for this class (or a bad message id)")
        if "document_b64" in obj:
            raise Reject(403, "telegram: replies are text only")
        reply = {"message_id": rt, "allow_sending_without_reply": True}

    def check(text: str, what: str) -> None:
        if not isinstance(text, str) or not text.strip():
            raise Reject(400, f"{what} must be a non-empty string")
        if len(text.encode()) > min(int(t["max_bytes"]), 4096 if what == "text" else 1024):
            raise Reject(413, f"{what} over the size cap")
        secret = secret_shaped(text)
        if secret:
            raise Reject(403, f"{what}: looks like {secret}; refused in every content mode")
        if t.get("content", "restricted") == "restricted":
            why = restricted_text_ok(text, t.get("words", []), t.get("link_hosts", []))
            if why:
                raise Reject(403, f"{what}: {why}")

    if "text" in obj:
        if "sendMessage" not in t["verbs"] or set(obj) - {"text", "topic", "reply_to"}:
            raise Reject(403, "telegram: sendMessage not allowed or extra fields")
        check(obj["text"], "text")
        body = dict(base, text=obj["text"], link_preview_options={"is_disabled": True})
        if reply:
            body["reply_parameters"] = reply
        return Upstream("telegram", "POST", "/telegram/sendMessage",
                        [("content-type", "application/json")], _json(body), response_cap=65536, stream=False)
    if "document_b64" in obj:
        if "sendDocument" not in t["verbs"]:
            raise Reject(403, "telegram: sendDocument not allowed")
        name = obj.get("document_name", "")
        if not isinstance(name, str) or not re.fullmatch(r"^[A-Za-z0-9._-]{1,64}$", name):
            raise Reject(400, "document_name: [A-Za-z0-9._-]{1,64}")
        try:
            data = base64.b64decode(obj["document_b64"], validate=True)
        except (ValueError, TypeError):
            raise Reject(400, "document_b64 is not base64") from None
        if len(data) > int(t["max_bytes"]):
            raise Reject(413, "document over the size cap")
        # the secret check covers documents too: a token pasted into a file is still a token. Bytes that are not
        # UTF-8 become U+FFFD, which no secret shape matches, so a binary file is judged by its readable runs only.
        secret = secret_shaped(data.decode("utf-8", errors="replace"))
        if secret:
            raise Reject(403, f"document: looks like {secret}; refused in every content mode")
        fields = dict(base)
        if "caption" in obj:
            check(obj["caption"], "caption")
            fields["caption"] = obj["caption"]
        boundary = "item17" + secrets.token_hex(12)
        parts = []
        for k, v in fields.items():
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{name}"\r\n'
                     f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        return Upstream("telegram", "POST", "/telegram/sendDocument",
                        [("content-type", f"multipart/form-data; boundary={boundary}")], b"".join(parts),
                        response_cap=65536, stream=False)
    raise Reject(400, "telegram: text or document_b64 required")


# ------------------------------------------------------------------ mcp/<server>

# The MCP servers a class may name, and only their read tools. The class's manifest lists the exact tools
# per server ([routes.mcp.servers]); the gate refuses any other tool, any server not in the token, and every
# JSON-RPC method beyond the handshake, tools/list and tools/call. Write tools never appear here (create-only tools
# aside, below): a class that must post somewhere uses a route whose verbs bind the post to the class's own targets.
MCP_SERVER_RE = re.compile(r"^[a-z0-9-]{1,40}$")
MCP_METHODS = {"initialize", "notifications/initialized", "tools/list", "tools/call", "ping"}


def mcp(req: Request, tctx: dict) -> Upstream:
    servers = tctx["mcp"].get("servers", {})
    if req.method != "POST" or not req.path.startswith("/mcp/") or req.query:
        raise Reject(404, "mcp: POST /mcp/<server> only")
    server = req.path[len("/mcp/"):]
    if not MCP_SERVER_RE.fullmatch(server) or server not in servers:
        raise Reject(403, f"mcp: server {server[:40]!r} not allowed for this class")
    obj = _json_body(req, 256 * 1024)
    if obj.get("jsonrpc") != "2.0" or obj.get("method") not in MCP_METHODS:
        raise Reject(403, "mcp: JSON-RPC method not allowed")
    _only(obj, {"jsonrpc", "id", "method", "params"})
    if obj["method"] == "tools/call":
        p = obj.get("params")
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            raise Reject(400, "mcp: tools/call needs params.name")
        if p["name"] not in servers[server]:
            raise Reject(403, f"mcp: tool {p['name'][:64]} not allowed for this class")
        if p.get("arguments") is not None and not isinstance(p["arguments"], dict):
            raise Reject(400, "mcp: arguments must be an object")
        # long-running services: a create-only tool (common/mcp_servers.py create_tools, e.g. a ticket tracker's create tool
        # for a bot's ticket command): the arguments that would change an existing object are refused here, so it can only create
        from common import mcp_servers as ms
        rule = ms.MCP_SERVERS.get(server, {}).get("create_tools", {}).get(p["name"])
        if rule is not None:
            args = p.get("arguments") or {}
            bad = [k for k in rule.get("forbid", ()) if k in args]
            if "allow" in rule:
                bad += sorted(k for k in args if k not in rule["allow"] and k not in bad)
            if bad:
                raise Reject(403, f"mcp: {p['name']} is create-only for this class ({', '.join(bad)} refused)")
            for k, allowed in rule.get("fixed", {}).items():
                if k in args and args[k] not in allowed:
                    raise Reject(403, f"mcp: {p['name']}.{k} must be one of {list(allowed)}")
    headers = [("content-type", "application/json"), ("accept", "application/json, text/event-stream")]
    headers += mcp_session_headers(req)
    return Upstream("mcp", "POST", f"/mcp/{server}", headers, _json(obj), stream=True, response_cap=16 * 1024 * 1024,
                    response_headers=("content-type", "mcp-session-id"))


# ------------------------------------------------------------------ anthropic (pass-through credential)

ANTHROPIC_PATHS = {"/anthropic/v1/messages", "/anthropic/v1/messages/count_tokens"}
# client tools only; anything with another `type` is a server tool (web_search_*, web_fetch_*,
# code_execution_*, mcp_toolset, ...) and is refused
CLIENT_TOOL_TYPES = {None, "custom"}
# Server tools a class may be granted by name in its manifest (anthropic.server_tools, the Claude classes): web search only,
# which Anthropic runs (no egress from the box). Fetch, code execution, MCP toolsets and the rest stay refused for all.
GRANTABLE_SERVER_TOOL_RE = re.compile(r"^web_search_[0-9]{8}$")
ANTHROPIC_FWD_HEADERS = ("authorization", "anthropic-version", "content-type", "accept", "user-agent", "x-app")
ANTHROPIC_RESP_HEADERS = ("content-type", "request-id", "retry-after", "anthropic-ratelimit-unified-status",
                          "anthropic-ratelimit-unified-reset", "x-should-retry")


def web_search_domains_ok(tool: dict, domains: list[str]) -> None:
    """a granted web search may search only the class's exact domains. Its allowed_domains must be present,
    non-empty and each one listed (exact, case-insensitive; no wildcard, path or scheme). Without it Anthropic would
    search the whole web for the job; with a listed subset, only those sites."""
    allowed = tool.get("allowed_domains")
    if not isinstance(domains, list) or not domains:    # an unresolved "@private" string never matches by substring
        raise Reject(403, "anthropic: web search has no domain list for this class")
    if not isinstance(allowed, list) or not allowed or len(allowed) > 64:
        raise Reject(403, "anthropic: web search must name allowed_domains from the class's list")
    listed = {d.lower() for d in domains}
    for d in allowed:
        if not isinstance(d, str) or d.strip().lower() not in listed:
            raise Reject(403, "anthropic: web search names a domain that is not on the class's list")


# Content blocks the provider fills by fetching a URL itself (an image or document source of type "url"). The job
# would pick the URL, so the provider would reach a host outside the class's destination list for the job, with data
# in the URL. No class may grant this; content is sent inline (base64 or text) instead.
PROVIDER_FETCHED_SOURCE_TYPES = {"url"}
# blocks whose "input" is free JSON the model wrote for a tool, not content: a "source" key there is an argument
_TOOL_INPUT_BLOCKS = {"tool_use", "server_tool_use"}


def provider_fetch_refused(obj: dict) -> None:
    """Refuse any content block in system or messages whose source the provider would fetch from a URL, at any depth
    (a tool_result may carry image and document blocks). Raises Reject, else returns."""
    stack = [obj.get("system"), obj.get("messages")]
    while stack:
        v = stack.pop()
        if isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, dict):
            src = v.get("source")
            if isinstance(src, dict) and (src.get("type") in PROVIDER_FETCHED_SOURCE_TYPES or "url" in src):
                raise Reject(403, f"anthropic: a {v.get('type', 'content')!r} block with a URL source is not "
                                  "allowed (the provider would fetch it); send the content inline")
            for k, x in v.items():
                if k == "input" and v.get("type") in _TOOL_INPUT_BLOCKS:
                    continue
                if isinstance(x, (list, dict)):
                    stack.append(x)


def anthropic(req: Request, tctx: dict) -> Upstream:
    a = tctx["anthropic"]
    if req.method != "POST" or req.path not in ANTHROPIC_PATHS or req.query not in ("", "beta=true"):
        raise Reject(404, "anthropic: POST /v1/messages and /v1/messages/count_tokens only")
    if req.header("x-api-key") is not None:
        raise Reject(403, "anthropic: x-api-key is not carried (setup-token via Authorization only)")
    if req.header("authorization") is None:
        raise Reject(401, "anthropic: Authorization required (the gateway never adds one)")
    obj = _json_body(req, int(a.get("max_bytes", 8_000_000)))
    if "mcp_servers" in obj:
        raise Reject(403, "anthropic: mcp_servers is not allowed")
    if "container" in obj:
        raise Reject(403, "anthropic: containers (code execution) are not allowed")
    provider_fetch_refused(obj)
    tools = obj.get("tools", [])
    if not isinstance(tools, list):
        raise Reject(400, "anthropic: tools must be a list")
    granted = set(a.get("server_tools") or [])
    for t in tools:
        if not isinstance(t, dict) or t.get("type") not in CLIENT_TOOL_TYPES:
            ty = t.get("type") if isinstance(t, dict) else type(t).__name__
            if isinstance(ty, str) and GRANTABLE_SERVER_TOOL_RE.fullmatch(ty) and ty in granted:
                web_search_domains_ok(t, a.get("search_domains") or [])
                continue
            raise Reject(403, f"anthropic: server tool type {ty!r} is not allowed")
    models = a.get("models") or []
    if models and obj.get("model") not in models:
        raise Reject(403, "anthropic: model not allowed for this class")
    betas_hdr = req.header_all("anthropic-beta")
    betas = [b.strip() for b in ",".join(betas_hdr).split(",") if b.strip()]
    for b in betas:
        if b not in a.get("betas", []):
            raise Reject(403, f"anthropic: anthropic-beta {b!r} is not listed")
    headers = []
    for h in ANTHROPIC_FWD_HEADERS:
        v = req.header(h)
        if v is not None:
            headers.append((h, v))  # unchanged
    if betas_hdr:
        headers.append(("anthropic-beta", ",".join(betas_hdr)))  # unchanged values, joined
    return Upstream("anthropic", "POST", req.target, headers, req.body, stream=True,
                    response_cap=64 * 1024 * 1024,
                    response_headers=ANTHROPIC_RESP_HEADERS)


# ------------------------------------------------------------------ fetch

_ip_public = ip_public
system_resolver = _system_resolver


def check_fetch_url(url: str, hosts: list[str], resolver: Callable[[str], list[str]]) -> tuple[str, str]:
    """Return (host, path_and_query) or raise. Exact host match; https only; no userinfo, port,
    fragment; every resolved address public (checked after DNS)."""
    if not isinstance(url, str) or len(url) > 4096:
        raise Reject(400, "fetch: url must be a string")
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port  # raises ValueError for an out-of-range or non-numeric port
    except ValueError:
        raise Reject(403, "fetch: malformed url or port") from None
    if p.scheme != "https" or p.username or p.password or port or p.fragment:
        raise Reject(403, "fetch: https://host/path only (no userinfo, port or fragment)")
    host = (p.hostname or "").lower()
    if host not in hosts:
        raise Reject(403, f"fetch: host {host!r} is not listed")
    path = p.path or "/"
    check_path(path)
    if any(ord(ch) < 0x21 or ord(ch) == 0x7f for ch in p.query):   # the Claude classes review: the query gets the gate's check
        raise Reject(403, "fetch: control characters or spaces in the query")
    try:
        addrs = resolver(host)
    except OSError:
        raise Reject(502, "fetch: DNS failed") from None
    if not addrs:
        raise Reject(502, "fetch: no addresses")
    for ip in addrs:
        if not _ip_public(ip):
            raise Reject(403, f"fetch: {host} resolves to a non-public address")
    return host, path + (("?" + p.query) if p.query else "")


# A fetch route whose cap is above this streams the answer through the gate (still cut at the cap) instead of
# holding it in memory (large PDFs, archives).
FETCH_STREAM_OVER = 16 * 1024 * 1024


def fetch(req: Request, tctx: dict, resolver: Callable[[str], list[str]] = system_resolver) -> Upstream:
    f = tctx["fetch"]
    if req.method != "POST" or req.path != "/fetch" or req.query:
        raise Reject(404, "fetch: POST /fetch only")
    if not isinstance(f.get("hosts"), list) or not all(isinstance(h, str) for h in f["hosts"]):
        raise Reject(403, "fetch: the token carries no host list")   # an unresolved "@private" string, never iterated
    obj = _json_body(req, 8192)
    _only(obj, {"url", "method"})
    method = obj.get("method", "GET")
    if method not in ("GET", "HEAD"):
        raise Reject(403, "fetch: GET or HEAD only")
    host, pq = check_fetch_url(obj.get("url"), f["hosts"], resolver)
    cap = int(f["max_bytes"])
    return Upstream("fetch", method, "/fetch" + pq, [("accept", "*/*")], b"", response_cap=cap,
                    stream=cap > FETCH_STREAM_OVER, follow_redirects_hosts=list(f["hosts"]), fetch_host=host,
                    response_headers=("content-type", "last-modified", "etag"))


# ------------------------------------------------------------------ adapters (the site package's registry)


def login_adapter(req: Request, tctx: dict, route: str) -> Upstream:
    """POST /<route>/<verb> with a JSON object of arguments, for an adapter route of the site package
    (common/registry.py). Validated against the class's parameters (tctx) by the adapter's own argument check; the upstream
    request carries only the normalized arguments. The adapter service holds the login and validates again; the gate
    adds x-<prefix>-class from the verified token (Gate.authorize)."""
    from common import registry
    spec = registry.adapter(route)
    if spec is None:
        raise Reject(404, f"{route}: no such adapter")
    prefix = f"/{route}/"
    if req.method != "POST" or not req.path.startswith(prefix) or req.query:
        raise Reject(404, f"{route}: POST {prefix}<verb> only")
    verb = req.path[len(prefix):]
    if verb not in spec.verbs:
        raise Reject(404, f"{route}: unknown verb {verb[:40]!r}")
    obj = _json_body(req, 16384)
    allow = tctx[route]
    if spec.job_verbs is not None:
        # a class may hold job verbs only; the rest are operator-only (the adapter re-checks)
        allow = dict(allow, verbs=[v for v in allow.get("verbs", []) if v in spec.job_verbs])
    try:
        args = spec.validate(verb, obj, allow)
    except registry.VerbError as e:
        raise Reject(e.status, e.msg) from None
    return Upstream(route, "POST", f"/{route}/{verb}", [("content-type", "application/json")], _json(args),
                    response_cap=spec.response_cap, stream=False)


# ------------------------------------------------------------------ path hygiene and dispatch

BAD_PATH = re.compile(r"(%2e|%2f|%5c|%00|//|/\./|/\.\./|\\)", re.IGNORECASE)


def check_path(path: str) -> None:
    if not path.startswith("/") or BAD_PATH.search(path) or path.endswith("/.") or path.endswith("/..") \
            or any(ord(c) < 0x21 or ord(c) > 0x7e for c in path):
        raise Reject(400, "odd path refused")


# ------------------------------------------------------------------ wallet-subs (docs/wallet.md, Subscriptions)

# the wallet-subs job class's two fixed calls: gate path -> (method, the wallet signer's path); agentgateway's
# wallet-subs routes rewrite the path and add the wallet door's sealed bearer
WALLET_SUBS_VERBS = {"/wallet-subs/list": ("GET", "/subs"), "/wallet-subs/pay-due": ("POST", "/subs/pay-due")}


def wallet_subs(req: Request, tctx: dict) -> Upstream:
    """List the subscriptions, or pay the due ones. Nothing the job sends reaches the signer (no body, no headers);
    the chain's per-payee allowance is the limit."""
    if req.method != "POST" or "?" in req.target or req.path not in WALLET_SUBS_VERBS:
        raise Reject(404, "wallet-subs: POST /wallet-subs/list or /wallet-subs/pay-due only")
    if len(req.body) > 64:
        raise Reject(413, "wallet-subs: the calls take no arguments")
    return Upstream("wallet-subs", WALLET_SUBS_VERBS[req.path][0], req.path, [], b"", response_cap=256 * 1024,
                    stream=False)


# ------------------------------------------------------------------ webpush (docs/approve.md, Phone alerts)

WEBPUSH_PATH_RE = re.compile(r"^/webpush/(fcm/send|wp)/[A-Za-z0-9_:-]{16,1024}$")
WEBPUSH_AUTH_RE = re.compile(r"^vapid t=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+, k=[A-Za-z0-9_-]{87}$")
WEBPUSH_URGENCY = ("very-low", "low", "normal", "high")
WEBPUSH_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def webpush(req: Request, tctx: dict) -> Upstream:
    """A payload-free Web Push to Chrome's push service (RFC 8030, VAPID RFC 8292). Pass-through: the push class signs
    its own VAPID token with its own sealed key; the gateway adds no credential. Nothing about a request travels."""
    if req.method != "POST" or "?" in req.target or not WEBPUSH_PATH_RE.fullmatch(req.path):
        raise Reject(404, "webpush: POST /webpush/fcm/send/<token> or /webpush/wp/<token> only")
    if req.body or req.header("content-length") not in (None, "0") or req.header("transfer-encoding") is not None \
            or req.header("content-encoding") is not None:
        raise Reject(413, "webpush: a push carries no body")
    auth = req.header("authorization")
    if auth is None:
        raise Reject(401, "webpush: Authorization required (vapid t=..., k=...; the gateway never adds one)")
    if not WEBPUSH_AUTH_RE.fullmatch(auth):
        raise Reject(403, "webpush: Authorization must be vapid t=<jwt>, k=<p256 key>")
    ttl = req.header("ttl")
    if ttl is None or not re.fullmatch(r"[0-9]{1,5}", ttl) or int(ttl) > 86400:
        raise Reject(400, "webpush: TTL 0..86400 required")
    headers = [("authorization", auth), ("ttl", str(int(ttl)))]
    urgency, topic = req.header("urgency"), req.header("topic")
    if urgency is not None:
        if urgency not in WEBPUSH_URGENCY:
            raise Reject(400, "webpush: Urgency very-low, low, normal or high")
        headers.append(("urgency", urgency))
    if topic is not None:
        if not WEBPUSH_TOPIC_RE.fullmatch(topic):
            raise Reject(400, "webpush: Topic is 1..32 base64url characters")
        headers.append(("topic", topic))
    return Upstream("webpush", "POST", req.path, headers, b"", response_cap=4096, stream=False,
                    response_headers=("content-type", "location", "retry-after"))


def ollama(req: Request, tctx: dict) -> Upstream:
    """Hermes OpenAI-compatible chat, with client-side tools only and no provider credential."""
    path = "/ollama/v1/chat/completions"
    if req.method != "POST" or req.target != path:
        raise Reject(404, f"ollama: POST {path} only")
    obj = _json_body(req, 8_000_000)
    _only(obj, {"model", "messages", "tools", "tool_choice", "stream", "stream_options", "max_tokens",
                "max_completion_tokens", "temperature", "top_p", "frequency_penalty", "presence_penalty",
                "stop", "seed", "response_format", "reasoning_effort", "reasoning"})
    model = obj.get("model")
    if not isinstance(model, str) or model not in tctx["ollama"].get("models", ()):
        raise Reject(403, "ollama: model not allowed for this class")
    # Re-encode the checked object so duplicate input keys cannot be parsed differently upstream.
    body = json.dumps(obj, separators=(",", ":")).encode()
    return Upstream("ollama", "POST", path, [("content-type", "application/json")], body,
                    response_cap=16 * 1024 * 1024)


CORE_PREFIXES = {"/telegram/": "telegram", "/anthropic/": "anthropic", "/fetch": "fetch", "/mcp/": "mcp",
                 "/webpush/": "webpush", "/wallet-subs/": "wallet-subs", "/ollama/": "ollama"}
BUILDERS = {"telegram": telegram, "anthropic": anthropic, "mcp": mcp, "webpush": webpush, "wallet-subs": wallet_subs,
            "ollama": ollama}


def route_prefixes() -> dict[str, str]:
    """path prefix -> route: the core routes, the site package's gateway routes, then its adapter routes."""
    from common import registry
    out = dict(CORE_PREFIXES)
    for r, g in registry.gateway_routes().items():
        for p in g.prefixes:
            out[p] = r
    for r in registry.route_adapters():
        out[f"/{r}/"] = r
    from common import doors, paths
    if paths.GITHUB_IDENTITIES:
        out["/github/"] = "github"
    for d in doors.door_names():
        out.setdefault(f"/{d}/", d)
    return out


def adapter_route(route: str) -> bool:
    """True for an adapter route (the adapter re-checks the request against the class named by the gate)."""
    from common import registry
    return route in registry.route_adapters()


def route_for(path: str) -> str | None:
    for prefix, r in route_prefixes().items():
        if path == prefix.rstrip("/") or path.startswith(prefix):
            return r
    return None


DOOR_BODY_MAX = 1 << 20
DOOR_RESPONSE_MAX = 16 << 20
DOOR_HEADERS = ("content-type", "accept")
DOOR_STATE_OWNER = 0          # the owner of the tier list and the window file (root; a test sets its own)


def door(req: Request, route: str, now: int | None = None) -> Upstream:
    """A door's request (common/doors.py): the rows it takes decide (common/tiers_decide.py) against the tier list and
    the window; a run passes the method, path, query, body and Content-Type/Accept to agentgateway's /<door>/ route,
    which adds the sealed key."""
    from common import doors, paths, tiers, tiers_decide
    try:
        d = doors.load_door(route)
    except (OSError, doors.DoorError):
        raise Reject(404, f"{route}: no such door") from None
    if req.method not in doors.METHODS:
        raise Reject(405, f"{route}: {req.method} is not a door method")
    if len(req.body) > DOOR_BODY_MAX:
        raise Reject(413, "body over the door's cap")
    inner = req.path[len(route) + 1:] or "/"
    rows = d.rows_for(req.method, inner)
    now = int(time.time()) if now is None else now
    try:
        doc = tiers.read(paths.TIERS, DOOR_STATE_OWNER)
    except tiers.TierError as e:
        raise Reject(503, f"{route}: the tier list is unreadable ({e.reason}); `door doctor` says why") from None
    window = None
    if any((r := tiers.row(doc, i)) is not None and r["tier"] == "window" for i in rows):
        try:
            from adapt.approve_gate import read_window
        except ImportError:     # no approval service installed: no window can be open
            read_window = None
        if read_window is not None:
            gate_dir = paths.APPROVE_STATE + "/gate"
            window = read_window(gate_dir + "/window.json", gate_dir + "/lockup.json", DOOR_STATE_OWNER, now)
    dec = tiers_decide.decide(rows, doc, window, now)
    if dec.verdict != "run":
        need = "an open window" if dec.reason == "window_closed" else "a touch"
        raise Reject(403, f"{route}: {req.method} {inner} takes row {', '.join(rows)} ({dec.tier}): it needs {need}; "
                          "the gate does not park door requests, so it is refused")
    headers = [(h, v) for h in DOOR_HEADERS if (v := req.header(h)) is not None]
    return Upstream(route=route, method=req.method, path=req.target, headers=headers, body=req.body,
                    response_cap=DOOR_RESPONSE_MAX)


def build(req: Request, route: str, tctx: dict, resolver=system_resolver) -> Upstream:
    from common import doors
    if route in doors.door_names():
        return door(req, route)
    if route not in tctx:
        raise Reject(403, f"{route}: no parameters in the token")
    if route == "fetch":
        return fetch(req, tctx, resolver)
    if route in BUILDERS:
        return BUILDERS[route](req, tctx)
    from common import registry
    g = registry.gateway_route(route)
    if g is not None:
        return g.build(req, tctx)
    if adapter_route(route):
        return login_adapter(req, tctx, route)
    raise Reject(404, f"{route}: no such route")
