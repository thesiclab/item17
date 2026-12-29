"""The `rules` of a door row: `validate` reads them from a door file, `check` holds one request against them.

The gate sends on the bytes it checked, so `check` also refuses whatever a service could read in a second way.
"""
from __future__ import annotations

import json
import math
import re
from urllib.parse import unquote_to_bytes

from common import graphql, paths
from common.httpmini import HOP_HEADERS, HttpError, Request
from common.secret_shapes import secret_shaped

DEFAULT_BYTES = 1024 * 1024
READ_BYTES = 8 * 1024 * 1024  # the largest body the gate reads as JSON
DEPTH = 64
MATCH_LENGTH = 4096  # the longest text a `match` can accept
MATCH_STEPS = 128  # the most steps a `match` may need per character, so its cost grows with the body and not faster
KEYS = {"max_bytes", "no_secrets", "query", "headers", "body", "show"}
SHOW_MAX, LINE_CHARS = 8, 300  # fields on an approval card, and characters in each of its lines
ARGUMENT_MAX = 1024 * 1024  # the longest GraphQL argument, as JSON, that a card shows the start of
# The body kinds that are JSON-RPC calls: the keys for the allowed names and for the rules of their arguments.
CALLS = {"mcp": ("tools", "arguments"), "rpc": ("methods", "params")}
HANDSHAKE = ("initialize", "notifications/initialized", "ping", "tools/list", "server/discover")
OPERATIONS = ("query", "mutation")  # what a graphql body can allow, each with a list of root fields
ANSWERS = ("inputResponses", "requestState")  # how an MCP client answers a question the service asked about a tool call
MCP_SESSION = "mcp-session-id"  # the one header of an MCP answer that goes back to the caller
MCP_HEADERS = (MCP_SESSION, "mcp-protocol-version", "mcp-method", "mcp-name")
MCP_VALUE = re.compile(r"[!-~]{1,128}")
VALUES = {"in": set(), "match": set(), "text": set(), "int": set(), "list": {"size"}, "fields": {"more"}, "any": set()}
HEADER = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
OWN_HEADERS = HOP_HEADERS | {"host", "content-length", "transfer-encoding"}
# One part of a `match`: a character or a [set], then an optional {n} or {n,m}.
PART = re.compile(r"(?:\[\^?(?:\\[^\w\s]|[^\\\[\]^])+\]|\\[^\w\s]|[^\\\[\](){}.*+?^$|])"
                  r"(?:\{([0-9]{1,4})(?:,([0-9]{1,4}))?\})?")
JSON_TYPE = re.compile(r'application/json(-rpc)?(?:[ \t]*;[ \t]*charset=(?:utf-8|"utf-8"))?', re.IGNORECASE)
WHOLE = re.compile(r"0|-?[1-9][0-9]{0,18}")
PLAIN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,40}")
BLANK = re.compile(r"[ \t\r\n]*")


class RuleError(ValueError):
    """The rules in a door file are not valid."""


# ---------------------------------------------------------------- the door file


def validate(rules, auth, max_body: int) -> None:
    """`auth` is the door's DoorAuth and `max_body` its upload limit."""
    if not isinstance(rules, dict):
        raise RuleError("expected an object")
    if unknown := set(rules) - KEYS:
        raise RuleError(f"unknown key {min(unknown)!r}; expected {', '.join(sorted(KEYS))}")
    body = rules.get("body")
    if "body" in rules and body != "any":
        if not isinstance(body, dict) or len(body) != 1:
            raise RuleError('body: expected "any" or an object with one of json, mcp, rpc or graphql')
        kind, value = next(iter(body.items()))
        if kind == "graphql":
            _root_fields(value)
            if rules.get("query"):
                raise RuleError("query: not possible with a graphql body; some services take the document from there")
        elif kind in CALLS:
            _named_calls(kind, value)
        elif kind == "json":
            _value(value, "body")
        else:
            raise RuleError(f"body: unknown kind {kind!r}")
    if "show" in rules:
        _show(rules)
    limit = max_body if body == "any" else READ_BYTES
    size = rules.get("max_bytes", DEFAULT_BYTES)
    if type(size) is not int or not 1 <= size <= limit:
        raise RuleError(f"max_bytes: expected a whole number from 1 to {limit}")
    if rules.get("no_secrets", True) is not True:
        raise RuleError("no_secrets: expected true, or leave it out")
    if "no_secrets" in rules and body == "any":
        raise RuleError('no_secrets: not possible with the body "any", which is not read')
    if rules.get("query") != "any":
        _named(rules.get("query", {}), "query", text=True)
        if auth.param is not None and auth.param in rules.get("query", {}):
            raise RuleError(f"query.{auth.param}: the door's credential goes there")
    headers = rules.get("headers", {})
    _named(headers, "headers", text=True)
    for name in headers:
        if not HEADER.fullmatch(name):
            raise RuleError(f"headers: {name!r} is not a lower-case header name")
        if name in OWN_HEADERS or name.startswith(("x-item17-", f"x-{paths.PREFIX}-")):
            raise RuleError(f"headers.{name}: Item 17 sets this header itself")
        if name == (auth.header or "").lower() or name == "authorization" and auth.type != "none":
            raise RuleError(f"headers.{name}: the door's credential goes there")


def _show(rules: dict) -> None:
    show, kind = rules["show"], _kind(rules)
    if kind == "graphql":
        return _show_arguments(show, _calls(rules))
    if kind != "json" and kind not in CALLS:
        raise RuleError("show: needs a json, mcp, rpc or graphql body")
    if (not isinstance(show, list) or not 1 <= len(show) <= SHOW_MAX
            or not all(isinstance(n, str) and PLAIN_NAME.fullmatch(n) for n in show) or len(set(show)) != len(show)):
        raise RuleError(f"show: expected 1 to {SHOW_MAX} different field names of at most 40 letters, digits, _ . or -")
    values = [rules["body"]["json"]] if kind == "json" else _calls(rules).values()
    for name in show:
        if not any("any" in v or "more" in v or name in v.get("fields", ()) for v in values):
            raise RuleError(f"show: the body has no field {name}")


def _show_arguments(show, calls) -> None:
    fields = {name for _, name in calls}
    if (not isinstance(show, list) or not 1 <= len(show) <= SHOW_MAX
            or not all(isinstance(path, str) and len(path) <= 100 and "." in path
                       and all(graphql.NAME.fullmatch(part) for part in path.split(".")) for path in show)):
        raise RuleError(f"show: expected 1 to {SHOW_MAX} arguments of root fields, such as reportUpdate.id or "
                        "reportUpdate.input.title")
    for i, path in enumerate(show):
        if path.split(".")[0] not in fields:
            raise RuleError(f"show: the body does not list the root field of {path}")
        if any(f"{other}.".startswith(f"{path}.") for j, other in enumerate(show) if j != i):
            raise RuleError(f"show: {path} is there twice, or holds another one")


def _named_calls(kind: str, body) -> None:
    names, inner = CALLS[kind]
    flags = ("handshake", "answers") if kind == "mcp" else ()
    keys = {names, inner, *flags}
    if not isinstance(body, dict) or not body.keys() <= keys or not body.keys() & {names, "handshake"}:
        raise RuleError(f"body.{kind}: expected {', '.join(sorted(keys))}")
    for flag in flags:
        if body.get(flag, True) is not True:
            raise RuleError(f"body.{kind}.{flag}: expected true, or leave it out")
    if "answers" in body and names not in body:
        raise RuleError(f"body.{kind}.answers: needs {names}")
    listed = body.get(names, [])
    if (not isinstance(listed, list) or names in body and not listed
            or not all(isinstance(n, str) and 1 <= len(n) <= 200 and n.isprintable() for n in listed)
            or len(set(listed)) != len(listed)):
        raise RuleError(f"body.{kind}.{names}: expected a nonempty list of unique names of 1–200 characters")
    rules = body.get(inner, {})
    if not isinstance(rules, dict) or not rules.keys() <= set(listed):
        raise RuleError(f"body.{kind}.{inner}: expected an object with names from {names}")
    for name, rule in rules.items():
        _value(rule, f"body.{kind}.{inner}.{name}", depth=1)


def _root_fields(body) -> None:
    if not isinstance(body, dict) or len(body) != 1 or not body.keys() <= set(OPERATIONS):
        raise RuleError("body.graphql: expected exactly one of query or mutation")
    (kind, names), = body.items()
    if (not isinstance(names, list) or not names or len(set(map(str, names))) != len(names)
            or not all(isinstance(n, str) and len(n) <= 200 and graphql.NAME.fullmatch(n) for n in names)):
        raise RuleError(f"body.graphql.{kind}: expected a nonempty list of unique field names")


def _named(fields, where: str, *, text: bool = False, depth: int = 0) -> None:
    if not isinstance(fields, dict):
        raise RuleError(f"{where}: expected an object of named fields")
    for name, value in fields.items():
        if not 1 <= len(name) <= 200 or not name.isprintable():
            raise RuleError(f"{where}: expected printable field names of 1–200 characters")
        _value(value, f"{where}.{name}", text=text, named=True, depth=depth)


def _value(rule, where: str, *, text: bool = False, named: bool = False, depth: int = 0) -> None:
    """`text`: a query or header value, which is always text. `named`: a field, which can be optional."""
    if depth >= DEPTH:
        raise RuleError(f"rules are nested deeper than {DEPTH} levels")
    kinds = [k for k in VALUES if k in rule] if isinstance(rule, dict) else []
    if len(kinds) != 1:
        raise RuleError(f"{where}: expected exactly one of {', '.join(VALUES)}")
    kind, = kinds
    if unknown := set(rule) - {kind} - VALUES[kind] - ({"optional"} if named else set()):
        raise RuleError(f"{where}: unexpected key {min(unknown)!r}")
    for flag in ("optional", "more", "any"):
        if rule.get(flag, True) is not True:
            raise RuleError(f"{where}.{flag}: expected true, or leave it out")
    if text and kind in ("list", "fields"):
        raise RuleError(f"{where}: a query field or header cannot be a {kind} value")
    want = rule[kind]
    if kind == "in":
        types = (str,) if text else (str, bool, int)
        if not isinstance(want, list) or not want or any(type(x) not in types for x in want):
            raise RuleError(f"{where}.in: expected a nonempty list of " +
                            ("texts" if text else "texts, whole numbers, true or false"))
    elif kind == "match":
        _pattern(want, where)
    elif kind == "text":
        if type(want) is not int or want < 1:
            raise RuleError(f"{where}.text: expected the largest number of characters")
    elif kind == "int":
        _range(want, f"{where}.int")
    elif kind == "list":
        _range(rule.get("size"), f"{where}.size", least=0)
        _value(want, f"{where}[]", depth=depth + 1)
    elif kind == "fields":
        _named(want, where, depth=depth + 1)


def _range(value, where: str, least: int | None = None) -> None:
    if (not isinstance(value, list) or len(value) != 2 or any(type(n) is not int for n in value)
            or value[0] > value[1] or least is not None and value[0] < least):
        raise RuleError(f"{where}: expected [smallest, largest]")


def _pattern(pattern, where: str) -> None:
    at = longest = variable = 0
    parts = []
    while isinstance(pattern, str) and (part := PART.match(pattern, at)):
        at = part.end()
        low = int(part[1] or 1)
        high = int(part[2] or low)
        parts.append((low, high))
        longest += high
        variable += high != low
    if not at or at != len(pattern):
        raise RuleError(f"{where}.match: expected characters or [sets], each with an optional {{n}} or {{n,m}}")
    if variable > 2 or longest > MATCH_LENGTH:
        raise RuleError(f"{where}.match: at most two parts of variable length and {MATCH_LENGTH} characters in all")
    steps = 1
    for low, high in reversed(parts):  # each length a part can have may try everything after it again
        steps = high + (high - low + 1) * steps
    if steps > MATCH_STEPS * max(longest, 1):
        raise RuleError(f"{where}.match: takes too many steps; use smaller ranges or a shorter text after them")
    try:
        re.compile(pattern)
    except re.error as e:
        raise RuleError(f"{where}.match: {e}") from None


# ---------------------------------------------------------------- one request


def max_bytes(rules: dict) -> int:
    return rules.get("max_bytes", DEFAULT_BYTES)


def header_names(rules: dict | None) -> tuple[str, ...]:
    """The headers a row passes on besides the usual ones."""
    if rules is None:
        return ()
    return (*rules.get("headers", ()), *(MCP_HEADERS if _kind(rules) == "mcp" else ()))


def answer_headers(rules: dict | None) -> tuple[str, ...]:
    return (MCP_SESSION,) if rules is not None and _kind(rules) == "mcp" else ()


def _kind(rules: dict) -> str | None:
    body = rules.get("body")
    return next(iter(body)) if isinstance(body, dict) else None


def _calls(rules: dict) -> dict[tuple[str, str], dict]:
    """Every call an mcp or rpc row allows, with the rule for its arguments, or every root field of a graphql row."""
    kind = _kind(rules)
    if kind == "graphql":
        return {(operation, name): {"any": True} for operation, names in rules["body"][kind].items() for name in names}
    body, (names, inner) = rules["body"][kind], CALLS[kind]
    what = "tool" if kind == "mcp" else "method"
    calls = {(what, name): body.get(inner, {}).get(name, {"any": True}) for name in body.get(names, ())}
    if "handshake" in body:
        calls.update({("method", name): {"fields": {}, "more": True} for name in HANDSHAKE})
    return calls


def lists_names(rules: dict | None) -> bool:
    """Whether the body lists tools, methods or root fields, so that rows on one path can be told apart by it."""
    return rules is not None and _kind(rules) in (*CALLS, "graphql")


def takes_answers(rules: dict | None) -> bool:
    return rules is not None and _kind(rules) == "mcp" and "answers" in rules["body"]["mcp"]


def separate(a: dict | None, b: dict | None) -> bool:
    """Whether no request can fit the rules of both rows."""
    if not lists_names(a) or not lists_names(b) or _kind(a) != _kind(b):
        return False
    return _calls(a).keys().isdisjoint(_calls(b))


def choose(rows, req: Request):
    """The row for this request out of the ones its caller may use there, and the body if that had to be read.

    doors.py accepts several such rows only when `separate` holds for each two of them.
    """
    if len(rows) == 1:
        return rows[0], None
    if len(req.body) > max(max_bytes(row.rules) for row in rows):
        raise HttpError(413, "body too large")
    read = _read_json(req.body)
    kind = _kind(rows[0].rules)
    calls = _graphql(read[0])[0] if kind == "graphql" else {_call(kind, read[0])[:2]}
    listed = set()
    for row in rows:
        if calls <= (allowed := _calls(row.rules).keys()):
            return row, read
        listed |= allowed
    if unlisted := calls - listed:
        raise _unlisted(*min(unlisted))
    raise HttpError(403, "the fields of this document belong to different rows; send them separately")


def check(rules: dict, req: Request, headers: dict[str, str],
          read: tuple[object, str] | None = None) -> tuple[list[str], object, bool]:
    """Raise HttpError unless the row's rules allow the request. `headers` are the ones the gate will send on, and
    `read` is the body when `choose` read it. Returns the tool, method or GraphQL fields the request calls, the
    arguments or JSON body for `card`, and whether an MCP client answers a question of the service."""
    if len(req.body) > max_bytes(rules):
        raise HttpError(413, "body too large")
    query, body, no_secrets = rules.get("query", {}), rules.get("body"), "no_secrets" in rules
    if query != "any" or no_secrets:
        given = _read_query(req.query)
        if no_secrets:
            _refuse_secrets("\n".join([*given, *given.values()]), "query")
        if query != "any":
            _check_fields(_ready({"fields": query}), given, "query", text=True)
    listed = rules.get("headers", {})
    _check_fields(_ready({"fields": listed}), {name: headers[name] for name in listed if name in headers}, "headers",
                  text=True)
    if body is None:
        if req.body:
            raise HttpError(403, "no body allowed")
    elif body != "any":
        if req.header_all("content-encoding"):
            raise HttpError(403, "Content-Encoding is not allowed")
        kind = _kind(rules)
        json_type = JSON_TYPE.fullmatch(headers.get("content-type", ""))
        if not json_type or json_type[1] and kind != "rpc":
            raise HttpError(403, "Content-Type must be application/json in UTF-8")
        doc, texts = read or _read_json(req.body)
        if no_secrets:
            _refuse_secrets(texts, "body")
        if kind == "json":
            _check_value(_ready(body["json"]), doc, "body")
            return [], doc, False
        if kind == "graphql":
            fields, texts, given = _graphql(doc)
            if no_secrets:
                _refuse_secrets(texts, "body.query")
            if unlisted := fields - _calls(rules).keys():
                raise _unlisted(*min(unlisted))
            return sorted(name for _, name in fields), given, False
        what, name, given, where = _call(kind, doc)
        rule = _calls(rules).get((what, name))
        if rule is None:
            raise _unlisted(what, name)
        _check_value(_ready(rule), given, where)
        answers = [field for field in ANSWERS if what == "tool" and field in doc["params"]]
        if answers and not takes_answers(rules):
            raise HttpError(403, f"body.params.{answers[0]} is not allowed")
        if kind == "mcp":
            _check_mcp_headers(headers, doc["method"], name if what == "tool" else None)
        return [name], given, bool(answers)
    return [], None, False


def shows_lines(rules: dict | None) -> bool:
    """Whether `card` can return lines for a row with one exact path."""
    return rules is not None and ("show" in rules or takes_answers(rules))


def call_names(rules: dict | None) -> set[str]:
    """Every name that `check` can return for this row."""
    return {name for _, name in _calls(rules)} if rules and _kind(rules) in (*CALLS, "graphql") else set()


def card(rules: dict | None, given, query: str, answers: bool = False, path: str | None = None) -> list[str]:
    """The lines an approval card shows below the caller: ASCII only, and a text always in quotes with its own quotes
    escaped, so a value cannot look like the card's own words. What is cut or left out is stated. `path` is the path of
    the request when the row declares more than one."""
    lines = [] if path is None else [_path_line(path, query)]
    if rules is None or "show" not in rules:
        return lines + _hidden(0, "field", answers)
    if _kind(rules) == "graphql":
        return lines + _argument_lines(rules["show"], *given)
    if isinstance(given, dict):
        shown = [_card_line(name, given[name]) for name in rules["show"] if name in given]
        lines += shown + _hidden(len(given) - len(shown), "field", answers)
    elif given is not None:
        lines.append("The arguments have no field names and are not shown")
    if query and path is None:
        lines.append("The URL has a query, not shown")
    return lines


def _path_line(path: str, query: str) -> str:
    """Names of `show` have no spaces, so no field looks like this line. A path has no [ of its own."""
    text = json.dumps("/".join(f"[not shown, it looks like {what}]" if (what := secret_shaped(part)) else part
                               for part in path.split("/")))
    start, end = "Path of this request: ", ", with a query, not shown" if query else ""
    if len(start + text + end) > LINE_CHARS:
        end = f'..." (cut, {len(path):,} characters in all){end}'
        text = text[:LINE_CHARS - len(start) - len(end)]
    return start + text + end


def _hidden(count: int, what: str, answers: bool = False) -> list[str]:
    parts = [f"{count} more {what}{'s' if count > 1 else ''}"] if count else []
    if answers:
        parts.append("answers to a question from the service")
    return [f"{' and '.join(parts)}, not shown"] if parts else []


def _argument_lines(show: list[str], calls: list[tuple[str, dict]], known: dict) -> list[str]:
    """The arguments that `show` names, for every root field in the document and in the order of `show`. The variables
    are filled in from `known`."""
    tree = {}
    for place, path in enumerate(show):
        *parents, last = path.split(".")
        node = tree
        for part in parents:
            node = node.setdefault(part, {})
        node[last] = place
    found, hidden = [], 0

    def look(node: dict, values: dict, call: int, plain: bool) -> None:
        """`plain`: the values come from a variable, so there are no variables in them."""
        nonlocal hidden
        hidden += len(values)
        for name in node.keys() & values.keys():
            value, given = values[name], plain
            if isinstance(value, graphql.Variable):
                value, given = known.get(value.name, graphql.MISSING), True
            if isinstance(node[name], int):
                hidden -= 1
                found.append((node[name], call, value, given))
            elif isinstance(value, dict):
                hidden -= 1
                look(node[name], value, call, given)

    for call, (field, values) in enumerate(calls, 1):
        look(tree.get(field, {}), values, call, False)
    found.sort(key=lambda item: item[:2])
    lines, sizes = [f"{len(calls)} calls in this document"] if len(calls) > 1 else [], {}
    room = SHOW_MAX - len(lines)
    for place, call, value, plain in found[:room]:
        name = f"{call}. {show[place]}" if len(calls) > 1 else show[place]
        if value is graphql.MISSING:
            lines.append(f"{name} = (its variable is not given)")
            continue
        try:
            value = value if plain else graphql.fill(value, known, sizes, ARGUMENT_MAX)
            too_long = len(json.dumps(value)) > ARGUMENT_MAX
        except graphql.GraphQLError:
            too_long = True
        lines.append(f"{name} = (not shown, it is too long)" if too_long else _card_line(name, value))
    return lines + _hidden(hidden + max(0, len(found) - room), "value")


def _card_line(name: str, value) -> str:
    text = json.dumps(value).replace("\x7f", "\\u007f")
    if what := secret_shaped(_read_json(text.encode())[1]):
        return f"{name} = (not shown, it looks like {what})"
    line = f"{name} = {text}"
    if len(line) <= LINE_CHARS:
        return line
    quote, size = ('"', len(value)) if isinstance(value, str) else ("", len(text))
    end = f"...{quote} (cut, {size:,} characters in all)"
    return line[:LINE_CHARS - len(end)] + end


def approved_part(rules: dict | None, body: bytes | bytearray, headers: dict[str, str]) -> tuple[bytes, dict]:
    """The body and headers an approval covers, for a request that passed `check`. That is all of them, except what an
    MCP or JSON-RPC client changes when it sends the same call again: the id, and for MCP also _meta and the session.
    Every other value counts with its exact text."""
    kind = _kind(rules) if rules is not None else None
    if kind not in CALLS:
        return body, headers
    fields = _members(body.decode())
    fields.pop("id", None)
    if kind == "mcp":
        headers = {name: value for name, value in headers.items() if name != MCP_SESSION}
        if fields.get("params", "").startswith("{"):
            fields["params"] = _members(fields["params"])
            fields["params"].pop("_meta", None)
    return json.dumps(fields).encode(), headers


def _members(text: str) -> dict[str, str]:
    """The fields of a valid JSON object, each with the exact text of its value."""
    def skip(at: int) -> int:
        return BLANK.match(text, at).end()

    decode, fields, at = json.JSONDecoder().raw_decode, {}, skip(text.index("{") + 1)
    while text[at] != "}":
        name, at = decode(text, at)
        start = skip(text.index(":", at) + 1)
        end = decode(text, start)[1]
        fields[name] = text[start:end]
        at = skip(end)
        if text[at] == ",":
            at = skip(at + 1)
    return fields


def _plain(name: str) -> bool:
    """Whether a name the caller made up can be repeated in a refusal, which is logged."""
    return PLAIN_NAME.fullmatch(name) is not None and not secret_shaped(name)


def _unlisted(what: str, name: str) -> HttpError:
    return HttpError(403, f"{what} {name} is not allowed" if _plain(name) else f"this {what} is not allowed")


def _call(kind: str, doc) -> tuple[str, str, object, str]:
    """What a JSON-RPC message calls: "tool" or "method", its name, its arguments and where they are."""
    if isinstance(doc, list):
        raise HttpError(403, "a batch of calls is not allowed")
    _check_value(MESSAGE, doc, "body")
    if "id" in doc and type(doc["id"]) is not int and not (isinstance(doc["id"], str) and len(doc["id"]) <= 128):
        raise HttpError(403, "body.id must be a whole number or a text of at most 128 characters")
    method, params = doc["method"], doc.get("params", {})
    if kind == "mcp" and method == "tools/call":
        _check_value(TOOL_CALL, params, "body.params")
        return "tool", params["name"], params.get("arguments", {}), "body.params.arguments"
    return "method", method, params, "body.params"


def _graphql(doc) -> tuple[set[tuple[str, str]], str, tuple[list[tuple[str, dict]], dict]]:
    """The root fields a GraphQL request runs, the texts its document writes with escapes, one per line, and for the
    card each root field with its arguments, and the values of the variables."""
    _check_value(GRAPHQL, doc, "body")
    try:
        operation = graphql.read(doc["query"])
    except graphql.GraphQLError as e:
        raise HttpError(403, f"body.query {e}") from None
    if doc.get("operationName") not in (None, operation.name):
        raise HttpError(403, "body.operationName is not the operation in body.query")
    if not isinstance(doc.get("variables"), (dict, type(None))):
        raise HttpError(403, "body.variables must be an object")
    known = {**operation.defaults, **(doc.get("variables") or {})}
    return ({(operation.kind, name) for name in operation.fields}, "\n".join(operation.texts),
            (operation.calls, known))


def _check_mcp_headers(headers: dict[str, str], method: str, tool: str | None) -> None:
    for name in MCP_HEADERS:
        if name in headers and not MCP_VALUE.fullmatch(headers[name]):
            raise HttpError(403, f"headers.{name} does not have an allowed value")
    if headers.get("mcp-method", method) != method or headers.get("mcp-name", tool) != tool:
        raise HttpError(403, "the MCP headers and the body name different calls")


def _refuse_secrets(texts: str, where: str) -> None:
    if what := secret_shaped(texts):
        raise HttpError(403, f"{where} holds text that looks like {what}")


def _read_query(query: str) -> dict[str, str]:
    if not query:
        return {}
    if ";" in query or re.search(r"%(?![0-9A-Fa-f]{2})", query):
        raise HttpError(400, "query has a ; or a broken %")
    if "+" in query:
        raise HttpError(400, "query has a +; write a space as %20 and a plus sign as %2B")
    fields = {}
    for pair in query.split("&"):
        if "=" not in pair:
            raise HttpError(400, "query has a name without =")
        try:
            name, value = (unquote_to_bytes(part).decode() for part in pair.split("=", 1))
        except UnicodeDecodeError:
            raise HttpError(400, "query is not UTF-8") from None
        if re.search(r"[\x00-\x1f\x7f-\x9f]", name + value):
            raise HttpError(400, "query has a control character")
        if name in fields:
            raise HttpError(400, "query has the same field twice")
        fields[name] = value
    return fields


def _unique(pairs: list[tuple]) -> dict:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise HttpError(400, "body has the same key twice")
    return doc


def _whole(digits: str) -> int:
    if len(digits) > 20 or not -2**63 <= (number := int(digits)) < 2**64:
        raise HttpError(400, "body has a number that is too large")
    return number


def _real(digits: str) -> float:
    if math.isinf(number := float(digits)):
        raise HttpError(400, "body has a number that is too large")
    return number


def _constant(name: str):
    raise HttpError(400, f"body has {name}, which is not JSON")


def _read_json(body: bytes | bytearray) -> tuple[object, str]:
    """The document, and every key and text in it, one per line."""
    try:
        doc = json.loads(body.decode(), object_pairs_hook=_unique, parse_int=_whole, parse_float=_real,
                         parse_constant=_constant)
    except (ValueError, RecursionError):
        raise HttpError(400, "body is not valid JSON in UTF-8") from None
    texts, level, depth = [], [[doc]], 0
    while level:
        if depth > DEPTH:
            raise HttpError(400, f"body is nested deeper than {DEPTH} levels")
        deeper = []
        for container in level:
            if isinstance(container, dict):
                texts.extend(container)
                container = container.values()
            for item in container:
                if isinstance(item, str):
                    texts.append(item)
                elif isinstance(item, (dict, list)):
                    deeper.append(item)
        level, depth = deeper, depth + 1
    joined = "\n".join(texts)
    try:
        joined.encode()
    except UnicodeEncodeError:
        raise HttpError(400, "body has half a surrogate pair") from None
    return doc, joined


def _ready(rule: dict) -> dict:
    """The rule in the form _check_value takes, made once, so the work per list item does not grow with the rule."""
    if "in" in rule:
        return {"in": {(type(x), x) for x in rule["in"]}}
    if "match" in rule:
        return {"match": re.compile(rule["match"])}
    if "list" in rule:
        return {**rule, "list": _ready(rule["list"])}
    if "fields" in rule:
        fields = rule["fields"]
        return {"fields": {name: _ready(value) for name, value in fields.items()},
                "required": [name for name, value in fields.items() if "optional" not in value],
                "folded": {name.casefold() for name in fields} if "more" in rule else None}
    return rule


OPTIONAL = {"any": True, "optional": True}
MESSAGE = _ready({"fields": {"jsonrpc": {"in": ["2.0"]}, "method": {"text": 200}, "id": OPTIONAL, "params": OPTIONAL}})
TOOL_CALL = _ready({"fields": {"name": {"text": 200}, "arguments": OPTIONAL,
                               "inputResponses": {"fields": {}, "more": True, "optional": True},
                               "requestState": {"text": READ_BYTES, "optional": True},
                               "_meta": {"fields": {}, "more": True, "optional": True}}})
GRAPHQL = _ready({"fields": {"query": {"text": graphql.MAX_LENGTH}, "variables": OPTIONAL, "operationName": OPTIONAL}})


def _check_fields(rule: dict, given: dict, where: str, *, text: bool = False) -> None:
    fields, folded = rule["fields"], rule["folded"]
    for name in given:
        if name not in fields and (folded is None or name.casefold() in folded):
            shown = f"{where}.{name}" if _plain(name) else f"a field in {where}"
            raise HttpError(403, f"{shown} is not allowed")
    for name in rule["required"]:
        if name not in given:
            raise HttpError(403, f"{where}.{name} is missing")
    for name, value in given.items():
        if name in fields:
            _check_value(fields[name], value, f"{where}.{name}", text=text)


def _check_value(rule: dict, value, where: str, *, text: bool = False) -> None:
    if "any" in rule:
        return
    if "in" in rule:
        ok = isinstance(value, (str, int)) and (type(value), value) in rule["in"]  # with the type: 1 is not true
    elif "match" in rule:
        ok = isinstance(value, str) and rule["match"].fullmatch(value) is not None
    elif "text" in rule:
        ok = isinstance(value, str) and 1 <= len(value) <= rule["text"]
    elif "int" in rule:
        if text:
            value = int(value) if WHOLE.fullmatch(value) else None
        ok = type(value) is int and rule["int"][0] <= value <= rule["int"][1]
    elif "list" in rule:
        ok = isinstance(value, list) and rule["size"][0] <= len(value) <= rule["size"][1]
        if ok:
            for i, item in enumerate(value):
                _check_value(rule["list"], item, f"{where}[{i}]")
    else:
        ok = isinstance(value, dict)
        if ok:
            _check_fields(rule, value, where)
    if not ok:
        raise HttpError(403, f"{where} does not have an allowed value")
