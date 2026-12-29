"""Read a GraphQL document just far enough to name the root fields it runs, with their arguments.

The gate sends on the document it read, so whatever a service could read in a second way is refused. Every root field
counts, also one behind an alias, in a fragment or under @skip. Time and memory grow with the size of the document only.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple

MAX_LENGTH = 64 * 1024
MAX_TOKENS = 10_000
MAX_DEPTH = 40
# Services differ on whether these end a line, and so a comment, or are ignored.
UNCLEAR = re.compile(r"\r(?!\n)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ufeff]")
NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
TOKEN = re.compile(
    r'(?P<ignored>[ \t\r\n,]+|#[^\n]*)'
    r'|(?P<block>"""(?:[^"\\]|\\(?!"))*""")'  # with a " inside, a service without block strings reads other fields
    r'|(?P<string>""(?!")|"(?:[^"\\\n]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))+")'
    rf'|(?P<name>{NAME.pattern})'
    r'|(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?(?![_0-9A-Za-z.]))'
    r'|(?P<mark>\.\.\.|[!$():=@\[\]{}])')


class GraphQLError(ValueError):
    """The document is refused. The message never repeats text from it."""


class Variable(NamedTuple):
    name: str


class Operation(NamedTuple):
    kind: str  # query or mutation
    name: str | None
    fields: set[str]
    texts: list[str]  # the strings that are written with escapes, without them
    calls: list[tuple[str, dict]]  # every root field with its arguments, as JSON values and Variables
    defaults: dict  # of the variables


class _Reader:
    def __init__(self, text: str):
        self.tokens, self.at, self.texts = [], 0, []
        pos = 0
        while pos < len(text):
            match = TOKEN.match(text, pos)
            if not match:
                raise GraphQLError("has a block string that is open or has a quotation mark in it; use a variable"
                                   if text.startswith('"""', pos) else "is not valid GraphQL")
            pos = match.end()
            if match.lastgroup != "ignored":
                if len(self.tokens) == MAX_TOKENS:
                    raise GraphQLError(f"has more than {MAX_TOKENS} parts")
                self.tokens.append((match[0], match.lastgroup))
                if match.lastgroup == "string" and "\\" in match[0]:
                    self.texts.append(json.loads(match[0], strict=False))
        self.tokens.append(("", "end"))

    def next_is(self, token: str) -> bool:
        return self.tokens[self.at][0] == token

    def take(self, token: str) -> bool:
        found = self.next_is(token)
        self.at += found
        return found

    def need(self, token: str) -> None:
        if not self.take(token):
            raise GraphQLError("is not valid GraphQL")

    def kind(self, *kinds: str) -> str:
        text, kind = self.tokens[self.at]
        if kind not in kinds:
            raise GraphQLError("is not valid GraphQL")
        self.at += 1
        return text

    def deeper(self, depth: int) -> int:
        if depth == MAX_DEPTH:
            raise GraphQLError(f"is nested deeper than {MAX_DEPTH} levels")
        return depth + 1

    def value(self, depth: int, fixed: bool = False):
        """`fixed`: a default, which cannot use a variable."""
        depth = self.deeper(depth)
        if not fixed and self.take("$"):
            return Variable(self.kind("name"))
        if self.take("["):
            items = []
            while not self.take("]"):
                items.append(self.value(depth, fixed))
            return items
        if self.take("{"):
            return {} if self.take("}") else self.named_values("}", depth, fixed)
        kind = self.tokens[self.at][1]
        text = self.kind("string", "block", "number", "name")
        if kind == "string":
            return json.loads(text, strict=False)
        if kind == "block":
            return text[3:-3]
        return _number(text) if kind == "number" else {"true": True, "false": False, "null": None}.get(text, text)

    def named_values(self, end: str, depth: int = 0, fixed: bool = False) -> dict:
        values = {}
        while not values or not self.take(end):
            name = self.kind("name")
            if name in values:
                raise GraphQLError("has the same argument or input field twice")
            self.need(":")
            values[name] = self.value(depth, fixed)
        return values

    def directives(self) -> None:
        while self.take("@"):
            self.kind("name")
            if self.take("("):
                self.named_values(")")

    def type(self, depth: int = 0) -> None:
        if self.take("["):
            self.type(self.deeper(depth))
            self.need("]")
        else:
            self.kind("name")
        self.take("!")

    def variables(self) -> dict:
        """The defaults."""
        seen, defaults = set(), {}
        while not seen or not self.take(")"):
            self.need("$")
            name = self.kind("name")
            if name in seen:
                raise GraphQLError("has the same variable twice")
            seen.add(name)
            self.need(":")
            self.type()
            if self.take("="):
                defaults[name] = self.value(0, fixed=True)
            self.directives()
        return defaults

    def selections(self, depth: int = 0) -> tuple[list[tuple[str, dict]], list[str]]:
        """The fields with their arguments, and the names of the fragments, at this level."""
        depth = self.deeper(depth)
        self.need("{")
        calls, fragments = [], []
        while not (calls or fragments) or not self.take("}"):
            if self.take("..."):
                if self.tokens[self.at][1] == "name" and not self.next_is("on"):
                    fragments.append(self.kind("name"))
                    self.directives()
                else:
                    if self.take("on"):
                        self.kind("name")
                    self.directives()
                    inner = self.selections(depth)
                    calls += inner[0]
                    fragments += inner[1]
            else:
                name = self.kind("name")
                if self.take(":"):  # that was only the alias
                    name = self.kind("name")
                calls.append((name, self.named_values(")") if self.take("(") else {}))
                self.directives()
                if self.next_is("{"):
                    self.selections(depth)
        return calls, fragments

    def document(self) -> Operation:
        operation, fragments = None, {}
        while not self.next_is(""):
            if self.take("fragment"):
                name = self.kind("name")
                if name == "on" or name in fragments:
                    raise GraphQLError("has the same fragment twice" if name in fragments else "is not valid GraphQL")
                self.need("on")
                self.kind("name")
                self.directives()
                fragments[name] = self.selections()
                continue
            if operation is not None:
                raise GraphQLError("has more than one operation")
            kind, name, defaults = "query", None, {}
            if not self.next_is("{"):
                kind = self.kind("name")
                if kind not in ("query", "mutation"):
                    raise GraphQLError("must be a query or a mutation")
                if self.tokens[self.at][1] == "name":
                    name = self.kind("name")
                if self.take("("):
                    defaults = self.variables()
                self.directives()
            operation = kind, name, defaults, *self.selections()
        if operation is None:
            raise GraphQLError("has no operation")
        kind, name, defaults, calls, todo = operation
        seen = set()
        for fragment in todo:  # which grows on the way
            if fragment not in fragments:
                raise GraphQLError("uses a fragment it does not define")
            if fragment not in seen:
                seen.add(fragment)
                calls += fragments[fragment][0]
                todo += fragments[fragment][1]
        return Operation(kind, name, {field for field, _ in calls}, self.texts, calls, defaults)


def _number(text: str) -> int | float | str:
    """The number, or its text when a JSON number would not say exactly the same."""
    try:
        number = json.loads(text)
    except ValueError:  # thousands of digits
        return text
    return number if json.dumps(number) == text and abs(number) < 2**63 else text


def read(text: str) -> Operation:
    if len(text) > MAX_LENGTH:
        raise GraphQLError(f"is longer than {MAX_LENGTH} characters")
    if UNCLEAR.search(text):
        raise GraphQLError("has a control character, an unusual line break or a byte order mark")
    return _Reader(text).document()


MISSING = object()  # a variable without a value


def fill(value, known: dict, sizes: dict[str, int], room: int):
    """An argument with its variables filled in from `known`. Raises GraphQLError when these take more than `room`
    characters of JSON: a document can use one long variable thousands of times. `sizes` remembers their lengths."""
    left = room

    def filled(value):
        nonlocal left
        if isinstance(value, Variable):
            name = value.name
            if name not in known:
                return MISSING
            if name not in sizes:
                sizes[name] = len(json.dumps(known[name]))
            left -= sizes[name]
            if left < 0:
                raise GraphQLError("has a value that is too long")
            return known[name]
        if isinstance(value, dict):
            return {name: item for name, inner in value.items() if (item := filled(inner)) is not MISSING}
        if isinstance(value, list):
            return [None if (item := filled(inner)) is MISSING else item for inner in value]
        return value

    return filled(value)
