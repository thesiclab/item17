"""Read a GraphQL document just far enough to name the root fields it runs.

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


class Operation(NamedTuple):
    kind: str  # query or mutation
    name: str | None
    fields: set[str]
    texts: list[str]  # the strings that are written with escapes, without them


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

    def value(self, depth: int) -> None:
        depth = self.deeper(depth)
        if self.take("$"):
            self.kind("name")
        elif self.take("["):
            while not self.take("]"):
                self.value(depth)
        elif self.take("{"):
            if not self.take("}"):
                self.named_values("}", depth)
        else:
            self.kind("string", "block", "number", "name")

    def named_values(self, end: str, depth: int = 0) -> None:
        seen = set()
        while not seen or not self.take(end):
            name = self.kind("name")
            if name in seen:
                raise GraphQLError("has the same argument or input field twice")
            seen.add(name)
            self.need(":")
            self.value(depth)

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

    def variables(self) -> None:
        seen = set()
        while not seen or not self.take(")"):
            self.need("$")
            name = self.kind("name")
            if name in seen:
                raise GraphQLError("has the same variable twice")
            seen.add(name)
            self.need(":")
            self.type()
            if self.take("="):
                self.value(0)
            self.directives()

    def selections(self, depth: int = 0) -> tuple[set[str], set[str]]:
        """The names of the fields and of the fragments at this level."""
        depth = self.deeper(depth)
        self.need("{")
        fields, fragments = set(), set()
        while not (fields or fragments) or not self.take("}"):
            if self.take("..."):
                if self.tokens[self.at][1] == "name" and not self.next_is("on"):
                    fragments.add(self.kind("name"))
                    self.directives()
                else:
                    if self.take("on"):
                        self.kind("name")
                    self.directives()
                    inner = self.selections(depth)
                    fields |= inner[0]
                    fragments |= inner[1]
            else:
                name = self.kind("name")
                if self.take(":"):  # that was only the alias
                    name = self.kind("name")
                fields.add(name)
                if self.take("("):
                    self.named_values(")")
                self.directives()
                if self.next_is("{"):
                    self.selections(depth)
        return fields, fragments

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
            kind, name = "query", None
            if not self.next_is("{"):
                kind = self.kind("name")
                if kind not in ("query", "mutation"):
                    raise GraphQLError("must be a query or a mutation")
                if self.tokens[self.at][1] == "name":
                    name = self.kind("name")
                if self.take("("):
                    self.variables()
                self.directives()
            operation = kind, name, *self.selections()
        if operation is None:
            raise GraphQLError("has no operation")
        kind, name, fields, spread = operation
        todo, seen = list(spread), set()
        while todo:
            fragment = todo.pop()
            if fragment not in fragments:
                raise GraphQLError("uses a fragment it does not define")
            if fragment not in seen:
                seen.add(fragment)
                fields |= fragments[fragment][0]
                todo.extend(fragments[fragment][1])
        return Operation(kind, name, fields, self.texts)


def read(text: str) -> Operation:
    if len(text) > MAX_LENGTH:
        raise GraphQLError(f"is longer than {MAX_LENGTH} characters")
    if UNCLEAR.search(text):
        raise GraphQLError("has a control character, an unusual line break or a byte order mark")
    return _Reader(text).document()
