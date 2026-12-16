"""Parse enough of executable GraphQL to enforce policy before forwarding the original document."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass


class GraphQLError(ValueError):
    pass


_LEXEME = re.compile(
    r'(?P<ignored>[ \t\r\n,\ufeff]+|#[^\r\n]*)'
    r'|(?P<block>"""(?:\\"""|(?!\\"""|""")[\s\S])*""")'
    r'|(?P<string>"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*")'
    r'|(?P<name>[_A-Za-z][_0-9A-Za-z]*)'
    r'|(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?(?![_0-9A-Za-z.]))'
    r'|(?P<punct>\.\.\.|[!$():=@\[\]{}])'
)
_MAX_TOKENS = 10_000
_MAX_DEPTH = 40
_OPAQUE_LITERAL = object()


@dataclass(frozen=True, slots=True)
class Variable:
    name: str


@dataclass(frozen=True, slots=True)
class EnumValue:
    name: str


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    arguments: dict
    selections: tuple[Field | Spread, ...]


@dataclass(frozen=True, slots=True)
class Spread:
    target: str | tuple[Field | Spread, ...]


@dataclass(frozen=True, slots=True)
class Document:
    kind: str
    name: str | None
    selections: tuple[Field | Spread, ...]
    fragments: dict[str, tuple[Field | Spread, ...]]


class _Parser:
    def __init__(self, text):
        if not isinstance(text, str) or not 0 < len(text) <= 65_536:
            raise GraphQLError("invalid GraphQL document size")
        tokens = []
        pos = 0
        while pos < len(text):
            match = _LEXEME.match(text, pos)
            if not match:
                raise GraphQLError("invalid GraphQL token")
            pos = match.end()
            if match.lastgroup != "ignored":
                if len(tokens) == _MAX_TOKENS:
                    raise GraphQLError("GraphQL token limit")
                tokens.append((match[0], match.lastgroup))
        tokens.append(("", "end"))
        self.tokens = tokens
        self.index = 0

    @property
    def token(self):
        return self.tokens[self.index][0]

    def take(self, token):
        if self.token != token:
            return False
        self.index += 1
        return True

    def need(self, token):
        if not self.take(token):
            raise GraphQLError("invalid GraphQL syntax")

    def name(self):
        value, kind = self.tokens[self.index]
        if kind != "name":
            raise GraphQLError("expected GraphQL name")
        self.index += 1
        return value

    def value(self, depth=0, *, constant=False):
        if depth > _MAX_DEPTH:
            raise GraphQLError("GraphQL value nesting limit")
        if not constant and self.take("$"):
            return Variable(self.name())
        if self.take("["):
            items = []
            while not self.take("]"):
                items.append(self.value(depth + 1, constant=constant))
            return items
        if self.take("{"):
            return self.arguments("}", depth + 1, constant=constant)
        value, kind = self.tokens[self.index]
        self.index += 1
        if kind == "string":
            return json.loads(value)
        if kind in ("block", "number"):
            return _OPAQUE_LITERAL
        if kind == "name":
            if value == "true":
                return True
            if value == "false":
                return False
            if value == "null":
                return None
            return EnumValue(value)
        raise GraphQLError("expected GraphQL value")

    def arguments(self, end=")", depth=0, *, constant=False):
        values = {}
        while not self.take(end):
            key = self.name()
            if key in values:
                raise GraphQLError("duplicate GraphQL argument or input field")
            self.need(":")
            values[key] = self.value(depth, constant=constant)
        if end == ")" and not values:
            raise GraphQLError("empty GraphQL argument list")
        return values

    def directives(self, *, constant=False):
        # Treat even skipped fields as executable when classifying them.
        while self.take("@"):
            self.name()
            if self.take("("):
                self.arguments(constant=constant)

    def type_ref(self, depth=0):
        if depth > _MAX_DEPTH:
            raise GraphQLError("GraphQL type nesting limit")
        if self.take("["):
            self.type_ref(depth + 1)
            self.need("]")
        else:
            self.name()
        self.take("!")

    def variables(self):
        seen = set()
        while not self.take(")"):
            self.need("$")
            var = self.name()
            if var in seen:
                raise GraphQLError("duplicate GraphQL variable")
            seen.add(var)
            self.need(":")
            self.type_ref()
            if self.take("="):
                self.value(constant=True)
            self.directives(constant=True)
        if not seen:
            raise GraphQLError("empty GraphQL variable definitions")

    def selection_set(self, depth=0):
        if depth > _MAX_DEPTH:
            raise GraphQLError("GraphQL selection nesting limit")
        self.need("{")
        selections = []
        while not self.take("}"):
            if self.take("..."):
                if self.take("on"):
                    self.name()
                elif self.token not in ("@", "{"):
                    fragment = self.name()
                    self.directives()
                    selections.append(Spread(fragment))
                    continue
                self.directives()
                selections.append(Spread(self.selection_set(depth + 1)))
            else:
                name = self.name()
                if self.take(":"):
                    name = self.name()  # The response alias is not the operation.
                arguments = self.arguments() if self.take("(") else {}
                self.directives()
                child = self.selection_set(depth + 1) if self.token == "{" else ()
                selections.append(Field(name, arguments, child))
        if not selections:
            raise GraphQLError("empty GraphQL selection set")
        return tuple(selections)

    def document(self):
        operation = None
        fragments = {}
        while self.token:
            if self.take("fragment"):
                name = self.name()
                if name == "on" or name in fragments:
                    raise GraphQLError("invalid or duplicate GraphQL fragment name")
                self.need("on")
                self.name()
                self.directives()
                fragments[name] = self.selection_set()
            else:
                if operation is not None:
                    raise GraphQLError("exactly one GraphQL operation required")
                kind, name = "query", None
                if self.token != "{":
                    kind = self.name()
                    if kind not in ("query", "mutation"):
                        raise GraphQLError("only GraphQL queries and mutations are classified")
                    if self.tokens[self.index][1] == "name":
                        name = self.name()
                    if self.take("("):
                        self.variables()
                    self.directives()
                operation = kind, name, self.selection_set()
        if operation is None:
            raise GraphQLError("missing GraphQL operation")
        return Document(*operation, fragments)


def _references(selections):
    for selection in selections:
        if isinstance(selection, Field):
            yield from _references(selection.selections)
        elif isinstance(selection.target, str):
            yield selection.target
        else:
            yield from _references(selection.target)


def parse(text) -> Document:
    document = _Parser(text).document()
    completed = set()
    active = set()

    def visit(selections):
        for name in _references(selections):
            if name not in document.fragments or name in active:
                raise GraphQLError("cyclic or missing GraphQL fragment")
            if name not in completed:
                if len(active) == _MAX_DEPTH:
                    raise GraphQLError("GraphQL fragment nesting limit")
                active.add(name)
                visit(document.fragments[name])
                active.remove(name)
                completed.add(name)

    visit(document.selections)
    if completed != document.fragments.keys():
        raise GraphQLError("unused GraphQL fragment")
    return document


class Expansion:
    """A per-request budget across the root and all inspected projections."""

    def __init__(self, fragments):
        self.fragments = fragments
        self.remaining = _MAX_TOKENS

    def fields(self, selections):
        stack = [iter(selections)]
        while stack:
            selection = next(stack[-1], None)
            if selection is None:
                stack.pop()
                continue
            self.remaining -= 1
            if self.remaining < 0:
                raise GraphQLError("GraphQL fragment expansion limit")
            if isinstance(selection, Field):
                yield selection
            else:
                target = selection.target
                stack.append(iter(self.fragments[target] if isinstance(target, str) else target))
