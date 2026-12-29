import json
import unittest
from unittest.mock import patch

from adapt import door_wire
from common import doors, graphql, request_rules
from common.httpmini import HttpError, Request
from tests import test_gate

JSON = {"content-type": "application/json"}
LOOK = {"body": {"graphql": {"query": ["issue", "viewer"]}}}


class Read(unittest.TestCase):
    def refused(self, *documents):
        for text in documents:
            with self.subTest(text=text[:80]), self.assertRaises(graphql.GraphQLError):
                graphql.read(text)

    def test_every_root_field_is_named(self):
        for text, want in (
            ("{issue(id: 1) {id secret} viewer {id}}", ("query", None, {"issue", "viewer"})),
            ("query Q($a: [ID!]! = [1] @d, $b: I = {a: {}}) @d(x: ON) {issue}", ("query", "Q", {"issue"})),
            ("mutation M {issue: issueDelete(id: $a) {ok}}", ("mutation", "M", {"issueDelete"})),
            ("{a @skip(if: true) ... @include(if: false) {b} ... on Query {c}}", ("query", None, {"a", "b", "c"})),
            ("{...A} fragment A on Query {a ...B} fragment B on Query {b ...A}", ("query", None, {"a", "b"})),
            ("{a(s: \"} {x\", t: \"\"\"} \n # {y\"\"\") # } z\n b}", ("query", None, {"a", "b"})),
            ("query query {on fragment: mutation}", ("query", "query", {"on", "mutation"})),
            ("{a(s: \"\", t: -1.5e3, u: [1 2,\r\n null]) {deep}}", ("query", None, {"a"})),
        ):
            with self.subTest(text=text):
                self.assertEqual(graphql.read(text)[:3], want)

    def test_documents_that_are_not_one_clear_operation(self):
        self.refused("query Q($a: I = $b) {a}", "query Q($a: I = {b: [$c]}) {a}")
        self.refused("", "{", "{}", "{a", "{a}}", "{a:}", "{a()}", "{a(x: )}", "{a(x: 01)}", "query Q() {a}", "a", "{a} {b}",
                     "query A {a} query B {b}", "subscription {a}", "type T {a: ID}", "fragment F on Q {a}",
                     "fragment on on Q {a} {a}", "{...F}", "{... F on Q {a}}", '{a(s: "\\x")}', '{a(s: "x\n")}', '{a(s: "\\u12")}')

    def test_documents_that_can_be_read_two_ways(self):
        self.refused("{a(x: 1, x: 2)}", "{a(x: {y: 1, y: 2})}", "query Q($a: I, $a: I) {a}",
                     "{...F} fragment F on Q {a} fragment F on Q {b}",
                     *(f"{{a #{mark} b\n}}" for mark in "\r\u2028\u2029\x85\x0b\x0c\x00"), "\ufeff{a}",
                     '{a(x: """ " # """) b # """) \n}', '{a(x: """ \\""" """)}', '{a(x: """ \\" """)}')

    def test_size_and_nesting_have_limits(self):
        def nested(n):
            return "{a" * n + "}" * n

        graphql.read(nested(graphql.MAX_DEPTH))
        graphql.read("{" + "a " * (graphql.MAX_TOKENS - 2) + "}")
        graphql.read("{a}".ljust(graphql.MAX_LENGTH))
        self.refused(nested(graphql.MAX_DEPTH + 1), "{" + "a " * (graphql.MAX_TOKENS - 1) + "}",
                     "{a}".ljust(graphql.MAX_LENGTH + 1), "{a(x: " + "[" * 5000, "{a(x: " + "{a: " * 3000,
                     "query Q($a: " + "[" * 5000, "{" + "...{" * 4000)

    def test_each_fragment_is_followed_once(self):
        links = "".join(f"fragment f{i} on Q {{...f{i + 1} ...f{i + 1}}}" for i in range(500))
        self.assertEqual(graphql.read("{...f0}" + links + "fragment f500 on Q {x}").fields, {"x"})


class Rules(unittest.TestCase):
    def status(self, body, rules=LOOK):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        try:
            request_rules.check(rules, Request("POST", "/graphql", "HTTP/1.1", [*JSON.items()], body), JSON)
        except HttpError as e:
            return e.status
        return 200

    def test_only_listed_root_fields_of_the_listed_kind(self):
        for text, want in (("{issue {id}}", 200), ("{viewer {id} x: issue}", 200), ("{issue teams}", 403),
                           ("{issue: teams}", 403), ("{Issue}", 403), ("{issue __schema {types}}", 403),
                           ("mutation {issue}", 403), ("{issue ...F} fragment F on Query {teams}", 403), ("{issue", 403)):
            with self.subTest(text=text):
                self.assertEqual(self.status({"query": text}), want)

    def test_the_rest_of_the_body(self):
        query = {"query": "query Q {issue}"}
        for body, want in (
            ({**query, "variables": {"a": [1]}, "operationName": "Q"}, 200),
            ({**query, "variables": None, "operationName": None}, 200), ({**query, "operationName": "R"}, 403),
            ({"query": "{issue}", "operationName": "Q"}, 403), ({**query, "operationName": []}, 403),
            ({**query, "variables": "{}"}, 403), ({**query, "extensions": {}}, 403), ({"variables": {}}, 403),
            ({"query": ["{issue}"]}, 403), ([query], 403), (b'{"query": "{issue}", "query": "{teams}"}', 400),
            (b'{"query": "{\\u0074eams}"}', 403),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.status(body), want)

    def test_no_secrets_reads_escapes_in_the_document(self):
        key = "ghp_" + "A1b2C3d4E5" * 4
        rules = {**LOOK, "no_secrets": True}
        self.assertEqual(self.status({"query": '{issue(id: "\\u0061")}'}, rules), 200)
        for text in (key, key.replace("_", "\\u005f")):
            self.assertEqual(self.status({"query": f'{{issue(id: "{text}")}}'}, rules), 403)

    def card(self, text, *show, **variables):
        rules = {"body": {"graphql": {"mutation": ["update", "comment", "drop"]}}, "show": list(show)}
        request_rules.validate(rules, doors.DoorAuth("none"), doors.MAX_BODY)
        body = json.dumps({"query": text, "variables": variables}).encode()
        given = request_rules.check(rules, Request("POST", "/graphql", "HTTP/1.1", [*JSON.items()], body), JSON)[1]
        lines = request_rules.card(rules, given, "")
        self.assertLessEqual(len(lines), 10)
        for line in lines:
            self.assertTrue(line.isascii() and line.isprintable() and len(line) <= 300, line)
        return lines

    def test_card_shows_the_arguments_that_are_really_used(self):
        both = ("update.id", "update.input.title")
        for text, variables, want in (
            ('mutation {update(id: "A-1", input: {title: "T"})}', {},
             ['update.id = "A-1"', 'update.input.title = "T"']),
            ("mutation($i: ID, $t: S) {update(id: $i, input: {title: $t, size: 2})}", {"i": "A-1", "t": "T"},
             ['update.id = "A-1"', 'update.input.title = "T"', "1 more value, not shown"]),
            ("mutation($i: ID, $n: In) {update(input: $n, id: $i)}", {"i": "A-1", "n": {"title": "T", "a": 1, "b": 2}},
             ['update.id = "A-1"', 'update.input.title = "T"', "2 more values, not shown"]),
            # A default counts only when the variable is not given; null is given.
            ('mutation($i: ID = "A-1", $t: S = "D") {update(id: $i, input: {title: $t})}', {"t": None},
             ['update.id = "A-1"', "update.input.title = null"]),
            # The name of a variable or an alias says nothing about its use.
            ("mutation($id: ID, $x: ID) {id: update(id: $x, note: $id)}", {"id": "A-1", "x": "A-2"},
             ['update.id = "A-2"', "1 more value, not shown"]),
            ("mutation($i: ID) {update(id: $i)}", {}, ["update.id = (its variable is not given)"]),
            ("mutation($n: In) {update(input: $n)}", {"n": [{"title": "T"}]}, ["1 more value, not shown"]),
            ("mutation {drop(id: 1)}", {}, ["1 more value, not shown"]), ("mutation {drop}", {}, []),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.card(text, *both, **variables), want)

    def test_card_values_of_each_kind(self):
        for value, want in (("2", "2"), ("-1.50", '"-1.50"'), ("1e999", '"1e999"'), ("9" * 30, f'"{"9" * 30}"'),
                            ("true", "true"), ("null", "null"), ("URGENT", '"URGENT"'), ('"a\\u0022b"', '"a\\"b"'),
                            ('"""a\n b"""', '"a\\n b"'), ("[1 $v]", '[1, "\\u00e9"]'),
                            ("{a: {b: $v}}", '{"a": {"b": "\\u00e9"}}'),
                            ("[$none {a: $none, b: 1}]", '[null, {"b": 1}]')):
            with self.subTest(value=value):
                self.assertEqual(self.card(f"mutation($v: S) {{update(id: {value})}}", "update.id", v="\u00e9"),
                                 [f"update.id = {want}"])
        self.assertIn("looks like a GitHub token", *self.card("mutation($v: S) {update(id: [$v])}", "update.id",
                                                              v="ghp_" + "A1b2C3d4E5" * 4))

    def test_card_counts_every_call_in_the_document(self):
        text = 'mutation {update(id: "A-1") ...F} fragment F on M {x: update(id: "A-2", n: 1) comment(on: 3)}'
        self.assertEqual(self.card(text, "comment.on", "update.id"),
                         ["3 calls in this document", "3. comment.on = 3", '1. update.id = "A-1"',
                          '2. update.id = "A-2"', "1 more value, not shown"])
        many = " ".join(f"a{i}: update(id: {i})" for i in range(40))
        lines = self.card(f"mutation {{{many}}}", "update.id")
        self.assertEqual((lines[0], lines[1], lines[-1], len(lines)),
                         ("40 calls in this document", "1. update.id = 0", "33 more values, not shown", 9))

    def test_card_does_not_write_out_a_variable_that_is_used_many_times(self):
        text = "mutation($a: S) {update(id: [" + "$a " * 4000 + "])}"
        self.assertEqual(self.card(text, "update.id", a="x" * 100_000), ["update.id = (not shown, it is too long)"])
        self.assertIn("(cut, ", *self.card(text, "update.id", a="x"))
        text = "mutation($a: S) {update(id: $a)}"
        self.assertIn("(cut, 100,000 characters", *self.card(text, "update.id", a="x" * 100_000))

    def test_show_names_arguments_of_listed_fields(self):
        def validate(*show):
            request_rules.validate({"body": {"graphql": {"mutation": ["update"]}}, "show": list(show)},
                                   doors.DoorAuth("none"), doors.MAX_BODY)

        validate("update.id", "update.input.title", "update.inputs")
        for show in ([], ["update"], ["drop.id"], ["update."], [".id"], ["update.a b"], ["update.\u00e9"], [1],
                     ["update.id", "update.id"], ["update.input", "update.input.title"], ["update." + "a" * 100],
                     [f"update.a{i}" for i in range(9)]):
            with self.subTest(show=show), self.assertRaisesRegex(request_rules.RuleError, "^show: "):
                validate(*show)

    def test_door_file(self):
        def validate(value, **rules):
            request_rules.validate({**rules, "body": {"graphql": value}}, doors.DoorAuth("none"), doors.MAX_BODY)

        validate({"query": ["issue"]})
        validate({"mutation": ["issueUpdate"]})
        for value in (None, [], {}, {"query": []}, {"query": "issue"}, {"query": ["a", "a"]}, {"query": ["a b"]},
                      {"query": [1]}, {"query": ["é"]}, {"subscription": ["a"]}, {"query": ["a"], "mutation": ["b"]}):
            with self.subTest(value=value), self.assertRaisesRegex(request_rules.RuleError, "body.graphql"):
                validate(value)
        for query in ("any", {"query": {"any": True, "optional": True}}):
            with self.subTest(query=query), self.assertRaisesRegex(request_rules.RuleError, "^query: "):
                validate({"query": ["a"]}, query=query)


class AtTheGate(unittest.TestCase):
    setUp, index, request = (getattr(test_gate.TestGate, name) for name in ("setUp", "index", "request"))

    def graphql_door(self, *bodies):
        doc = {k: v for k, v in self.door.doc.items() if k != "test"}
        rows = [{"id": f"reports-{i}", "methods": ["POST"], "path": {"exact": "/graphql"}, "tier": tier,
                 "rules": {"body": {"graphql": body}}} for i, (tier, body) in enumerate(bodies)]
        return doors.parse({**doc, "rows": rows})

    def test_rows_may_not_share_a_field(self):
        self.graphql_door(("free", {"query": ["issue"]}), ("window", {"mutation": ["issue"]}), ("touch", {"query": ["teams"]}))
        with self.assertRaisesRegex(doors.DoorError, "overlapping"):
            self.graphql_door(("free", {"query": ["issue", "teams"]}), ("window", {"query": ["teams"]}))

    def test_the_document_picks_the_row_and_a_refusal_asks_and_sends_nothing(self):
        self.catalog["reports"] = self.graphql_door(("free", {"query": ["issue"]}), ("window", {"query": ["teams"]}),
                                                    ("touch", {"mutation": ["issueUpdate"]}))
        session = self.mint.handle_request(self.uid, {"op": "issue"})["token"]

        def send(text):
            body = json.dumps({"query": text}).encode()
            status, _, answer = self.request(session, "/reports/graphql", "POST", body=body,
                                             headers={"Content-Type": "application/json"})
            return status, body, answer

        with patch.object(door_wire, "decide", return_value={"verdict": "allow"}) as decide:
            for text, row in (("{issue}", ("reports-0", "free")), ("{teams}", ("reports-1", "window")),
                              ("mutation {issueUpdate}", ("reports-2", "touch"))):
                status, body, _ = send(text)
                self.assertEqual((status, self.up.seen.pop()["body"], decide.call_args.args[0]), (200, body, row))
            decide.reset_mock()
            for text, why in (("{issue teams}", b"send them separately"), ("{issue users}", b"query users is not allowed"),
                              ("{issueUpdate}", b"query issueUpdate"), ("{issue", b"not valid GraphQL"),
                              ("{issue} {issue}", b"more than one operation")):
                with self.subTest(text=text):
                    status, _, answer = send(text)
                    self.assertEqual(status, 403)
                    self.assertIn(why, answer)
            decide.assert_not_called()
        self.assertEqual(self.up.seen, [])
