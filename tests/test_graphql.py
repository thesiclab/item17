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
