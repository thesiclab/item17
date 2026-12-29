import json
import sys
import unittest

from common import doors, request_rules
from common.httpmini import HttpError, Request

JSON = {"content-type": "application/json"}


def status(rules, *, query="", body=b"", headers=None, sent=()):
    """200 when a row with these rules lets the request through, else the refusal's status."""
    request_rules.validate(rules, doors.DoorAuth("none"), doors.MAX_BODY)
    headers = (JSON if body else {}) if headers is None else headers
    req = Request("POST", "/reports/x" + (f"?{query}" if query else ""), "HTTP/1.1", [*headers.items(), *sent], body)
    try:
        request_rules.check(rules, req, headers)
    except HttpError as e:
        return e.status
    return 200


def field(value, body):
    return status({"body": {"json": {"fields": {"a": value}}}}, body=body)


class RequestRules(unittest.TestCase):
    def outcomes(self, call, cases):
        for given, want in cases:
            with self.subTest(given=given if len(given) < 200 else given[:40]):
                self.assertEqual(call(given), want)

    def test_empty_rules_allow_no_query_and_no_body(self):
        self.assertEqual(status({}), 200)
        self.assertEqual(status({}, query="a=1"), 403)
        self.assertEqual(status({}, body=b"{}"), 403)

    def test_max_bytes(self):
        self.outcomes(lambda b: status({"body": "any", "max_bytes": 3}, body=b), ((b"abc", 200), (b"abcd", 413)))
        self.outcomes(lambda b: status({"body": "any"}, body=b), ((b"x" * 2**20, 200), (b"x" * (2**20 + 1), 413)))

    def test_no_secrets(self):
        key = "ghp_" + "A1b2C3d4E5" * 4
        rules = {"no_secrets": True, "query": "any", "body": {"json": {"any": True}}}
        self.assertEqual(status(rules, query="q=hello", body=b'{"a": "hello"}'), 200)
        self.assertEqual(status(rules, query="q=" + key.replace("_", "%5F"), body=b"{}"), 403)
        for body in (f'{{"a": [{{"b": "see {key}"}}]}}', f'{{"{key}": 1}}', '{"a": "%s"}' % key.replace("_", "\\u005f"),
                     '{"a": "%s"}' % ("0a1b2c3d" * 6)):
            with self.subTest(body=body):
                self.assertEqual(status(rules, body=body.encode()), 403)

    def test_query_fields(self):
        rules = {"query": {"limit": {"int": [1, 200]}, "q": {"text": 5, "optional": True}}}
        self.outcomes(lambda q: status(rules, query=q), (
            ("limit=20", 200), ("limit=20&q=a%20b", 200), ("limit=201", 403), ("limit=020", 403), ("limit=", 403),
            ("q=a", 403), ("limit=20&other=1", 403), ("Limit=20", 403)))

    def test_query_that_can_be_read_two_ways(self):
        rules = {"query": {"q": {"any": True}}}
        self.outcomes(lambda q: status(rules, query=q), (
            ("q=a%3Bb%2Bc", 200), ("q=a&q=b", 400), ("q=a&%71=b", 400), ("q=%4", 400), ("q=%zz", 400), ("q=a;b", 400),
            ("q=a+b", 400), ("q=%00", 400), ("q=%0a", 400), ("q=%ff", 400), ("q", 400), ("q=a&", 400)))

    def test_any_query_is_not_read(self):
        self.assertEqual(status({"query": "any"}, query="a=1&a=2;%"), 200)

    def test_headers(self):
        rules = {"headers": {"x-version": {"match": "[0-9]{1,2}"}, "accept": {"in": ["text/csv"], "optional": True}}}
        self.outcomes(lambda h: status(rules, headers=h), (
            ({"x-version": "2"}, 200), ({"x-version": "2", "accept": "text/csv"}, 200), ({}, 403),
            ({"x-version": "abc"}, 403), ({"x-version": "2", "accept": "*/*"}, 403)))

    def test_any_body_checks_only_the_size(self):
        self.assertEqual(status({"body": "any"}, body=b"\xff{", headers={}), 200)

    def test_value_in_compares_the_type_too(self):
        self.outcomes(lambda b: field({"in": ["on", False, 3]}, b), (
            (b'{"a": "on"}', 200), (b'{"a": false}', 200), (b'{"a": 3}', 200), (b'{"a": 0}', 403), (b'{"a": 3.0}', 403),
            (b'{"a": "3"}', 403), (b'{"a": null}', 403), ('{"a": "\u043en"}'.encode(), 403)))

    def test_value_in_keeps_one_true_and_1_0_apart(self):
        for choice, allowed in ((1, b"1"), (True, b"true"), ("1", b'"1"'), (0, b"0"), (False, b"false")):
            for sent in (b"1", b"1.0", b"true", b'"1"', b"0", b"0.0", b"false", b"[1]", b'{"1": 1}', b"null"):
                with self.subTest(choice=choice, sent=sent):
                    self.assertEqual(field({"in": [choice]}, b'{"a": %s}' % sent), 200 if sent == allowed else 403)

    def test_value_match_covers_the_whole_text(self):
        self.outcomes(lambda b: field({"match": "[A-Z]{2}-[0-9]{1,3}"}, b), (
            (b'{"a": "AB-12"}', 200), (b'{"a": "AB-12\\n"}', 403), (b'{"a": "xAB-12"}', 403), (b'{"a": 12}', 403)))

    def test_value_text(self):
        self.outcomes(lambda b: field({"text": 3}, b), (
            (b'{"a": "abc"}', 200), (b'{"a": ""}', 403), (b'{"a": "abcd"}', 403), (b'{"a": 1}', 403)))

    def test_value_int(self):
        self.outcomes(lambda b: field({"int": [0, 5]}, b), (
            (b'{"a": 5}', 200), (b'{"a": 6}', 403), (b'{"a": -1}', 403), (b'{"a": true}', 403), (b'{"a": 1.0}', 403),
            (b'{"a": "1"}', 403)))

    def test_value_list(self):
        self.outcomes(lambda b: field({"list": {"int": [1, 9]}, "size": [1, 2]}, b), (
            (b'{"a": [1, 2]}', 200), (b'{"a": []}', 403), (b'{"a": [1, 2, 3]}', 403), (b'{"a": [1, "2"]}', 403),
            (b'{"a": 1}', 403)))

    def test_value_fields(self):
        inner = {"fields": {"id": {"int": [1, 9]}, "note": {"text": 9, "optional": True}}}
        self.outcomes(lambda b: field(inner, b), (
            (b'{"a": {"id": 1}}', 200), (b'{"a": {"note": "x"}}', 403), (b'{"a": {"id": 1, "x": 1}}', 403),
            (b'{"a": {"id": 0}}', 403), (b'{"a": []}', 403), (b'{}', 403), (b'[]', 403)))

    def test_more_allows_other_fields_but_no_second_spelling(self):
        self.outcomes(lambda b: status({"body": {"json": {"fields": {"id": {"int": [1, 9]}}, "more": True}}}, body=b), (
            (b'{"id": 1, "x": [2]}', 200), (b'{"id": 1, "ID": 99}', 403), (b'{"id": 99}', 403)))

    def test_every_list_item_needs_its_required_fields(self):
        item = {"fields": {"id": {"int": [1, 9]}, "kind": {"in": ["a"]}, "note": {"text": 9, "optional": True}}}
        self.outcomes(lambda b: status({"body": {"json": {"list": item, "size": [1, 3]}}}, body=b), (
            (b'[{"id": 1, "kind": "a"}, {"kind": "a", "note": "x", "id": 2}]', 200),
            (b'[{"id": 1, "kind": "a"}, {"id": 2}]', 403), (b'[{"id": 1, "kind": "a"}, {}]', 403),
            (b'[{"id": 1, "kind": "a"}, {"id": 2, "kind": "a", "note": ""}]', 403)))

    def test_work_per_list_item_does_not_grow_with_the_rule(self):
        def lines(value, item, count):
            """How many lines of Python a check of this many items runs."""
            rules = {"body": {"json": {"list": value, "size": [0, 100]}}}
            req = Request("POST", "/x", "HTTP/1.1", [], json.dumps([item] * count).encode())
            ran = 0

            def trace(frame, event, arg):
                nonlocal ran
                ran += event == "line"
                return trace

            before = sys.gettrace()
            sys.settrace(trace)
            try:
                request_rules.check(rules, req, JSON)
            finally:
                sys.settrace(before)
            return ran

        def fields(n):
            return {f"f{i}": {"any": True, "optional": True} for i in range(n)}

        for name, value, item in (("in", lambda n: {"in": list(range(-n, 1))}, 0),
                                  ("fields", lambda n: {"fields": fields(n)}, {}),
                                  ("more", lambda n: {"fields": fields(n), "more": True}, {"other": 1})):
            with self.subTest(value=name):
                small, large = (lines(value(n), item, 60) - lines(value(n), item, 10) for n in (2, 200))
                self.assertEqual(small, large)

    def test_json_that_can_be_read_two_ways(self):
        self.outcomes(lambda b: status({"body": {"json": {"any": True}}}, body=b), (
            ('{"a": "\u00e9\\ud83d\\ude00", "b": [18446744073709551615, -9223372036854775808, 1e300]}'.encode(), 200),
            (b"[" * 64 + b"]" * 64, 200), (b"[" * 65 + b"]" * 65, 400), (b"[" * 200000, 400),
            (b'{"a": 1, "a": 2}', 400), (b'{"a": 1, "\\u0061": 2}', 400), (b'[{"a": {"b": 1, "b": 1}}]', 400),
            (b'"\xe9"', 400), (b"\xef\xbb\xbf{}", 400), ("{}".encode("utf-16"), 400), (b'"\\ud83d"', 400),
            (b'{"\\ude00": 1}', 400), (b"{} {}", 400), (b"NaN", 400), (b"[-Infinity]", 400), (b"1e999", 400),
            (b"18446744073709551616", 400), (b"9" * 5000, 400), (b"{'a': 1}", 400)))
        self.assertEqual(status({"body": {"json": {"any": True}}}, headers=JSON), 400)

    def test_json_content_type_and_encoding(self):
        def sent(kind):
            return status({"body": {"json": {"any": True}}}, body=b"{}", headers={"content-type": kind} if kind else {})

        self.outcomes(sent, (
            ("application/json", 200), ("Application/JSON; charset=UTF-8", 200), ("", 403), ("text/plain", 403),
            ("application/json; charset=utf-16", 403), ("application/json, text/plain", 403)))
        self.assertEqual(status({"body": {"json": {"any": True}}}, body=b"{}", sent=[("content-encoding", "gzip")]), 403)

    def test_mcp_allows_only_listed_tools_with_their_arguments(self):
        rules = {"body": {"mcp": {"tools": ["search", "create"],
                                  "arguments": {"create": {"fields": {"n": {"int": [1, 9]}}}}}}}

        def call(params, **more):
            return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params, **more}).encode()

        self.outcomes(lambda b: status(rules, body=b), (
            (call({"name": "search"}), 200), (call({"name": "search", "arguments": {"any": ["thing"]}}), 200),
            (call({"name": "create", "arguments": {"n": 5}, "_meta": {"progressToken": 1}}, id="a"), 200),
            (call({"name": "create", "arguments": {"n": 10}}), 403), (call({"name": "create"}), 403),
            (call({"name": "create", "arguments": {"n": 5, "x": 1}}), 403), (call({"name": "delete"}), 403),
            (call({"name": "Search"}), 403), (call({"name": ["search"]}), 403), (call({}), 403), (call(None), 403),
            (call({"name": "search", "tool": "delete"}), 403), (call({"name": "search"}, method="tools/list"), 403),
            (call({"name": "search"}, method="search"), 403), (call({"name": "search"}, method="resources/read"), 403)))

    def test_mcp_answers_need_the_opt_in(self):
        def result(more, method="tools/call", name="send", **body):
            params = {"name": name, "arguments": {}, **more}
            message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
            return status({"body": {"mcp": {"tools": ["send"], **body}}}, body=json.dumps(message).encode())

        both = {"inputResponses": {"q": {"action": "accept"}}, "requestState": "sealed"}
        for more in (both, {"inputResponses": {}}, {"requestState": "sealed"}):
            with self.subTest(more=more):
                self.assertEqual(result(more), 403)
                self.assertEqual(result(more, answers=True), 200)
                self.assertEqual(result(more, name="drop", answers=True), 403)
        for more in ({"inputResponses": []}, {"inputResponses": None}, {"requestState": 1}, {"requestState": {}},
                     {"InputResponses": {}}, {"answers": {}}):
            with self.subTest(more=more):
                self.assertEqual(result(more, answers=True), 403)

    def test_mcp_handshake(self):
        def result(method, body, **more):
            message = {"jsonrpc": "2.0", "method": method, **more}
            return status({"body": {"mcp": body}}, body=json.dumps(message).encode())

        for method in ("initialize", "notifications/initialized", "ping", "tools/list", "server/discover"):
            with self.subTest(method=method):
                self.assertEqual(result(method, {"handshake": True}), 200)
                self.assertEqual(result(method, {"handshake": True}, id=1, params={"a": 1}), 200)
                self.assertEqual(result(method, {"handshake": True}, params=[]), 403)
                self.assertEqual(result(method, {"tools": [method]}), 403)
        for method in ("resources/list", "tools/call", "Initialize"):
            with self.subTest(method=method):
                self.assertEqual(result(method, {"handshake": True}, params={"name": "ping"}), 403)

    def test_rpc_allows_only_listed_methods_with_their_params(self):
        rules = {"body": {"rpc": {"methods": ["get", "create", "tools/call"],
                                  "params": {"create": {"fields": {"n": {"int": [1, 9]}}}}}}}
        message = {"jsonrpc": "2.0", "id": 1, "method": "get"}
        self.outcomes(lambda m: status(rules, body=json.dumps(m).encode()), (
            (message, 200), ({**message, "params": [1]}, 200),
            ({**message, "method": "create", "params": {"n": 1}}, 200),
            ({**message, "method": "tools/call"}, 200), ({**message, "method": "create", "params": {"n": 0}}, 403),
            ({**message, "method": "create"}, 403), ({**message, "method": "delete"}, 403)))
        for kind, want in (("application/json-rpc", 200), ("application/json-rpc; charset=utf-8", 200),
                           ("text/plain", 403)):
            with self.subTest(kind=kind):
                self.assertEqual(status(rules, body=json.dumps(message).encode(), headers={"content-type": kind}), want)
        self.assertEqual(status({"body": {"json": {"any": True}}}, body=b"{}",
                                headers={"content-type": "application/json-rpc"}), 403)

    def test_a_call_is_one_plain_json_rpc_message(self):
        message = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        for rules in ({"body": {"mcp": {"handshake": True}}}, {"body": {"rpc": {"methods": ["ping"]}}}):
            self.outcomes(lambda m: status(rules, body=json.dumps(m).encode()), (
                (message, 200), ({**message, "id": "x" * 128}, 200), ([message], 403), ([], 403), ("ping", 403),
                ({**message, "id": "x" * 129}, 403), ({**message, "id": True}, 403), ({**message, "id": None}, 403),
                ({**message, "id": 1.5}, 403), ({**message, "id": {}}, 403), ({**message, "jsonrpc": "1.0"}, 403),
                ({"method": "ping"}, 403), ({"jsonrpc": "2.0", "id": 1, "result": {}}, 403),
                ({**message, "Method": "x"}, 403)))
            self.assertEqual(status(rules, body=b'{"jsonrpc":"2.0","method":"x","method":"ping"}'), 400)

    def test_mcp_headers_are_plain_and_agree_with_the_body(self):
        rules = {"body": {"mcp": {"handshake": True, "tools": ["search"]}}}
        tool = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}'
        ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        for body, headers, want in (
            (tool, {"mcp-session-id": "x" * 128, "mcp-protocol-version": "2025-06-18"}, 200),
            (tool, {"mcp-method": "tools/call", "mcp-name": "search"}, 200), (ping, {"mcp-method": "ping"}, 200),
            (tool, {"mcp-session-id": "x" * 129}, 403), (tool, {"mcp-session-id": "a b"}, 403),
            (tool, {"mcp-protocol-version": ""}, 403), (tool, {"mcp-method": "ping"}, 403),
            (tool, {"mcp-name": "other"}, 403), (ping, {"mcp-name": "search"}, 403),
        ):
            with self.subTest(headers=headers):
                self.assertEqual(status(rules, body=body, headers=JSON | headers), want)

    def card(self, value, *, query="", show=("a", "b")):
        rules = {"query": "any", "body": {"json": {"any": True}}, "show": list(show)}
        request_rules.validate(rules, doors.DoorAuth("none"), doors.MAX_BODY)
        req = Request("POST", "/x" + (f"?{query}" if query else ""), "HTTP/1.1", [], json.dumps(value).encode())
        lines = request_rules.card(rules, request_rules.check(rules, req, JSON)[1], query)
        for line in lines:
            self.assertTrue(line.isascii() and line.isprintable() and len(line) <= 300, line)
        return lines

    def test_card_shows_the_named_fields_and_states_what_is_left_out(self):
        self.assertEqual(self.card({"a": "Week 3", "b": [1, {"c": True}]}), ['a = "Week 3"', 'b = [1, {"c": true}]'])
        self.assertEqual(self.card({"b": 1.5, "c": 2}), ["b = 1.5", "1 more field, not shown"])
        self.assertEqual(self.card({"c": 1, "d": 2}, query="x=1"),
                         ["2 more fields, not shown", "The URL has a query, not shown"])
        self.assertEqual(self.card(["a"]), ["The arguments have no field names and are not shown"])
        line, = self.card({"a": "x" * 2310})
        self.assertTrue(line.startswith('a = "xxx') and line.endswith('x..." (cut, 2,310 characters in all)'), line)
        self.assertEqual(len(line), 300)
        self.assertEqual(len(self.card({n: "x" * 999 for n in "abcdefghij"}, query="x=1", show="abcdefgh")), 10)

    def test_card_shows_the_path_of_a_request(self):
        def line(path, query=""):
            shown, = request_rules.card(None, None, query, path=path)
            self.assertTrue(shown.isascii() and shown.isprintable() and len(shown) <= 300, shown)
            return shown

        # Longer than 40 characters in all, but no segment is.
        long_id = "/api/v1/items/item-0001-part-0002-copy-0003/files/7"
        for path in ("/", "/a//b", "/it's(1)", long_id):
            with self.subTest(path=path):
                self.assertEqual(line(path), f'Path of this request: "{path}"')
        self.assertEqual(line("/a", "token=x"), 'Path of this request: "/a", with a query, not shown')
        for key, what in (("ghp_" + "A1b2C3d4E5" * 4, "a GitHub token"),
                          ("0a1b2c3d" * 6, "a long string of letters and digits")):
            with self.subTest(what=what):
                self.assertEqual(line(f"/x/{key}/y"), f'Path of this request: "/x/[not shown, it looks like {what}]/y"')
        for query, end in (("", ""), ("a=1", ", with a query, not shown")):
            shown = line("/" + "ab/" * 341, query)
            self.assertTrue(shown.endswith(f'..." (cut, 1,024 characters in all){end}'), shown)
            self.assertEqual(len(shown), 300)
        rules = {"body": {"json": {"any": True}}, "show": list("abcdefgh")}
        lines = request_rules.card(rules, {n: 1 for n in "abcdefghij"}, "a=1", path="/x")
        self.assertEqual((len(lines), lines[1], lines[-1]), (10, "a = 1", "2 more fields, not shown"))

    def test_card_value_cannot_look_like_the_cards_own_words(self):
        for text in ('ok"\n1 more field, not shown', 'x" (cut, 9 characters in all)', "\u202egnihton", "a\u2028b\x7f\x00",
                     "\u201cquoted\u201d", "\u0430dmin", "\\"):
            with self.subTest(text=text):
                line, = self.card({"a": text})
                self.assertTrue(line.startswith('a = "'))
                # The first quotation mark that is not escaped ends the line, and what is inside is the whole text.
                self.assertEqual(json.JSONDecoder().raw_decode(line, 4), (text, len(line)))

    def test_card_never_shows_a_value_that_looks_like_a_key(self):
        key = "ghp_" + "A1b2C3d4E5" * 4
        for value in (key, f"see {key} here", ["x", {"y": key}], {key: 1}, "x" * 900 + " " + key):
            with self.subTest(value=value):
                line, = self.card({"a": value})
                self.assertEqual(line, "a = (not shown, it looks like a GitHub token)")

    def test_refusal_names_the_field_but_not_a_name_that_could_be_a_secret(self):
        rules = {"body": {"json": {"fields": {}}}}
        for name, shown in (("note", True), ("ghp_" + "A1b2C3d4E5" * 3, False), ("two words", False)):
            with self.subTest(name=name), self.assertRaises(HttpError) as caught:
                request_rules.check(rules, Request("POST", "/x", "HTTP/1.1", [], f'{{"{name}": 1}}'.encode()), JSON)
            self.assertEqual(name in caught.exception.msg, shown)
