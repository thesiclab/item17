import copy
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from cli import door as door_cli
from common import config, doors, paths, tokens


def definition():
    return {
        "v": 2, "door": "reports", "service": "Reports API", "account": "reader",
        "upstream": "https://reports.example.invalid:8443",
        "auth": {"type": "bearer", "credential": "reports-reader"},
        "users": ["session", "jobs"],
        "rows": [
            {"id": "reports-read", "methods": ["GET"], "path": {"prefix": "/Reports"}, "tier": "free"},
            {"id": "reports-write", "methods": ["POST"], "path": {"exact": "/Reports"},
             "tier": "window", "users": ["job:report-writer"]},
        ],
        "test": {"method": "GET", "path": "/Reports?week=1", "expect": 200},
    }


def with_paths(*paths):
    doc = definition()
    del doc["test"]
    doc["rows"] = [{"id": f"reports-{i}", "methods": ["GET"], "path": path, "tier": "free"}
                   for i, path in enumerate(paths)]
    return doors.parse(doc)


def with_rules(rules, **changes):
    doc = dict(definition(), **changes)
    doc["rows"][1]["rules"] = rules
    return doors.parse(doc)


class DoorV2(unittest.TestCase):
    def test_segment_match_and_principal_narrowing(self):
        door = doors.loads(json.dumps(definition()).encode())
        read, write = door.rows
        self.assertTrue(read.matches("GET", "/Reports"))
        self.assertTrue(read.matches("GET", "/Reports/2026"))
        for path in ("/Reports-other", "/reports", "/New/Reports"):
            self.assertFalse(read.matches("GET", path))
        self.assertFalse(write.matches("POST", "/Reports/2026"))
        self.assertEqual(door.allowed_rows(None), (read,))
        self.assertEqual(door.allowed_rows("read-only"), (read,))
        self.assertEqual(door.allowed_rows("report-writer", [write.id]), (write,))
        for selected in (["reports-missing"], [write.id]):
            with self.assertRaises(doors.DoorError):
                door.allowed_rows("read-only", selected)

    def test_pattern_star_is_exactly_one_segment(self):
        row = with_paths({"pattern": "/api/sites/*/stats"}).rows[0]
        self.assertEqual(row.path, "/api/sites/*/stats")
        self.assertTrue(row.matches("GET", "/api/sites/7/stats"))
        self.assertFalse(row.matches("POST", "/api/sites/7/stats"))
        for path in ("/api/sites/stats", "/api/sites//stats", "/api/sites/7/8/stats", "/api/sites/7/stats/",
                     "/api/sites/7/stats/x", "/api/sites/7", "/x/api/sites/7/stats"):
            with self.subTest(path=path):
                self.assertFalse(row.matches("GET", path))
        for pattern in ("/api/sites", "/api/*x/stats", "/api/**", "*", "/api//*", "/api/../*", "/api/*?x=1", 7, None):
            with self.subTest(pattern=pattern), self.assertRaises(doors.DoorError):
                with_paths({"pattern": pattern})

    def test_rows_that_share_a_path_are_refused(self):
        star = {"pattern": "/a/*/c"}
        for other, shared in (
            ({"exact": "/a/b/c"}, True), ({"exact": "/a/b"}, False), ({"exact": "/a/b/d"}, False),
            ({"prefix": "/"}, True), ({"prefix": "/a/b"}, True), ({"prefix": "/a/b/c"}, True),
            ({"prefix": "/a/b/c/d"}, False), ({"prefix": "/b"}, False),
            ({"pattern": "/a/b/*"}, True), ({"pattern": "/*/b/c"}, True), ({"pattern": "/a/*/d"}, False),
            ({"pattern": "/a/*"}, False),
        ):
            for paths in ((star, other), (other, star)):
                with self.subTest(paths=paths):
                    if shared:
                        with self.assertRaisesRegex(doors.DoorError, "overlapping"):
                            with_paths(*paths)
                    else:
                        with_paths(*paths)

    def test_only_a_pattern_changes_the_version(self):
        self.assertEqual(tokens.door_version(doors.parse(definition())),
                         "464aecd97cd6c46fbd39051e69ee0f0d2238a3ba7ea9db6bf3f469428383298a")
        versions = {tokens.door_version(with_paths(path)) for path in (
            {"pattern": "/a/*"}, {"pattern": "/b/*"}, {"exact": "/a"}, {"prefix": "/a"})}
        self.assertEqual(len(versions), 4)

    def test_rules_change_the_version(self):
        versions = {tokens.door_version(door) for door in (
            doors.parse(definition()), with_rules({}), with_rules({"query": "any"}),
            with_rules({"query": {"a": {"in": ["1"]}}}), with_rules({"query": {"a": {"in": ["2"]}}}))}
        self.assertEqual(len(versions), 5)

    def test_show_names_fields_of_a_body_the_gate_reads(self):
        fields = {"fields": {"title": {"text": 9}, "note": {"text": 9, "optional": True}}}
        rpc = {"rpc": {"methods": ["get", "make"], "params": {"get": {"fields": {}}, "make": fields}}}
        for body in ({"json": fields}, rpc, {"mcp": {"tools": ["make"], "arguments": {"make": fields}}}):
            with self.subTest(body=body):
                with_rules({"body": body, "show": ["title", "note"]})
                for show in (["other"], [], "title", None, ["title", "title"], [1], ["a b"], ["\u00e9"]):
                    with self.subTest(show=show), self.assertRaisesRegex(doors.DoorError, "show"):
                        with_rules({"body": body, "show": show})
        anything = {"json": {"any": True}}
        with_rules({"body": anything, "show": [f"f{i}" for i in range(8)]})
        for rules in ({}, {"body": "any"}, {"body": {"graphql": {"query": ["a"]}}}, {"body": {"json": {"text": 9}}}):
            with self.subTest(rules=rules), self.assertRaisesRegex(doors.DoorError, "show"):
                with_rules({**rules, "show": ["a"]})
        with self.assertRaisesRegex(doors.DoorError, "show"):
            with_rules({"body": anything, "show": [f"f{i}" for i in range(9)]})

    def test_malformed_rules_are_refused(self):
        def field(value):
            return {"body": {"json": {"fields": {"a": value}}}}

        for rules in (
            None, [], {"other": 1}, {"body": None}, {"body": {}}, {"body": {"form": {}}}, {"body": {"json": {}}},
            {"body": {"json": {"any": True}, "mcp": {}}}, {"body": {"json": {"any": True, "optional": True}}},
            {"max_bytes": 0}, {"max_bytes": True}, {"max_bytes": 8 * 1024 * 1024 + 1},
            {"body": "any", "max_bytes": doors.MAX_BODY + 1}, {"no_secrets": False}, {"no_secrets": True, "body": "any"},
            {"query": None}, {"query": {"a": {"in": [1]}}}, {"query": {"a": {"fields": {}}}},
            {"query": {"a": {"list": {"text": 1}, "size": [0, 1]}}},
            field({}), field({"text": 1, "int": [1, 2]}), field({"text": 1, "size": [0, 1]}), field({"text": 0}),
            field({"text": 1, "optional": False}), field({"any": False}), field({"in": []}), field({"in": [1.5]}),
            field({"int": [2, 1]}), field({"int": [1]}), field({"int": [False, True]}),
            field({"list": {"text": 1}}), field({"list": {"text": 1}, "size": [-1, 1]}),
            field({"list": {"text": 1, "optional": True}, "size": [0, 1]}), field({"fields": {}, "more": 1}),
            *({"body": {"mcp": body}} for body in (
                None, {}, {"tools": []}, {"tools": "a"}, {"tools": ["a", "a"]}, {"tools": [1]}, {"tools": [["a"]]},
                {"handshake": False}, {"answers": True}, {"tools": ["a"], "answers": False},
                {"handshake": True, "answers": True},
                {"methods": ["a"]}, {"arguments": {}}, {"tools": ["a"], "arguments": []},
                {"tools": ["a"], "arguments": {"b": {"any": True}}}, {"tools": ["a"], "arguments": {"a": {}}},
                {"tools": ["a"], "arguments": {"a": {"any": True, "optional": True}}})),
            *({"body": {"rpc": body}} for body in (
                {}, {"methods": []}, {"tools": ["a"]}, {"methods": ["a"], "handshake": True},
                {"methods": ["a"], "params": {"b": {"any": True}}}, {"methods": ["a"], "answers": True})),
        ):
            with self.subTest(rules=rules), self.assertRaisesRegex(doors.DoorError, "reports-write.rules"):
                with_rules(rules)

    def test_rows_share_a_path_only_when_no_request_fits_both(self):
        def mcp(*tools, **more):
            return {"body": {"mcp": {**({"tools": list(tools)} if tools else {}), **more}}}

        def rpc(*methods):
            return {"body": {"rpc": {"methods": list(methods)}}}

        def shared(first, second, users=(["session"], ["session"])):
            doc = definition()
            del doc["test"]
            doc["users"] = ["session", "jobs", "workloads"]
            doc["rows"] = [{"id": f"reports-{i}", "methods": ["POST"], "path": {"exact": "/mcp"}, "tier": tier,
                            "users": who, **({} if rules is None else {"rules": rules})}
                           for i, (rules, tier, who) in enumerate(zip((first, second), ("free", "window"), users))]
            return doors.parse(doc)

        for first, second in ((mcp("a", handshake=True), mcp("b")), (mcp(handshake=True), mcp("a", "tools/list")),
                              (rpc("a"), rpc("b", "c"))):
            with self.subTest(first=first, second=second):
                self.assertEqual([row.tier for row in shared(first, second).rows], ["free", "window"])
        anything = {"body": {"json": {"any": True}}}
        for first, second in ((mcp("a", "b"), mcp("b")), (mcp("a", handshake=True), mcp("b", handshake=True)),
                              (rpc("a"), rpc("a")), (mcp("a"), rpc("b")), (mcp("a"), anything), (anything, anything),
                              (mcp("a"), {"body": "any"}), (mcp("a"), {}), (mcp("a"), None), (None, None)):
            for rows in ((first, second), (second, first)):
                with self.subTest(rows=rows), self.assertRaisesRegex(doors.DoorError, "overlapping"):
                    shared(*rows)
        for users in ((["session"], ["jobs"]), (["session"], ["job:one"]), (["job:one"], ["job:two"]),
                      (["jobs"], ["workloads"])):
            with self.subTest(users=users):
                self.assertEqual(len(shared(None, None, users).rows), 2)
        for users in ((["jobs"], ["job:one"]), (["job:one"], ["jobs"]), (["session", "job:one"], ["job:one"])):
            with self.subTest(users=users), self.assertRaisesRegex(doors.DoorError, "overlapping"):
                shared(None, None, users)

    def tiered(self, *rows, users=("session", "jobs", "workloads"), **changes):
        doc = {**definition(), "users": list(users), **changes}
        if "test" not in changes:
            del doc["test"]
        doc["rows"] = [{"id": f"reports-{i}", "methods": ["GET"], "path": path, "tier": tier, **more}
                       for i, (path, tier, more) in enumerate(rows)]
        return doors.parse(doc)

    def test_a_stricter_row_decides_what_it_shares_with_a_looser_one(self):
        rows = [({"prefix": "/"}, "free", {}),
                ({"prefix": "/", "contains": ["Secret", "/keys", "a/export"]}, "window", {}),
                ({"exact": "/members/"}, "window", {}), ({"pattern": "/sites/*/owner"}, "touch", {})]
        for order in (rows, rows[::-1]):
            door = self.tiered(*order)
            for path, tier in (
                ("/", "free"), ("/members", "free"), ("/members/7", "free"), ("/monkeys", "free"),
                ("/a/b/export", "free"),
                ("/members/", "window"), ("/secret", "window"), ("/x/mySECRETs/y", "window"), ("/keys", "window"),
                ("/x/Keysets", "window"), ("/data/export", "window"), ("/sites/7/owner", "touch"),
                ("/sites/secret/owner", "touch"), ("/sites/secret", "window"),
            ):
                with self.subTest(path=path, first=order[0][1]):
                    self.assertEqual([row.tier for row in door.rows_for("GET", path)], [tier])
        self.assertEqual(door.rows_for("POST", "/secret"), [])

    def test_a_stricter_row_must_hold_for_every_caller_of_the_looser_one(self):
        free, words = {"prefix": "/"}, {"prefix": "/", "contains": ["secret"]}
        for loose, strict, accepted in (
            (["session"], ["session"], True), (["session"], ["session", "jobs"], True), (["job:one"], ["jobs"], True),
            (["session", "jobs"], ["session"], False), (["jobs"], ["job:one"], False),
            (["session", "workloads"], ["session", "jobs"], False),
        ):
            rows = [(free, "free", {"users": loose}), (words, "window", {"users": strict})]
            for order in (rows, rows[::-1]):
                with self.subTest(loose=loose, strict=strict):
                    if accepted:
                        self.tiered(*order)
                    else:
                        with self.assertRaisesRegex(doors.DoorError, "overlapping"):
                            self.tiered(*order)
        mcp = {"rules": {"body": {"mcp": {"tools": ["a"]}}}}
        part = {"prefix": "/a"}
        for rows in ([(free, "window", {}), (words, "window", {})], [(free, "free", {}), (words, "window", mcp)],
                     [(free, "free", mcp), (words, "window", {})],
                     # The looser row would never apply.
                     [(part, "free", {}), (part, "window", {})], [(part, "free", {}), (free, "window", {})],
                     [({"exact": "/a"}, "free", {}), (free, "window", {})],
                     [({"prefix": "/secret"}, "free", {}), (words, "window", {})]):
            with self.subTest(rows=rows), self.assertRaisesRegex(doors.DoorError, "overlapping"):
                self.tiered(*rows)

    def test_contains_is_only_for_a_stricter_prefix_row(self):
        words = {"prefix": "/", "contains": ["secret"]}
        self.assertEqual(self.tiered((words, "touch", {})).rows[0].contains, ("secret",))
        with self.assertRaisesRegex(doors.DoorError, "only for a window or touch row"):
            self.tiered((words, "free", {}))
        for path in ({"contains": ["a"]}, {"exact": "/a", "contains": ["a"]}, {"pattern": "/*", "contains": ["a"]},
                     *({"prefix": "/", "contains": value} for value in (
                         [], "a", None, [""], [1], ["a", "a"], ["a b"], ["a%"], ["\u00e9"], ["x" * 65],
                         [f"w{i}" for i in range(51)]))):
            with self.subTest(path=path), self.assertRaisesRegex(doors.DoorError, "path"):
                self.tiered((path, "window", {}))

    def test_contains_changes_the_version_and_a_test_cannot_need_approval(self):
        def door(*words, **changes):
            return self.tiered(({"prefix": "/"}, "free", {}),
                               ({"prefix": "/x", **({"contains": list(words)} if words else {})}, "window", {}),
                               **changes)

        self.assertEqual(len({tokens.door_version(d) for d in (door(), door("a"), door("b"), door("a", "b"))}), 4)
        self.assertEqual(tokens.door_version(door("a", "b")), tokens.door_version(door("b", "a")))
        door("secret", test={"method": "GET", "path": "/x/ok?q=secret", "expect": 200})
        with self.assertRaisesRegex(doors.DoorError, "no stricter one"):
            door("secret", test={"method": "GET", "path": "/x/secret", "expect": 200})

    def test_match_takes_only_the_small_pattern_language(self):
        def match(pattern):
            return with_rules({"query": {"a": {"match": pattern}}})

        for pattern in ("[A-Z]{2,10}-[0-9]{1,7}", "[^<>]{1,3000}", r"[0-9]{9,11}\.[0-9]{6}", "[!-~]{1,1024}", "a"):
            with self.subTest(pattern=pattern):
                match(pattern)
        for pattern in ("", 7, "a+", "a*", "a?", ".", "(a)", "a|b", "^a", "a$", r"\d", r"[\w]", "[a", "[]", "[z-a]", "a{2,1}",
                        "a{1,}", "a{1}{2}", "a{1,2}b{1,2}c{1,2}", "a{4097}"):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(doors.DoorError, "match"):
                match(pattern)

    def test_match_patterns_have_a_bounded_cost(self):
        def match(pattern):
            return with_rules({"query": {"a": {"match": pattern}}})

        for pattern in ("[a-z0-9.]{1,64}@[a-z0-9.]{1,255}", "[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", "[!-~]{0,4096}"):
            with self.subTest(pattern=pattern):
                match(pattern)
        for pattern in ("[a-z]{1,1365}[a-z]{1,1365}[a-z]{1365}[0-9]", "[a-z]{1,1000}[a-z]{1,1000}[0-9]",
                        "[a-z]{1,2000}[a-z]{2000}[0-9]"):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(doors.DoorError, "too many steps"):
                match(pattern)

    def test_rules_cannot_list_the_credential_parameter(self):
        key = {"type": "query", "param": "api_key", "credential": "reader"}
        with self.assertRaisesRegex(doors.DoorError, "query.api_key"):
            with_rules({"query": {"api_key": {"text": 10, "optional": True}}}, auth=key)
        with_rules({"query": {"page": {"text": 10}}}, auth=key)

    def test_rules_cannot_list_a_header_that_is_not_the_callers(self):
        def listed(name, **changes):
            return with_rules({"headers": {name: {"text": 10}}}, **changes)

        listed("x-version")
        with patch.object(paths, "PREFIX", "example"), self.assertRaisesRegex(doors.DoorError, "x-example-other"):
            listed("x-example-other")
        listed("authorization", auth={"type": "none"})
        key = {"type": "header", "header": "X-Api-Key", "credential": "reader"}
        for name, changes in (("X-Version", {}), ("host", {}), ("content-length", {}), ("transfer-encoding", {}),
                              ("connection", {}), ("x-item17-approval", {}), ("authorization", {}),
                              ("authorization", {"auth": key}), ("x-api-key", {"auth": key})):
            with self.subTest(name=name), self.assertRaisesRegex(doors.DoorError, "headers"):
                listed(name, **changes)

    def test_add_plan_shows_rules_address_and_plain_http(self):
        def plan(door):
            with redirect_stdout(StringIO()) as out:
                door_cli.Pipeline(door_cli.Host(config.site(), "/nonexistent"), "/records").plan(door, False)
            return out.getvalue()

        self.assertEqual(plan(doors.parse(definition())).count("content not checked"), 1)
        checked = plan(with_rules({"query": "any"}))
        self.assertNotIn("content not checked", checked)
        self.assertIn('{"query": "any"}', checked)
        question = "may answer questions of the service"
        self.assertIn(question, plan(with_rules({"body": {"mcp": {"tools": ["a"], "answers": True}}})))
        self.assertNotIn(question, plan(with_rules({"body": {"mcp": {"tools": ["a"]}}})))
        words = plan(self.tiered(({"prefix": "/"}, "free", {}),
                                 ({"prefix": "/", "contains": ["secret", "/keys"]}, "window", {})))
        self.assertIn("only paths with one of: secret, /keys", words)
        self.assertIn("goes before reports-0: a request that fits both needs window", words)
        usual = plan(doors.parse(definition()))
        self.assertNotIn("Address:", usual)
        self.assertNotIn("unencrypted", usual)
        self.assertIn("connect to 192.0.2.20,", plan(doors.parse(dict(definition(), address="192.0.2.20"))))
        self.assertIn("unencrypted", plan(doors.parse(dict(definition(), upstream="http://10.20.0.5:3000"))))

    def test_credential_shapes(self):
        for auth, expected in (
            ({"type": "none"}, doors.DoorAuth("none")),
            ({"type": "bearer", "credential": "reader"}, doors.DoorAuth("bearer", "reader", "Authorization", "Bearer ")),
            ({"type": "header", "header": "X-Api-Key", "credential": "reader"},
             doors.DoorAuth("header", "reader", "X-Api-Key")),
            ({"type": "query", "param": "api_key", "credential": "reader"},
             doors.DoorAuth("query", "reader", param="api_key")),
        ):
            with self.subTest(auth=auth):
                self.assertEqual(doors.parse(dict(definition(), auth=auth)).auth, expected)
        self.assertEqual(doors.parse(dict(definition(), upstream="unix:/run/example/local.sock")).upstream,
                         "unix:/run/example/local.sock")

    def test_strict_top_level_and_origin(self):
        for delta in (
            {"v": 1}, {"v": 2.0}, {"money": True}, {"service": "\n"}, {"door": "/reports"},
            {"users": ["job:UPPER"]}, {"users": ["session", "session"]}, {"users": [[]]},
            *({"upstream": u} for u in (
                "http://127.0.0.1", "https://example.invalid/", "https://example.invalid/a",
                "https://someone@example.invalid", "https://example.invalid#x", "https://example.invalid:",
                "https://example.invalid:0", "https://example.invalid:65536", "https://[::1]suffix",
                "https://example.invalid?", "https://example.invalid\n", "unix:/tmp/local.sock",
                "unix:/run/example/../local.sock", "unix:/run/example//local.sock",
            )),
            *({"auth": a} for a in (
                {"type": "oauth"}, {"type": "none", "credential": "extra"}, {"type": "bearer"},
                {"type": "query", "credential": "reader", "param": "../key"},
                {"type": "header", "credential": "../reader", "header": "X-Key"},
                {"type": "header", "credential": "reader", "header": "Host"},
                {"type": "header", "credential": "reader", "header": "X-Key", "prefix": "a\r\nb"},
            )),
        ):
            with self.subTest(delta=delta), self.assertRaises(doors.DoorError):
                doors.parse(dict(definition(), **delta))

    def test_plain_http_goes_only_to_a_private_address_with_a_port(self):
        for upstream in ("http://10.20.0.5:3000", "http://172.31.0.1:65535"):
            with self.subTest(upstream=upstream):
                self.assertEqual(doors.parse(dict(definition(), upstream=upstream)).upstream, upstream)
        for host in ("reports.example.invalid:80", "192.0.2.20:80", "172.32.0.1:80", "127.0.0.1:80", "169.254.1.1:80",
                     "0.0.0.0:80", "10.20.0.5", "10.20.0.5:0", "10.20.0.5:65536", "10.20.0.5:80/a",
                     "10.20.5:80", "10.20.0.05:80", "a@10.20.0.5:80"):
            with self.subTest(host=host), self.assertRaisesRegex(doors.DoorError, "plain http|IPv4"):
                doors.parse(dict(definition(), upstream=f"http://{host}"))

    def test_add_refuses_plain_http_to_an_address_the_site_does_not_list(self):
        pipeline = door_cli.Pipeline(door_cli.Host(config.site(), "/nonexistent"), "/records")
        pipeline.check_add(doors.parse(dict(definition(), upstream="http://10.20.0.5:3000")))
        with self.assertRaisesRegex(ValueError, "10.30.0.5 .*lan_cidrs"):
            pipeline.check_add(doors.parse(dict(definition(), upstream="http://10.30.0.5:3000")))

    def test_address_is_a_fixed_ip_for_a_named_https_upstream(self):
        door = doors.parse(dict(definition(), address="192.0.2.20"))
        self.assertEqual((door.address, door.upstream), ("192.0.2.20", definition()["upstream"]))
        for address in ("reports.example.invalid", "192.0.2.20:443", "192.0.2.0/24", "", None, 7, "127.0.0.1", "0.0.0.0",
                        "169.254.1.1", "224.0.0.1", "255.255.255.255", "::1"):
            with self.subTest(address=address), self.assertRaisesRegex(doors.DoorError, "^address: "):
                doors.parse(dict(definition(), address=address))
        for upstream in ("https://192.0.2.20", "https://[2001:db8::1]", "http://10.20.0.5:80", "unix:/run/example/local.sock"):
            with self.subTest(upstream=upstream), self.assertRaisesRegex(doors.DoorError, "address: needs an https"):
                doors.parse(dict(definition(), address="192.0.2.20", upstream=upstream))

    def test_address_changes_the_version(self):
        versions = {tokens.door_version(doors.parse(dict(definition(), **extra)))
                    for extra in ({}, {"address": "192.0.2.20"}, {"address": "192.0.2.21"})}
        self.assertEqual(len(versions), 3)

    def test_only_a_bounded_whole_number_raises_the_body_limit(self):
        self.assertEqual(doors.parse(definition()).max_body, 16 * 1024 * 1024)
        self.assertEqual(doors.parse(dict(definition(), max_body_bytes=50 * 1024 * 1024)).max_body, 50 * 1024 * 1024)
        for value in (50 * 1024 * 1024 + 1, 16 * 1024 * 1024, 0, -1, True, None, 2e7, "20000000"):
            with self.subTest(value=value), self.assertRaisesRegex(doors.DoorError, "max_body_bytes"):
                doors.parse(dict(definition(), max_body_bytes=value))

    def test_only_a_bounded_whole_number_raises_the_answer_limit(self):
        self.assertEqual(doors.parse(definition()).max_answer, 16 * 1024 * 1024)
        top = 512 * 1024 * 1024
        self.assertEqual(doors.parse(dict(definition(), max_answer_bytes=top)).max_answer, top)
        for value in (top + 1, 16 * 1024 * 1024, 0, True, None, 2e7, "20000000"):
            with self.subTest(value=value), self.assertRaisesRegex(doors.DoorError, "max_answer_bytes"):
                doors.parse(dict(definition(), max_answer_bytes=value))

    def test_malformed_or_ambiguous_rows(self):
        for delta in (
            {"id": "other-read"}, {"id": "reports-write"}, {"tier": []}, {"tier": "unknown"},
            {"methods": [[]]}, {"methods": ["GET", "GET"]}, {"methods": ["get"]},
            {"path": {"exact": "/a", "prefix": "/a"}}, {"path": {"prefix": "/Reports/"}},
            {"path": {"exact": "/Reports/../private"}}, {"path": {"exact": "/Reports/%2e/private"}},
            {"path": {"exact": "/Reports//private"}}, {"path": {"exact": "/Reports?week=2"}},
            {"methods": ["GET", "POST"]}, {"rules": []},
        ):
            doc = definition()
            doc["rows"][0].update(delta)
            with self.subTest(delta=delta), self.assertRaises(doors.DoorError):
                doors.parse(doc)
        doc = definition()
        doc["users"] = ["session", "job:another-class"]
        with self.assertRaisesRegex(doors.DoorError, "narrow"):
            doors.parse(doc)

    def test_safe_test_must_match_a_free_read(self):
        doc = definition()
        del doc["test"]
        self.assertIsNone(doors.parse(doc).test)
        for field, value in (("method", "POST"), ("path", "/other"), ("path", "/Reports#x"), ("expect", True)):
            doc = definition()
            doc["test"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(doors.DoorError):
                doors.parse(doc)
        doc = definition()
        doc["rows"][0]["tier"] = "touch"
        with self.assertRaisesRegex(doors.DoorError, "free read row"):
            doors.parse(doc)

    def test_catalog_refuses_duplicate_keys_and_wrong_name(self):
        with self.assertRaisesRegex(doors.DoorError, "duplicate JSON key"):
            doors.loads(b'{"auth":{"type":"none","type":"bearer"}}')
        with tempfile.TemporaryDirectory() as tmp:
            catalog = Path(tmp)
            doc = definition()
            (catalog / "reports.json").write_bytes(doors.dumps(doors.parse(copy.deepcopy(doc))))
            self.assertEqual(doors.load_dir(catalog, trusted=False)["reports"].account, "reader")
            (catalog / "reports.json").rename(catalog / "wrong.json")
            with self.assertRaisesRegex(doors.DoorError, "expected filename"):
                doors.load_dir(catalog, trusted=False)
            with self.assertRaises(PermissionError):
                doors.load_dir(catalog)
