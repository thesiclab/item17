import copy
import json
import tempfile
import unittest
from pathlib import Path

from common import doors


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

    def test_only_a_bounded_whole_number_raises_the_body_limit(self):
        self.assertEqual(doors.parse(definition()).max_body, 16 * 1024 * 1024)
        self.assertEqual(doors.parse(dict(definition(), max_body_bytes=50 * 1024 * 1024)).max_body, 50 * 1024 * 1024)
        for value in (50 * 1024 * 1024 + 1, 16 * 1024 * 1024, 0, -1, True, None, 2e7, "20000000"):
            with self.subTest(value=value), self.assertRaisesRegex(doors.DoorError, "max_body_bytes"):
                doors.parse(dict(definition(), max_body_bytes=value))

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
