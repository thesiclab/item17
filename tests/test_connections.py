import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from bridge import providers
from cli import connections, door, layout
from common import config, doors, paths
from common.httpmini import HttpError

REPO = Path(__file__).resolve().parents[1]


def provider_template():
    return {"v": 2, "door": "reports", "service": "Reports inference", "account": "{{account}}",
            "upstream": "https://{{host}}", "auth": {"type": "bearer", "credential": "{{seal}}"},
            "api_mode": "chat_completions", "users": ["session"], "rows": [
        {"id": "reports-chat", "methods": ["POST"], "path": {"exact": "/v1/chat/completions"}, "tier": "free"}]}


class ConnectionsTests(unittest.TestCase):
    def test_fill_only_uses_public_template_fields_and_needs_no_probe(self):
        filled = connections.fill(provider_template(), ["host=reports.example.org:8443", "account=Example"],
                                  lambda _: "reports-seal")
        doc = json.loads(filled)
        self.assertEqual(doc["upstream"], "https://reports.example.org:8443")
        self.assertEqual(doc["account"], "Example")
        self.assertEqual(doc["auth"]["credential"], "reports-seal")
        self.assertNotIn("test", doc)
        with self.assertRaises(ValueError):
            connections.fill(provider_template(), ["api_key=not-a-template-field"], self.fail)

    def test_list_reduce_policy_to_public_fields_and_report_missing_seal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "etc/item17/doors"
            store = root / "etc/credstore.encrypted/item17-agw"
            folder.mkdir(parents=True)
            store.mkdir(parents=True)
            data = json.loads(connections.fill(provider_template(), ["host=reports.example.org", "account=private-label",
                                                                     "seal=private-seal"], self.fail))
            (folder / "reports.json").write_text(json.dumps({**data, "template": "reports"}))
            (folder / "broken.json").write_bytes(b"invalid fixture")
            missing, ready = connections.list_doors(root, "item17")["doors"]
            self.assertEqual(missing["status"], "error")
            self.assertEqual(ready["status"], "missing credential")
            (store / "private-seal").touch()
            rows = connections.list_doors(root, "item17")["doors"]
            self.assertEqual(rows[1], {"name": "reports", "service": "Reports inference", "template": "reports",
                                      "upstream_host": "reports.example.org", "status": "ok",
                                      "base_url": "http://127.0.0.1:18453/reports/v1", "api_mode": "chat_completions"})
            rendered = json.dumps(rows)
            self.assertNotIn("private-", rendered)
            self.assertNotIn(str(root), rendered)

    def test_remove_can_restore_original_policy_and_encrypted_seal(self):
        with tempfile.TemporaryDirectory() as temp:
            site = config.loads(layout.site_text(REPO, "nobody", "item17"))
            doc = json.loads(connections.fill(provider_template(), ["host=reports.example.org", "account=Example",
                                                                     "seal=reports-seal"], self.fail))
            enrolled = doors.parse({**doc, "template": "reports"}, installed=True)
            state = Path(temp) / "records"
            state.mkdir()
            with config.using(site):
                definition = Path(doors.doors_dir(temp), "reports.json")
                seal = Path(doors.cred_dir(temp), "reports-seal")
                for path in (definition, seal):
                    path.parent.mkdir(parents=True)
                definition.write_bytes(doors.dumps(enrolled))
                seal.write_bytes(b"encrypted fixture")
                host = door.Host(site, temp)
                with patch.object(host, "render"):
                    pipeline = door.Pipeline(host, "/records")
                    pipeline.remove(enrolled)
                    self.assertFalse(definition.exists())
                    self.assertFalse(seal.exists())
                    record, = [p for p in state.iterdir() if p.is_dir()]
                    self.assertTrue(record.with_suffix(".sh").is_file())
                    pipeline.restore(record)
                    self.assertEqual(definition.read_bytes(), doors.dumps(enrolled))
                    self.assertEqual(seal.read_bytes(), b"encrypted fixture")

    def test_relay_only_mints_for_operator_approved_provider_paths(self):
        template = provider_template()
        doc = json.loads(connections.fill(template, ["host=reports.example.org", "account=Example",
                                                      "seal=reports-seal"], self.fail))
        declaration = doors.parse(doc)
        req = b"POST /reports/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:18453\r\n\r\n"
        site = config.loads(layout.site_text(REPO, "nobody", "item17"))
        with config.using(site), patch.object(providers, "accepting_uid", return_value=os.getuid()), \
                patch.object(doors, "load", return_value=declaration), patch.object(providers, "door_pass", return_value="pass") as mint:
            self.assertEqual(providers.request_token(None, req, os.getuid()), "pass")
            for bad, uid in ((req, os.getuid() + 1), (req.replace(b"chat/completions", b"files"), os.getuid()),
                             (req.replace(b"\r\n\r\n", b"\r\nOrigin: https://example.org\r\n\r\n"), os.getuid())):
                with self.assertRaises(HttpError):
                    providers.request_token(None, bad, uid)
            mint.assert_called_once_with()
