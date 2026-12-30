import io
from contextlib import redirect_stdout
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from tools.config import ROOT
from tools.deployment import manage as m


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.entry = m.manifest()["kasa-lan"]
        self.record = dict(self.entry, source="old", version=7)
        self.hub = Mock()

    def test_inventory_covers_all_current_groovy_sources(self):
        entries = m.manifest()
        files = {str(p.relative_to(ROOT)) for d in ["drivers", "apps"]
                 for p in (ROOT / d).rglob("*.groovy")}
        self.assertEqual(files, {e["path"] for e in entries.values()})
        for entry in entries.values():
            text = m.source(entry, True)
            for url in re.findall(r"""importUrl:\s*['"]([^'"]+)""", text):
                self.assertTrue(url.endswith("/master/" + entry["path"]), url)

    def test_document_links(self):
        for page in [ROOT / "README.md", *(ROOT / "docs").rglob("*.md")]:
            for link in re.findall(r"\]\(([^)]+)\)", page.read_text()):
                if "://" not in link and not link.startswith("#"):
                    self.assertTrue((page.parent / link.split("#")[0]).exists(), (page, link))

    def test_preview_and_verify_never_post(self):
        inventory = {"devices": [{"data": {"type": "Kasa LAN Device", "name": "Fixture",
                     "id": 1, "currentStates": [{"key": "commsError", "value": "false"}]}}]}
        self.hub.request.side_effect = [[self.record], [self.record], inventory]
        with patch.object(m, "Hub", return_value=self.hub), redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(["deploy", "kasa-lan"]), 0)
            with patch.object(m.subprocess, "check_output", return_value=m.source(self.entry, True).encode()) as git:
                self.assertEqual(m.main(["verify", "kasa-lan"]), 1)
                self.assertIn("HEAD:" + self.entry["path"], git.call_args.args[0])
        self.assertTrue(all(len(c.args) == 1 for c in self.hub.request.call_args_list))

    def test_unhealthy_or_empty_inventory_fails(self):
        self.hub.request.side_effect = [{"devices": []}, {"devices": [{"data": {
            "id": 10, "type": "Tuya LAN Device", "name": "Switch",
            "currentStates": [{"key": "commsError", "value": "true"}]}}]}]
        with redirect_stdout(io.StringIO()):
            self.assertFalse(m.health(self.hub))
            self.assertFalse(m.health(self.hub))

    def test_identity_mismatch_stops_before_writing(self):
        self.hub.request.return_value = [dict(self.record, namespace="wrong")]
        with self.assertRaises(m.DeploymentError):
            m.live(self.hub, self.entry)
        self.assertEqual(self.hub.request.call_count, 1)

    def test_backup_and_readback(self):
        with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            def request(path, body=None):
                if body is None:
                    return [self.record]
                backup, = Path(tmp).rglob("*.groovy")
                self.assertEqual(backup.read_text(), "old")
                self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path, "driver/saveOrUpdateJson")
                self.assertEqual(body, dict(id=697, source="new", version=7))
                self.record = dict(self.record, source="new", version=8)
                return {"success": True}
            self.hub.request.side_effect = request
            m.install(self.hub, [("kasa-lan", self.entry, self.record, "new")], Path(tmp))
            self.assertEqual(self.hub.request.call_count, 3)

    def test_concurrent_edit_rejected_save_or_changed_readback_stops_batch(self):
        changes = [("kasa-lan", self.entry, self.record, "new")] * 2
        for responses in ([[dict(self.record, version=8)]],
                          [[self.record], {"success": False}],
                          [[self.record], {"success": True}, [self.record]]):
            with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
                self.hub.request.side_effect = responses
                with self.assertRaises(m.DeploymentError):
                    m.install(self.hub, changes, Path(tmp))
