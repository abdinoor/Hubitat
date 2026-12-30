"""Offline tests. No hub, credentials or network required."""
from copy import deepcopy
from ipaddress import IPv4Network
import unittest
import io
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch

from tools.discovery import lan_reconcile as lan

MAC = "112233445566"
OLD, NEW = "192.168.4.8", "192.168.4.9"
NET = IPv4Network("192.168.4.0/22")


def fixture(kind=lan.KASA, number=1, suffix=""):
    prefs = {lan.HOST[kind]: OLD, "rebootDev": "false"}
    if kind == lan.TUYA:
        prefs.update(gwId="unit", localKey="original")
    return dict(device=dict(id=number, deviceTypeId=2, deviceTypeName=kind,
                            deviceNetworkId=MAC+suffix, currentStates={},
                            data=dict(plugNo=suffix, deviceIP=OLD)),
                settings=[dict(name=k, value=v, type="text") for k, v in prefs.items()])


TP = lan.Seen("TP", MAC, NEW, "HS200")
TU = lan.Seen("Tuya", "unit", NEW, "3.3")


def check(row, items=(TP,), *, other=None, bindings=None, cloud=None, extra=()):
    scans = [set(items), set(items if other is None else other)]
    return list(lan.plan([row, *extra], scans, bindings or {}, {}, cloud or {}, NET))[0][1:]


class ReconcileTests(unittest.TestCase):
    def test_preference_names(self):
        for kind in (lan.KASA, lan.KLAP, lan.TPAP):
            self.assertEqual(check(fixture(kind))[1], {lan.HOST[kind]: NEW})

    def test_ip_alone_never_matches(self):
        row = fixture()
        row["device"]["deviceNetworkId"] = "uuid"
        self.assertFalse(check(row, [lan.Seen("TP", MAC, OLD, "HS200")])[1])
        mapping = {"1": {"dni": "uuid", "mac": MAC}}
        self.assertEqual(check(row, bindings=mapping)[1], {"manualIp": NEW})
        row["device"]["deviceNetworkId"] = "replaced"
        self.assertFalse(check(row, bindings=mapping)[1])

    def test_duplicate_missing_inconsistent_or_unconfirmed(self):
        row = fixture()
        self.assertFalse(check(row, extra=[fixture(number=2)])[1])
        self.assertFalse(check(row, [])[1])
        self.assertFalse(check(row, other=[])[1])
        self.assertFalse(check(row, [TP, lan.Seen("TP", MAC, OLD, "HS200")])[1])
        self.assertFalse(check(row, [TP, lan.Seen("TP", "AABBCCDDEEFF", NEW, "HS200")])[1])
        self.assertFalse(check(row, [lan.Seen("TP", MAC, "10.0.0.3", "HS200")])[1])
        row["device"]["data"]["deviceId"] = "one"
        self.assertFalse(check(row, [lan.Seen("TP", MAC, NEW, "HS200", "", "two")])[1])

    def test_outlets_are_distinct(self):
        items = [lan.Seen("TP", MAC, NEW, "KP200", suffix) for suffix in ("00", "01")]
        row = fixture(suffix="00")
        self.assertEqual(check(row, items, extra=[fixture(number=2, suffix="01")])[1], {"manualIp": NEW})
        self.assertFalse(check(row, items[1:])[1])

    def test_reboot_busy_disabled(self):
        row = fixture()
        row["settings"][1]["value"] = "true"
        self.assertFalse(check(row)[1])
        row = fixture(lan.KLAP)
        row["deviceState"] = {"klapQueue": [1]}
        self.assertFalse(check(row)[1])
        row = fixture()
        row["device"]["disabled"] = True
        self.assertFalse(check(row)[1])

    @patch("tools.discovery.lan_reconcile.valid_status")
    def test_key_requires_status(self, valid):
        row = fixture(lan.TUYA)
        valid.return_value = False
        self.assertFalse(check(row, [TU], cloud={"unit": "new"})[1])
        valid.side_effect = [False, True]
        self.assertEqual(check(row, [TU], cloud={"unit": "new"})[1],
                         {"host": NEW, "localKey": "new"})
        valid.side_effect = [True]
        self.assertEqual(check(row, [TU], cloud={"unit": "new"})[1], {"host": NEW})

    @patch("tools.discovery.lan_reconcile.time.sleep")
    def test_apply_rechecks_and_verifies(self, sleep):
        row = fixture()
        updated = deepcopy(row)
        updated["settings"][0]["value"] = NEW
        updated["device"]["data"]["deviceIP"] = NEW
        hub = Mock()
        hub.detail.side_effect = [updated, row, updated]
        self.assertIn("SKIP", lan.apply(hub, row, {"manualIp": NEW}))
        hub.save.assert_not_called()
        self.assertIn("SAVED", lan.apply(hub, row, {"manualIp": NEW}))
        hub.save.assert_called_once_with(row, {"manualIp": NEW})
        self.assertEqual(check(updated), ("OK", {}))

    def test_parent_packet_is_not_a_third_outlet(self):
        rows = [fixture(number=i, suffix=f"0{i}") for i in range(2)]
        packets = {TP, lan.Seen("TP", MAC, NEW, "KP200", "00"),
                   lan.Seen("TP", MAC, NEW, "KP200", "01")}
        results = list(lan.plan(rows, [packets, packets], {}, {}, {}, NET))
        self.assertEqual(len(results), 2)
        self.assertTrue(all(changes for _, _, changes in results))

    def test_preview_and_apply_without_real_network(self):
        row = fixture(lan.TUYA)
        saved = deepcopy(row)
        saved["device"]["data"]["host"] = NEW
        saved["settings"][0]["value"] = NEW
        next(s for s in saved["settings"] if s["name"] == "localKey")["value"] = "fixture-secret"
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(Path, "home", return_value=Path(tmp)),
              patch("sys.stdout", new_callable=io.StringIO) as output,
              patch("tools.discovery.lan_reconcile.Hub") as hub,
              patch("tools.discovery.lan_reconcile.tplink", return_value=set()),
              patch("tools.discovery.lan_reconcile.tuya_scan", return_value={TU}),
              patch("tools.discovery.lan_reconcile.valid_status", side_effect=[False, True, False, True]),
              patch("tools.discovery.lan_reconcile.cloud_keys", return_value={"unit": "fixture-secret"}),
              patch("tools.discovery.lan_reconcile.logging.disable"), patch("tools.discovery.lan_reconcile.time.sleep")):
            instance = hub.return_value
            instance.inventory.return_value = [row]
            instance.detail.side_effect = [row, saved]
            with patch("sys.argv", ["discover", "--cloud"]):
                self.assertEqual(lan.main(), 1)
            instance.save.assert_not_called()
            self.assertFalse(list(Path(tmp).rglob("*.log")))
            with patch("sys.argv", ["discover", "--cloud", "--apply"]):
                self.assertEqual(lan.main(), 0)
            instance.save.assert_called_once_with(row, {"host": NEW, "localKey": "fixture-secret"})
            audit = next(Path(tmp).rglob("*.log")).read_text()
            self.assertIn("SAVED", audit)
            self.assertNotIn("fixture-secret", output.getvalue()+audit)

    def test_only_allowed_preferences(self):
        hub = lan.Hub("192.168.4.48")
        hub.request = Mock(return_value={"success": True})
        with self.assertRaises(ValueError):
            hub.save(fixture(), {"rebootDev": "true"})
        hub.request.assert_not_called()
        hub.save(fixture(), {"manualIp": NEW})
        hub.request.assert_called_once_with("device/preference/save", {
            "deviceId": 1, "preferences": [{"name": "manualIp", "type": "text", "value": NEW}]})


if __name__ == "__main__":
    unittest.main()
