import os
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

os.environ.setdefault("MULTITUNNEL_SESSION_SECRET", "s" * 64)
os.environ.setdefault("MULTITUNNEL_API_TOKEN", "t" * 64)
os.environ.setdefault("MULTITUNNEL_ADMIN_USER", "ci-admin")
os.environ.setdefault("MULTITUNNEL_ADMIN_PASSWORD", "Strong-CI-Password-123")

import main


class PanelFeatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.original_db = main.DB_PATH
        main.DB_PATH = Path(self.temp.name) / "panel.sqlite3"
        main.init_db()
        with main.db() as c:
            c.execute(
                "INSERT INTO nodes(id,name,host,status,cpu,ram,disk,created_at) VALUES(?,?,?,?,?,?,?,?)",
                ("node_test", "CI node", "127.0.0.1", "online", 5, 10, 20, main.now()),
            )
            c.execute(
                "INSERT INTO inbounds(name,protocol,port,node_id,created_at,config_json) VALUES(?,?,?,?,?,?)",
                ("CI VLESS", "VLESS", 443, "node_test", main.now(), "{}"),
            )
            self.admin_id = c.execute("SELECT id FROM accounts WHERE role='admin'").fetchone()[0]

    def tearDown(self):
        main.DB_PATH = self.original_db
        self.temp.cleanup()

    def test_new_subscription_gets_least_loaded_node_and_device_slot(self):
        sid = main.make_subscription(
            self.admin_id, "ci-user", "test", 2,
            (date.today() + timedelta(days=30)).isoformat(),
            max_devices=2,
        )
        sub = main.get_sub_row(sid)
        self.assertEqual(sub["assigned_node_id"], "node_test")
        devices = main.active_subscription_devices(sid)
        self.assertEqual(len(devices), 1)
        users = main.desired_user_records([sub])
        self.assertEqual(len(users), 1)
        self.assertTrue(users[0]["email"].startswith(sid + "::"))

    def test_revoked_device_is_not_fallback_to_shared_credentials(self):
        sid = main.make_subscription(
            self.admin_id, "ci-user", "test", 2,
            (date.today() + timedelta(days=30)).isoformat(),
        )
        device = main.active_subscription_devices(sid)[0]
        with main.db() as c:
            c.execute("UPDATE subscription_devices SET active=0 WHERE sub_id=? AND device_key=?",
                      (sid, device["device_key"]))
        self.assertTrue(main.has_subscription_devices(sid))
        self.assertEqual(main.desired_user_records([main.get_sub_row(sid)]), [])

    def test_cumulative_xray_counters_only_add_the_delta(self):
        sid = main.make_subscription(
            self.admin_id, "ci-user", "test", 2,
            (date.today() + timedelta(days=30)).isoformat(),
        )
        auth = "Bearer " + main.API_TOKEN
        device_key = main.active_subscription_devices(sid)[0]["device_key"]
        main.node_traffic_report({
            "node_id": "node_test",
            "users": [{"sub_id": sid, "device_key": device_key, "uplink_bytes": 100, "downlink_bytes": 200}],
        }, authorization=auth)
        main.node_traffic_report({
            "node_id": "node_test",
            "users": [{"sub_id": sid, "device_key": device_key, "uplink_bytes": 150, "downlink_bytes": 300}],
        }, authorization=auth)
        # A second device has an independent counter baseline.
        main.node_traffic_report({
            "node_id": "node_test",
            "users": [{"sub_id": sid, "device_key": "second-device", "uplink_bytes": 40, "downlink_bytes": 60}],
        }, authorization=auth)
        # Once the first device stops reporting, its old totals must not be re-counted.
        main.node_traffic_report({
            "node_id": "node_test",
            "users": [{"sub_id": sid, "device_key": "second-device", "uplink_bytes": 50, "downlink_bytes": 80}],
        }, authorization=auth)
        sub = main.get_sub_row(sid)
        expected = 580 / (1024 ** 3)
        self.assertAlmostEqual(sub["used_gb"], expected, places=12)


if __name__ == "__main__":
    unittest.main()
