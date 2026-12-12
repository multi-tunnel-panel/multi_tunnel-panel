import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import node_agent


class ManagedDNSACLTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.config = Path(self.temp.name) / "multitunnel-managed.conf"
        self.profile = {
            "id": 7,
            "name": "office-dns",
            "listen_ip": "0.0.0.0",
            "port": 5353,
            "upstreams": ["1.1.1.1", "8.8.8.8"],
            "allowed_cidrs": ["203.0.113.8/32", "2001:db8:1234::/48"],
        }
        self.patcher_config = patch.object(node_agent, "UNBOUND_CONFIG", self.config)
        self.patcher_binary = patch.object(node_agent, "UNBOUND_BINARY", "/bin/true")
        self.patcher_apply = patch.object(node_agent, "APPLY", False)
        self.patcher_config.start()
        self.patcher_binary.start()
        self.patcher_apply.start()

    def tearDown(self):
        self.patcher_config.stop()
        self.patcher_binary.stop()
        self.patcher_apply.stop()
        self.temp.cleanup()

    def test_safe_mode_validates_without_replacing_live_config(self):
        self.config.write_text("existing-config", encoding="utf-8")
        result = node_agent.apply_managed_dns([self.profile])
        self.assertEqual(result["status"], "validated_only")
        self.assertEqual(self.config.read_text(encoding="utf-8"), "existing-config")

    def test_public_open_resolver_acl_is_rejected(self):
        profile = dict(self.profile, allowed_cidrs=["0.0.0.0/0"])
        with self.assertRaises(ValueError):
            node_agent.apply_managed_dns([profile])

    def test_apply_writes_acl_and_reloads_service(self):
        with patch.object(node_agent, "APPLY", True), patch.object(
            node_agent, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr="")
        ):
            result = node_agent.apply_managed_dns([self.profile])
        self.assertEqual(result["status"], "applied")
        text = self.config.read_text(encoding="utf-8")
        self.assertIn("access-control: 203.0.113.8/32 allow", text)
        self.assertIn("access-control: 0.0.0.0/0 refuse", text)
        self.assertIn("forward-addr: 1.1.1.1", text)


if __name__ == "__main__":
    unittest.main()
