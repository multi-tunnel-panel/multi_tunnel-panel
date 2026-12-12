import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import node_agent


class XrayTrafficStatsTests(unittest.TestCase):
    def test_per_device_emails_are_aggregated_to_subscription(self):
        payload = {
            "stat": [
                {"name": "user>>>sub_abc::phone>>>traffic>>>uplink", "value": 1000},
                {"name": "user>>>sub_abc::phone>>>traffic>>>downlink", "value": 2000},
                {"name": "user>>>sub_abc::laptop>>>traffic>>>uplink", "value": 3000},
                {"name": "user>>>sub_other::tablet>>>traffic>>>downlink", "value": 4000},
            ]
        }
        with patch.object(node_agent, "XRAY_STATS_ENABLED", True), patch.object(
            node_agent, "XRAY_BINARY", "/bin/true"
        ), patch.object(
            node_agent, "run",
            return_value=SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
        ):
            result = node_agent.collect_xray_user_counters()
        by_device = {(x["sub_id"], x["device_key"]): x for x in result}
        self.assertEqual(by_device[("sub_abc", "phone")]["uplink_bytes"], 1000)
        self.assertEqual(by_device[("sub_abc", "laptop")]["uplink_bytes"], 3000)
        self.assertEqual(by_device[("sub_other", "tablet")]["downlink_bytes"], 4000)

    def test_client_records_keep_device_specific_xray_email(self):
        users = [{
            "sub_id": "sub_abc",
            "email": "sub_abc::phone-key",
            "username": "sample",
            "uuid": "00000000-0000-4000-8000-000000000001",
            "password": "secret",
        }]
        result = node_agent._users_for_protocol("VLESS", users)
        self.assertEqual(result[0]["email"], "sub_abc::phone-key")


if __name__ == "__main__":
    unittest.main()
