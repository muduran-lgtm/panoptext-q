import unittest

import server


class TestTaskTargetSourceMutualExclusivity(unittest.TestCase):
    def setUp(self):
        self.sample_topology = [
            {
                "id": "TOPO-DMZ",
                "name": "External DMZ",
                "cidr": "203.0.113.0/24",
                "criticality": "External DMZ",
            },
            {
                "id": "TOPO-OT",
                "name": "OT SCADA Segment",
                "cidr": "198.51.100.0/24",
                "criticality": "Critical Infrastructure / OT",
            },
        ]

    def test_manual_mode_resolves_cleanly(self):
        res = server.resolve_task_target_source(
            {"target_source": "manual", "cidr": "192.0.2.0/28"},
            topology_list=self.sample_topology,
        )
        self.assertEqual(res["target_source"], "manual")
        self.assertEqual(res["cidr"], "192.0.2.0/28")
        self.assertIsNone(res["topology_id"])
        self.assertIsNone(res["topology_name"])

    def test_topology_mode_resolves_cidr_and_metadata(self):
        res = server.resolve_task_target_source(
            {"target_source": "topology", "topology_id": "TOPO-DMZ"},
            topology_list=self.sample_topology,
        )
        self.assertEqual(res["target_source"], "topology")
        self.assertEqual(res["cidr"], "203.0.113.0/24")
        self.assertEqual(res["topology_id"], "TOPO-DMZ")
        self.assertEqual(res["topology_name"], "External DMZ")

    def test_rejects_both_manual_cidr_and_topology_simultaneously(self):
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"cidr": "192.0.2.0/28", "topology_id": "TOPO-DMZ"},
                topology_list=self.sample_topology,
            )
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "manual", "cidr": "192.0.2.0/28", "topology_id": "TOPO-DMZ"},
                topology_list=self.sample_topology,
            )
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "topology", "cidr": "192.0.2.0/28", "topology_id": "TOPO-DMZ"},
                topology_list=self.sample_topology,
            )

    def test_rejects_missing_or_unknown_topology_or_empty_cidr(self):
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "topology", "topology_id": ""},
                topology_list=self.sample_topology,
            )
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "topology", "topology_id": "TOPO-NONEXISTENT"},
                topology_list=self.sample_topology,
            )
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "manual", "cidr": ""},
                topology_list=self.sample_topology,
            )
        with self.assertRaises(ValueError):
            server.resolve_task_target_source(
                {"target_source": "invalid_mode", "cidr": "192.0.2.1"},
                topology_list=self.sample_topology,
            )


if __name__ == "__main__":
    unittest.main()
