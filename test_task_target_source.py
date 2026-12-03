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

    def test_streaming_cidr_estimator_and_o1_seek_no_512_cutoff(self):
        # /8 count must compute in O(1) without allocating memory
        self.assertEqual(server.estimate_cidr_host_count("10.0.0.0/8"), 16_777_214)
        self.assertEqual(server.estimate_cidr_host_count("198.51.100.0/22"), 1022)
        self.assertEqual(server.estimate_cidr_host_count("192.0.2.10, 192.0.2.0/30"), 3)

        # /22 has 1022 usable hosts — must NOT be truncated at 512 anymore
        all_22 = server.parse_all_hosts_from_cidr("198.51.100.0/22")
        self.assertEqual(len(all_22), 1022)
        self.assertEqual(all_22[0], "198.51.100.1")
        self.assertEqual(all_22[-1], "198.51.103.254")

        # Streaming chunker O(1) seek near the very end of a /8 network
        tail_chunks = list(server.iter_cidr_host_chunks("10.0.0.0/8", chunk_size=256, start_offset=16_777_210))
        self.assertEqual(len(tail_chunks), 1)
        hosts, s_off, e_off = tail_chunks[0]
        self.assertEqual(s_off, 16_777_210)
        self.assertEqual(e_off, 16_777_214)
        self.assertEqual(hosts, ["10.255.255.251", "10.255.255.252", "10.255.255.253", "10.255.255.254"])

        # Chunked resume continuity across a /22 network
        first_chunk = next(server.iter_cidr_host_chunks("198.51.100.0/22", chunk_size=256, start_offset=0))
        rest_chunks = list(server.iter_cidr_host_chunks("198.51.100.0/22", chunk_size=256, start_offset=first_chunk[2]))
        reconstructed = list(first_chunk[0]) + [h for c, _, _ in rest_chunks for h in c]
        self.assertEqual(reconstructed, all_22)


if __name__ == "__main__":
    unittest.main()
