#!/usr/bin/env python3
"""
Unit tests for Keygen.sh Node-Locked License Manager (license_manager.py)
"""

import unittest
from unittest.mock import patch, MagicMock
import os
import json
import tempfile
import license_manager

class TestLicenseManager(unittest.TestCase):

    def setUp(self):
        # Create a temp license file so tests do not alter the real license.json
        self.temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        self.temp_file.close()
        self.orig_license_file = license_manager.LICENSE_FILE
        license_manager.LICENSE_FILE = self.temp_file.name
        
        # Reset state to clean UNLICENSED
        with license_manager._license_lock:
            license_manager._license_state = {
                "status": "UNLICENSED",
                "key": None,
                "license_id": None,
                "machine_id": None,
                "name": None,
                "expiry": None,
                "fingerprint": license_manager.get_machine_fingerprint(),
                "last_validated": None,
                "next_check_in": None,
                "days_remaining": 0,
                "error_message": None
            }

    def tearDown(self):
        license_manager.LICENSE_FILE = self.orig_license_file
        if os.path.exists(self.temp_file.name):
            os.unlink(self.temp_file.name)

    def test_hardware_fingerprint_deterministic(self):
        """Hardware fingerprint must be deterministic and follow pq-node-* pattern."""
        fp1 = license_manager.get_machine_fingerprint()
        fp2 = license_manager.get_machine_fingerprint()
        self.assertEqual(fp1, fp2)
        self.assertTrue(fp1.startswith("pq-node-"))
        self.assertGreater(len(fp1), 10)

    def test_default_unlicensed_state(self):
        """Out of the box, system MUST be unlicensed and gatekeeper MUST return False."""
        self.assertFalse(license_manager.is_license_active())
        info = license_manager.get_license_info()
        self.assertEqual(info["status"], "UNLICENSED")
        self.assertFalse(info["is_active"])
        self.assertIsNone(info["key"])

    def test_save_and_load_state(self):
        """License state persistence must correctly write and reload state."""
        with license_manager._license_lock:
            license_manager._license_state["status"] = "ACTIVE"
            license_manager._license_state["key"] = "TEST-KEY-1234"
            license_manager._license_state["expiry"] = "2028-01-01T00:00:00.000Z"
        
        license_manager.save_license_state()
        self.assertTrue(os.path.exists(self.temp_file.name))

        # Reset in memory and reload from file
        with license_manager._license_lock:
            license_manager._license_state["status"] = "UNLICENSED"
            license_manager._license_state["key"] = None
        
        license_manager.load_license_state()
        self.assertTrue(license_manager.is_license_active())
        self.assertEqual(license_manager._license_state["key"], "TEST-KEY-1234")

    def test_expired_license_is_inactive(self):
        """Expired licenses must be flagged as EXPIRED and is_license_active() must return False."""
        with license_manager._license_lock:
            license_manager._license_state["status"] = "ACTIVE"
            license_manager._license_state["expiry"] = "2020-01-01T00:00:00.000Z" # Past date
        
        self.assertFalse(license_manager.is_license_active())
        info = license_manager.get_license_info()
        self.assertEqual(info["status"], "EXPIRED")
        self.assertFalse(info["is_active"])

    @patch("license_manager._http_request")
    def test_activate_license_success(self, mock_http):
        """Successful activation against Keygen API attaches machine and sets ACTIVE status."""
        def fake_http(url, method="GET", data=None, license_key=None):
            if "actions/validate-key" in url:
                return 200, {
                    "meta": {"valid": False, "code": "NO_MACHINES", "detail": "License has no machines"},
                    "data": {
                        "id": "lic_123",
                        "attributes": {
                            "status": "ACTIVE",
                            "name": "Panoptext.Q Enterprise Test",
                            "expiry": "2029-12-31T00:00:00.000Z"
                        }
                    }
                }
            elif "machines" in url and method == "POST":
                return 201, {
                    "data": {
                        "id": "mach_456",
                        "attributes": {"fingerprint": license_manager.get_machine_fingerprint()}
                    }
                }
            return 404, {}

        mock_http.side_effect = fake_http

        ok, msg = license_manager.activate_license("VALID-KEY-1234")
        self.assertTrue(ok)
        self.assertTrue(license_manager.is_license_active())
        info = license_manager.get_license_info()
        self.assertEqual(info["status"], "ACTIVE")
        self.assertEqual(info["license_id"], "lic_123")
        self.assertEqual(info["machine_id"], "mach_456")

    @patch("license_manager._http_request")
    def test_activate_license_machine_limit_exceeded(self, mock_http):
        """If machine limit is reached on Keygen, activation must fail and remain UNLICENSED."""
        def fake_http(url, method="GET", data=None, license_key=None):
            if "actions/validate-key" in url:
                return 200, {
                    "meta": {"valid": False, "code": "NO_MACHINES"},
                    "data": {
                        "id": "lic_123",
                        "attributes": {"status": "ACTIVE", "name": "Test", "expiry": "2029-12-31T00:00:00.000Z"}
                    }
                }
            elif "machines" in url and method == "POST":
                return 422, {
                    "errors": [{
                        "title": "Machine limit exceeded",
                        "detail": "License has reached its machine limit",
                        "code": "MACHINE_LIMIT_EXCEEDED"
                    }]
                }
            return 400, {}

        mock_http.side_effect = fake_http

        ok, msg = license_manager.activate_license("LIMIT-EXCEEDED-KEY")
        self.assertFalse(ok)
        self.assertIn("already activated on another server/device", msg)
        self.assertFalse(license_manager.is_license_active())

    @patch("license_manager._http_request")
    def test_deactivate_license(self, mock_http):
        """Deactivating license must remove machine from Keygen and set UNLICENSED."""
        mock_http.return_value = (204, {})

        with license_manager._license_lock:
            license_manager._license_state["status"] = "ACTIVE"
            license_manager._license_state["key"] = "ACTIVE-KEY"
            license_manager._license_state["license_id"] = "lic_123"
            license_manager._license_state["machine_id"] = "mach_456"

        ok, msg = license_manager.deactivate_license()
        self.assertTrue(ok)
        self.assertFalse(license_manager.is_license_active())
        info = license_manager.get_license_info()
        self.assertEqual(info["status"], "UNLICENSED")
        self.assertIsNone(info["key"])

if __name__ == "__main__":
    unittest.main()
