#!/usr/bin/env python3
"""
SentinelX Unit Tests for Detection Engine & Database Schema
"""

import sys
import unittest
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelx_app.models import init_db, insert_log, get_logs, insert_alert, get_alerts
from sentinelx_app.detection.engine import ThreatDetectionEngine

class TestSentinelXCore(unittest.TestCase):

    def setUp(self):
        init_db()
        self.engine = ThreatDetectionEngine()

    def test_database_log_insertion(self):
        test_event = {
            "timestamp": "12:00:00",
            "iso_time": "2026-09-16T12:00:00",
            "log_source": "test.log",
            "severity": "HIGH",
            "category": "Authentication",
            "source_ip": "1.2.3.4",
            "username": "testuser",
            "message": "Unit Test Log Entry"
        }
        insert_log(test_event)
        logs = get_logs(search="Unit Test Log Entry", limit=1)
        self.assertTrue(len(logs) > 0)
        self.assertEqual(logs[0]['source_ip'], "1.2.3.4")

    def test_ssh_brute_force_detection(self):
        ip = "198.51.100.42"
        # Simulate 3 failed logins within 60s
        for _ in range(3):
            self.engine.process_event({
                "category": "Authentication",
                "severity": "HIGH",
                "source_ip": ip,
                "username": "root",
                "message": f"Failed password for root from {ip} port 12345 ssh2"
            })

        # Check if alert was generated
        alerts = get_alerts(limit=5)
        brute_alerts = [a for a in alerts if a['source_ip'] == ip]
        self.assertTrue(len(brute_alerts) > 0)
        self.assertEqual(brute_alerts[0]['threat_name'], "SSH Brute Force Attack Detected")

if __name__ == '__main__':
    unittest.main()
