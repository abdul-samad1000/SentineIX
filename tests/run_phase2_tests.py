#!/usr/bin/env python3
"""
SentinelX Phase 2 Testing & Validation Suite
Validates MITRE ATT&CK mappings, Auto-Incident Spawning, SOAR Execution, and SOC Metrics.
"""

import sys
import unittest
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelx_app.models import (
    init_db, get_alerts, get_incidents, get_watchlists, 
    get_soar_actions, get_analytics_summary
)
from sentinelx_app.detection.engine import ThreatDetectionEngine

class TestSentinelXPhase2(unittest.TestCase):

    def setUp(self):
        init_db()
        self.engine = ThreatDetectionEngine()

    def test_mitre_mapping_and_soar_incident_spawning(self):
        attacker_ip = "198.51.100.99"
        
        # Trigger SSH Brute Force (>3 attempts)
        for _ in range(3):
            self.engine.process_event({
                "category": "Authentication",
                "severity": "HIGH",
                "source_ip": attacker_ip,
                "username": "root",
                "message": f"Failed password for root from {attacker_ip} port 54321 ssh2"
            })

        # 1. Verify Alert & MITRE Mapping
        alerts = get_alerts(limit=5)
        matching_alerts = [a for a in alerts if a['source_ip'] == attacker_ip]
        self.assertTrue(len(matching_alerts) > 0)
        self.assertIn("T1110.001", matching_alerts[0]['mitre_technique'])

        # 2. Verify SOAR Auto-Incident Creation
        incidents = get_incidents(limit=5)
        matching_incidents = [inc for inc in incidents if inc['source_ip'] == attacker_ip]
        self.assertTrue(len(matching_incidents) > 0)
        self.assertEqual(matching_incidents[0]['severity'], "Critical")

        # 3. Verify SOAR Action Execution History Audit Log
        soar_actions = get_soar_actions()
        self.assertTrue(len(soar_actions) > 0)
        self.assertIn("Auto-Incident Creation", [a['playbook_name'] for a in soar_actions])

    def test_soc_performance_metrics(self):
        metrics = get_analytics_summary()
        self.assertIn("mttd", metrics)
        self.assertIn("mttr", metrics)
        self.assertIn("detection_rate", metrics)

if __name__ == '__main__':
    unittest.main()
