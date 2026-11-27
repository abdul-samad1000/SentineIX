#!/usr/bin/env python3
"""
SentinelX Enterprise Test Suite (Phase 3)
Tests Sigma Rules, Windows Logs, Multi-Stage Correlation, Agent Ingestion, ML Anomalies, and RBAC.
"""

import sys
import unittest
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelx_app.models import (
    init_db, get_alerts, get_incidents, get_ml_anomalies, 
    get_agent_nodes, register_agent_node, authenticate_user,
    log_audit_event, get_audit_events, assign_incident, add_incident_note, create_incident
)
from sentinelx_app.collector.windows_parser import WindowsEventParser
from sentinelx_app.detection.engine import ThreatDetectionEngine
from sentinelx_app.detection.correlation_engine import AttackChainCorrelationEngine
from sentinelx_app.ml.anomaly_detector import AnomalyDetector

class TestSentinelXEnterprise(unittest.TestCase):

    def setUp(self):
        init_db()
        self.engine = ThreatDetectionEngine()
        self.correlation_engine = AttackChainCorrelationEngine()
        self.anomaly_detector = AnomalyDetector()

    def test_windows_event_parser(self):
        raw_win = "2026-09-16 12:00:00 EventID 4625 TargetUserName: Administrator IpAddress: 192.168.1.200"
        evt = WindowsEventParser.parse_windows_line(raw_win)
        self.assertEqual(evt['category'], "Windows Authentication")
        self.assertEqual(evt['severity'], "HIGH")
        self.assertEqual(evt['username'], "Administrator")

    def test_multi_stage_correlation_engine(self):
        src_ip = "198.51.100.77"
        
        # Stage 1: Failed Password
        self.correlation_engine.process_event({"category": "Authentication", "message": "Failed password for root", "source_ip": src_ip})
        # Stage 2: Accepted Password
        self.correlation_engine.process_event({"category": "Authentication", "message": "Accepted password for root", "source_ip": src_ip})
        # Stage 3: Sudo Execution
        chain = self.correlation_engine.process_event({"category": "Privilege Escalation", "message": "sudo: COMMAND=/bin/sh", "source_ip": src_ip})

        self.assertIsNotNone(chain)
        self.assertIn("CRITICAL KILL CHAIN", chain['title'])

    def test_ml_anomaly_detection(self):
        evt = {
            "category": "Authentication",
            "source_ip": "10.0.0.5",
            "message": "sudo COMMAND=python -c 'import base64; eval(base64.b64decode(...))'"
        }
        anomalies = self.anomaly_detector.evaluate_event(evt)
        self.assertTrue(len(anomalies) > 0)
        self.assertEqual(anomalies[0]['type'], "Obfuscated Command Execution")

    def test_agent_registration(self):
        agent_data = {
            "agent_name": "Test-Linux-Agent",
            "hostname": "kali-target-01",
            "ip_address": "192.168.1.188",
            "os_name": "Linux",
            "agent_version": "1.0.4"
        }
        register_agent_node(agent_data)
        nodes = get_agent_nodes()
        self.assertTrue(len(nodes) > 0)
        self.assertEqual(nodes[0]['hostname'], "kali-target-01")

    def test_rbac_authentication(self):
        admin = authenticate_user("admin", "sentinelx123")
        analyst = authenticate_user("analyst", "analyst123")
        viewer = authenticate_user("viewer", "viewer123")

        self.assertIsNotNone(admin)
        self.assertEqual(admin['role'], "Admin")
        self.assertEqual(analyst['role'], "Analyst")
        self.assertEqual(viewer['role'], "Viewer")

    def test_audit_trail_recording_and_view(self):
        log_audit_event("analyst", "USER_ACTION", "Policy Update", "Changed SOC policy", "10.0.0.8")
        events = get_audit_events(limit=10)
        self.assertTrue(len(events) > 0)
        self.assertIn("USER_ACTION", [e['action'] for e in events])
        self.assertIn("Policy Update", [e['target'] for e in events])

    def test_incident_assignment_and_timeline(self):
        incident = {
            'incident_id': 'INC-TEST-001',
            'title': 'Credential Access Test',
            'severity': 'High',
            'category': 'Authentication',
            'source_ip': '10.10.10.10',
            'status': 'NEW',
            'assigned_to': 'Unassigned',
            'affected_asset': 'Kali Workstation',
            'timeline': [{'time': '12:00:00', 'event': 'Incident opened'}],
            'evidence_notes': 'Initial evidence'
        }
        create_incident(incident)
        assign_incident('INC-TEST-001', 'analyst')
        add_incident_note('INC-TEST-001', 'Validated SSH brute force pattern', 'analyst')
        incidents = get_incidents(limit=20)
        current = [i for i in incidents if i['incident_id'] == 'INC-TEST-001'][0]
        self.assertEqual(current['assigned_to'], 'analyst')
        self.assertTrue(len(current['timeline']) >= 2)
        self.assertIn('Validated SSH brute force pattern', ''.join(t['event'] for t in current['timeline']))

if __name__ == '__main__':
    unittest.main()
