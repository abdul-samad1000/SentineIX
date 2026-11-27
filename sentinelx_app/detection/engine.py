import time
import random
from datetime import datetime
from collections import defaultdict, deque
from sentinelx_app.models import insert_alert
from sentinelx_app.detection.mitre_catalog import get_mitre_info
from sentinelx_app.soar.playbooks import SOAREngine

class ThreatDetectionEngine:
    """Stateful, rule-based SOC threat detection engine integrated with MITRE ATT&CK & SOAR."""

    def __init__(self):
        # Rolling window trackers
        self.failed_logins = defaultdict(deque)
        self.port_accesses = defaultdict(lambda: defaultdict(deque))

    def process_event(self, event):
        """Evaluates normalized log event against detection rules."""
        src_ip = event.get('source_ip', '127.0.0.1')
        now = time.time()
        is_local = src_ip in ['127.0.0.1', '::1', 'localhost']

        # Rule 1: SSH Brute Force Detection (>3 failed password attempts within 60s)
        if event.get('category') == 'Authentication' and 'Failed' in event.get('message', ''):
            if not is_local:
                window = self.failed_logins[src_ip]
                window.append(now)
                
                while window and now - window[0] > 60:
                    window.popleft()

                if len(window) >= 3:
                    self.trigger_alert(
                        threat_name="SSH Brute Force Attack Detected",
                        category="Credential Access",
                        severity="Critical",
                        source_ip=src_ip,
                        username=event.get('username', 'root'),
                        explanation=f"Detected {len(window)} failed SSH password attempts from IP {src_ip} within 60 seconds. Indicates automated credential brute-forcing attack.",
                        recommended_action=f"Enforce firewall drop rule: `iptables -A INPUT -s {src_ip} -j DROP`. Require SSH Key authentication.",
                        technique_id="T1110.001"
                    )
                    window.clear()

        # Rule 2: Invalid User Account Probe
        if 'invalid/non-existent username' in event.get('message', ''):
            if not is_local:
                self.trigger_alert(
                    threat_name="Invalid User Enumeration Attempt",
                    category="Account Discovery",
                    severity="High",
                    source_ip=src_ip,
                    username=event.get('username', 'unknown'),
                    explanation=f"Attacker at {src_ip} tried logging into non-existent username '{event.get('username')}'. Likely performing username enumeration.",
                    recommended_action="Disable SSH password authentication and monitor IP for persistent probes.",
                    technique_id="T1078"
                )

        # Rule 3: Suspicious Sudo Execution / Privilege Escalation
        if event.get('category') == 'Privilege Escalation':
            msg = event.get('message', '').lower()
            if any(term in msg for term in ['python', 'bash', 'sh', 'nc', 'chmod', '/etc/shadow', 'pty']):
                self.trigger_alert(
                    threat_name="Suspicious Sudo Command Execution",
                    category="Privilege Escalation",
                    severity="Critical",
                    source_ip=src_ip,
                    username=event.get('username', 'local_user'),
                    explanation=f"User '{event.get('username')}' executed interactive shell command via sudo: {event.get('message')}",
                    recommended_action="Audit user permissions in /etc/sudoers. Inspect active shell sessions.",
                    technique_id="T1548.003"
                )

        # Rule 4: Web Application SQL Injection / Path Traversal
        if event.get('category') == 'Web Security' and event.get('severity') == 'CRITICAL':
            self.trigger_alert(
                threat_name="Web Application Exploit Attempt",
                category="Initial Access",
                severity="Critical",
                source_ip=src_ip,
                username="N/A",
                explanation=f"Web security probe detected from {src_ip}: {event.get('message')}",
                recommended_action="Enable Web Application Firewall (WAF) rules and sanitize input fields.",
                technique_id="T1190"
            )

        # Rule 5: Port Scan Sweep Detection
        dpt = event.get('dest_port', 0)
        if dpt > 0 and not is_local:
            ports_deque = self.port_accesses[src_ip][dpt]
            ports_deque.append(now)
            
            unique_ports = set()
            for p, timestamps in list(self.port_accesses[src_ip].items()):
                while timestamps and now - timestamps[0] > 30:
                    timestamps.popleft()
                if timestamps:
                    unique_ports.add(p)

            if len(unique_ports) >= 4:
                self.trigger_alert(
                    threat_name="Network Port Scan Sweep",
                    category="Reconnaissance",
                    severity="Medium",
                    source_ip=src_ip,
                    username="N/A",
                    explanation=f"Host {src_ip} contacted {len(unique_ports)} distinct ports within 30 seconds. Indicates active reconnaissance port scanning.",
                    recommended_action="Verify if scanning host is authorized security scanner; otherwise block IP.",
                    technique_id="T1046"
                )
                self.port_accesses[src_ip].clear()

    def trigger_alert(self, threat_name, category, severity, source_ip, username, explanation, recommended_action, technique_id):
        """Constructs alert model with MITRE metadata and triggers SOAR playbooks."""
        mitre_meta = get_mitre_info(technique_id)
        mitre_str = f"{mitre_meta['technique_id']} - {mitre_meta['technique_name']} ({mitre_meta['tactic']})"

        alert_id = f"ALT-{int(time.time()*1000)}-{random.randint(100,999)}"
        alert = {
            "alert_id": alert_id,
            "threat_name": threat_name,
            "category": category,
            "severity": severity,
            "source_ip": source_ip,
            "username": username,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "iso_time": datetime.now().isoformat(),
            "explanation": explanation,
            "recommended_action": recommended_action,
            "mitre_technique": mitre_str,
            "status": "NEW"
        }
        
        # 1. Save Alert to SQLite Database
        insert_alert(alert)
        print(f"[🚨 ALERT TRIGGERED] [{severity}] {threat_name} - Source: {source_ip} - MITRE: {mitre_str}")

        # 2. Trigger SOAR Automation Engine Playbooks
        SOAREngine.evaluate_alert(alert)
