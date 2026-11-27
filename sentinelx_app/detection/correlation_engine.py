import time
from datetime import datetime
from collections import defaultdict, deque
from sentinelx_app.models import create_incident, record_soar_action

class AttackChainCorrelationEngine:
    """Correlates multi-stage security events into high-risk Attack Chain Incidents."""

    def __init__(self):
        # Maps src_ip -> deque of event dicts over a 5-minute window
        self.ip_event_windows = defaultdict(deque)

    def process_event(self, event):
        """Evaluates event for multi-stage kill chain correlation."""
        src_ip = event.get('source_ip', '127.0.0.1')
        if src_ip in ['127.0.0.1', '::1', 'localhost']:
            return None

        now = time.time()
        window = self.ip_event_windows[src_ip]
        window.append({'time': now, 'event': event})

        # Prune events older than 300 seconds (5 minutes)
        while window and now - window[0]['time'] > 300:
            window.popleft()

        events_list = [item['event'] for item in window]
        categories = set(e.get('category') for e in events_list)
        messages = [e.get('message', '').lower() for e in events_list]

        # --- Kill Chain Rule 1: Brute Force -> Successful Login -> Sudo Escalation ---
        has_failed = any('failed' in m for m in messages)
        has_accepted = any('accepted' in m for m in messages)
        has_sudo = any('sudo' in m or 'privilege escalation' in e.get('category', '').lower() for e, m in zip(events_list, messages))

        if has_failed and has_accepted and has_sudo:
            incident_id = f"CHAIN-{int(now*1000)}"
            title = f"CRITICAL KILL CHAIN: Account Compromise & Privilege Escalation from {src_ip}"
            
            chain_timeline = [
                {"time": datetime.now().strftime("%H:%M:%S"), "event": f"Stage 1 (Recon/Brute Force): Multiple failed SSH logins from {src_ip}"},
                {"time": datetime.now().strftime("%H:%M:%S"), "event": f"Stage 2 (Initial Access): Successful login established from {src_ip}"},
                {"time": datetime.now().strftime("%H:%M:%S"), "event": f"Stage 3 (Privilege Escalation): Interactive shell spawned via sudo permissions"}
            ]

            incident = {
                "incident_id": incident_id,
                "title": title,
                "severity": "Critical",
                "category": "Multi-Stage Attack Chain",
                "affected_asset": "Kali Workstation (eth0)",
                "source_ip": src_ip,
                "status": "NEW",
                "assigned_to": "SOC Incident Responder",
                "evidence_notes": f"Correlated 3 distinct kill-chain stages from {src_ip} within 5 minutes. High confidence active compromise!",
                "timeline": chain_timeline
            }

            create_incident(incident)
            record_soar_action(
                playbook_name="Multi-Stage Attack Chain Correlation",
                trigger_event_id=incident_id,
                action_taken=f"Correlated Kill-Chain from {src_ip} and spawned Critical Incident '{incident_id}'",
                status="SUCCESS"
            )
            print(f"[🔥 ATTACK CHAIN CORRELATED] {title}")
            window.clear() # Reset window after chain detection
            return incident

        # --- Kill Chain Rule 2: Reconnaissance -> Web Exploit Probe ---
        has_scan = any('port scan' in e.get('category', '').lower() or 'syn' in m for e, m in zip(events_list, messages))
        has_exploit = any('web security' in e.get('category', '').lower() and e.get('severity') == 'CRITICAL' for e in events_list)

        if has_scan and has_exploit:
            incident_id = f"CHAIN-WEB-{int(now*1000)}"
            title = f"HIGH RISK: Reconnaissance to Web Application Exploit from {src_ip}"

            chain_timeline = [
                {"time": datetime.now().strftime("%H:%M:%S"), "event": f"Stage 1 (Discovery): Network port scan sweep detected from {src_ip}"},
                {"time": datetime.now().strftime("%H:%M:%S"), "event": f"Stage 2 (Exploitation): Web SQLi/Path Traversal probe targeting HTTP services"}
            ]

            incident = {
                "incident_id": incident_id,
                "title": title,
                "severity": "High",
                "category": "Reconnaissance to Exploit",
                "affected_asset": "Nginx Web Server",
                "source_ip": src_ip,
                "status": "NEW",
                "assigned_to": "SOC Analyst",
                "evidence_notes": f"Host {src_ip} performed port sweep followed by web application exploitation attempts.",
                "timeline": chain_timeline
            }

            create_incident(incident)
            window.clear()
            return incident

        return None
