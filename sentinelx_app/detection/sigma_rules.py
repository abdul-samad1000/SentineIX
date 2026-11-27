"""
SentinelX - Sigma-Style Rule Engine & Management Framework
"""

import json
import re
import uuid

from sentinelx_app.models import get_db, get_logs, insert_alert, record_sigma_detection

DEFAULT_SIGMA_RULES = [
    {
        "rule_id": "SIGMA-001",
        "title": "SSH Credential Brute Force Attempt",
        "status": "enabled",
        "version": "1.2",
        "severity": "Critical",
        "category": "Authentication",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "description": "Detects multiple failed password attempts over a short timeframe indicating automated dictionary attacks.",
        "detection_logic": {
            "pattern": "Failed password",
            "threshold": 3,
            "window_seconds": 60
        },
        "response_action": "Spawn Incident & Add IP to Watchlist"
    },
    {
        "rule_id": "SIGMA-002",
        "title": "Invalid User Enumeration Probe",
        "status": "enabled",
        "version": "1.0",
        "severity": "High",
        "category": "Account Discovery",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1078",
        "description": "Detects attempts to log in as non-existent system user accounts.",
        "detection_logic": {
            "pattern": "invalid/non-existent username",
            "threshold": 1,
            "window_seconds": 30
        },
        "response_action": "Flag High Risk & Trigger Alert"
    },
    {
        "rule_id": "SIGMA-003",
        "title": "Interactive Shell Sudo Privilege Escalation",
        "status": "enabled",
        "version": "1.1",
        "severity": "Critical",
        "category": "Privilege Escalation",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548.003",
        "description": "Detects execution of interactive interpreters (python, bash, sh) via sudo permissions.",
        "detection_logic": {
            "pattern": "COMMAND=.*(python|bash|sh|pty|shadow)",
            "threshold": 1,
            "window_seconds": 10
        },
        "response_action": "Spawn Critical Incident & Audit Sudoers"
    },
    {
        "rule_id": "SIGMA-004",
        "title": "Web Application SQL Injection Injection Probe",
        "status": "enabled",
        "version": "1.3",
        "severity": "Critical",
        "category": "Initial Access",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "description": "Detects SQL Injection syntax (UNION SELECT) in HTTP request URIs.",
        "detection_logic": {
            "pattern": "UNION SELECT|OR 1=1|--",
            "threshold": 1,
            "window_seconds": 10
        },
        "response_action": "Block Origin IP in iptables"
    },
    {
        "rule_id": "SIGMA-005",
        "title": "Windows Event 4625 Failed Logon Sweep",
        "status": "enabled",
        "version": "1.0",
        "severity": "High",
        "category": "Windows Security",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "description": "Detects Windows Event ID 4625 (An account failed to log on).",
        "detection_logic": {
            "pattern": "EventID 4625|LogonType 10",
            "threshold": 3,
            "window_seconds": 60
        },
        "response_action": "Trigger Windows Security Alert"
    }
]

class SigmaRuleEngine:
    """Manages and evaluates Sigma-style detection rules."""

    @staticmethod
    def get_all_rules():
        with get_db() as conn:
            for rule in DEFAULT_SIGMA_RULES:
                conn.execute('''
                    INSERT OR IGNORE INTO sigma_rules
                    (rule_id, title, status, severity, category, mitre_tactic, mitre_technique, description, detection_json, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'built-in')
                ''', (rule['rule_id'], rule['title'], rule['status'], rule['severity'], rule['category'], rule['mitre_tactic'], rule['mitre_technique'], rule['description'], json.dumps(rule['detection_logic'])))
            conn.commit()
            rows = conn.execute('SELECT * FROM sigma_rules ORDER BY id ASC').fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item['detection_logic'] = json.loads(item.pop('detection_json'))
            item['response_action'] = item.pop('response_action', 'Generate analyst alert')
            result.append(item)
        return result

    @staticmethod
    def toggle_rule_status(rule_id, new_status):
        for r in DEFAULT_SIGMA_RULES:
            if r['rule_id'] == rule_id:
                r['status'] = new_status
                break
        with get_db() as conn:
            cursor = conn.execute('UPDATE sigma_rules SET status = ? WHERE rule_id = ?', (new_status, rule_id))
            conn.commit()
        return cursor.rowcount > 0

    @staticmethod
    def import_yaml(content, source='uploaded'):
        try:
            import yaml
            document = yaml.safe_load(content)
        except (ImportError, ValueError, TypeError) as exc:
            raise ValueError(f'Invalid Sigma YAML: {exc}') from exc
        if not isinstance(document, dict) or not document.get('title') or not document.get('detection'):
            raise ValueError('Sigma YAML requires title and detection fields')
        rule_id = document.get('id') or f"SIGMA-{uuid.uuid4().hex[:10].upper()}"
        logsource = document.get('logsource') or {}
        rule = {
            'rule_id': rule_id,
            'title': document['title'],
            'status': 'enabled',
            'severity': str(document.get('level', 'medium')).title(),
            'category': str(logsource.get('category') or 'General'),
            'mitre_tactic': str((document.get('tags') or [''])[0]),
            'mitre_technique': next((tag.split('.')[1] for tag in document.get('tags', []) if str(tag).startswith('attack.t')), ''),
            'description': document.get('description', ''),
            'detection_logic': document['detection'],
            'response_action': 'Generate analyst alert'
        }
        with get_db() as conn:
            conn.execute('''
                INSERT OR REPLACE INTO sigma_rules
                (rule_id, title, status, severity, category, mitre_tactic, mitre_technique, description, detection_json, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (rule['rule_id'], rule['title'], rule['status'], rule['severity'], rule['category'], rule['mitre_tactic'], rule['mitre_technique'], rule['description'], json.dumps(rule['detection_logic']), source))
            conn.commit()
        return rule

    @staticmethod
    def _matches(rule, log):
        detection = rule.get('detection_logic') or rule.get('detection') or {}
        haystack = ' '.join(str(log.get(field, '')) for field in ('message', 'raw_line', 'category', 'event_type', 'event_id')).lower()
        pattern = detection.get('pattern') if isinstance(detection, dict) else None
        if pattern:
            try:
                return re.search(str(pattern), haystack, re.IGNORECASE) is not None
            except re.error:
                return str(pattern).lower() in haystack
        selections = []
        if isinstance(detection, dict):
            condition = str(detection.get('condition', ''))
            for key, value in detection.items():
                if key == 'condition':
                    continue
                if isinstance(value, dict):
                    field_matches = []
                    for field, expected in value.items():
                        candidates = expected if isinstance(expected, list) else [expected]
                        actual = str(log.get(field, '')).lower()
                        field_matches.append(any(str(item).lower() in actual for item in candidates))
                    selections.append(all(field_matches))
                else:
                    values = value if isinstance(value, list) else [value]
                    selections.append(any(str(item).lower() in haystack for item in values))
            if selections:
                return all(selections) if ' and ' in condition.lower() else any(selections)
        return False

    @staticmethod
    def run_against_logs(limit=500):
        generated = []
        rules = [rule for rule in SigmaRuleEngine.get_all_rules() if rule.get('status') == 'enabled']
        logs = get_logs(limit=limit)
        for log in logs:
            for rule in rules:
                if not SigmaRuleEngine._matches(rule, log):
                    continue
                alert_id = f"SIGMA-{rule['rule_id']}-{log['id']}"
                alert = {
                    'alert_id': alert_id,
                    'threat_name': rule['title'],
                    'category': rule.get('category', 'Sigma Detection'),
                    'severity': rule.get('severity', 'Medium'),
                    'source_ip': log.get('source_ip'),
                    'username': log.get('username'),
                    'explanation': f"Sigma rule '{rule['title']}' matched stored log #{log['id']}: {log.get('message', '')}",
                    'recommended_action': 'Review the matched log and validate the detection with surrounding events.',
                    'mitre_technique': f"{rule.get('mitre_technique', '')} ({rule.get('mitre_tactic', '')})",
                    'source_log_id': log['id'],
                    'sigma_rule_id': rule['rule_id'],
                    'sigma_rule_name': rule['title']
                }
                insert_alert(alert)
                record_sigma_detection(rule['rule_id'], rule['title'], log['id'], alert_id)
                generated.append(alert_id)
        return generated
