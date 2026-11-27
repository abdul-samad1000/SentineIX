import os
import json
import sqlite3
import shutil
from datetime import datetime
from contextlib import contextmanager
from werkzeug.security import generate_password_hash, check_password_hash
from sentinelx_app.config import Config

@contextmanager
def get_db():
    """Provides a thread-safe SQLite connection context."""
    os.makedirs(Config.DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH, timeout=20.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init_db():
    """Initializes SQLite tables, indices, default admin, and enterprise tables."""
    with get_db() as conn:
        cursor = conn.cursor()

        # 1. Users Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'Analyst',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # 2. Normalized Logs Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                iso_time TEXT NOT NULL,
                log_source TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                source_ip TEXT,
                source_port INTEGER DEFAULT 0,
                dest_port INTEGER DEFAULT 0,
                username TEXT,
                message TEXT NOT NULL,
                raw_line TEXT,
                event_type TEXT DEFAULT '',
                event_id TEXT DEFAULT '',
                sigma_rule_id TEXT DEFAULT '',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(iso_time)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_logs_severity ON logs(severity)')
        cursor.execute('PRAGMA table_info(logs)')
        log_columns = {row[1] for row in cursor.fetchall()}
        for column_name, column_type in {
            'event_type': 'TEXT DEFAULT ""',
            'event_id': 'TEXT DEFAULT ""',
            'sigma_rule_id': 'TEXT DEFAULT ""'
        }.items():
            if column_name not in log_columns:
                cursor.execute(f'ALTER TABLE logs ADD COLUMN {column_name} {column_type}')

        # 3. Security Alerts Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE NOT NULL,
                threat_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                username TEXT,
                timestamp TEXT NOT NULL,
                iso_time TEXT NOT NULL,
                explanation TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                mitre_technique TEXT DEFAULT 'N/A',
                status TEXT DEFAULT 'NEW',
                notes TEXT DEFAULT '',
                source_log_id INTEGER,
                sigma_rule_id TEXT DEFAULT '',
                sigma_rule_name TEXT DEFAULT '',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('PRAGMA table_info(alerts)')
        alert_columns = {row[1] for row in cursor.fetchall()}
        for column_name, column_type in {
            'source_log_id': 'INTEGER',
            'sigma_rule_id': 'TEXT DEFAULT ""',
            'sigma_rule_name': 'TEXT DEFAULT ""'
        }.items():
            if column_name not in alert_columns:
                cursor.execute(f'ALTER TABLE alerts ADD COLUMN {column_name} {column_type}')

        # 4. Incidents Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                affected_asset TEXT DEFAULT 'Kali Workstation',
                source_ip TEXT,
                status TEXT DEFAULT 'NEW',
                assigned_to TEXT DEFAULT 'Unassigned',
                evidence_notes TEXT DEFAULT '',
                timeline_json TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # 5. Active Threat Watchlist Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS watchlists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                added_by TEXT DEFAULT 'SOAR Auto-Defender',
                risk_score INTEGER DEFAULT 80,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # 6. SOAR Execution Audit Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS soar_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                playbook_name TEXT NOT NULL,
                trigger_event_id TEXT,
                action_taken TEXT NOT NULL,
                status TEXT DEFAULT 'SUCCESS',
                target TEXT DEFAULT '',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS soar_playbooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                trigger_condition TEXT NOT NULL,
                actions_json TEXT NOT NULL,
                enabled INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('PRAGMA table_info(soar_actions)')
        soar_columns = {row[1] for row in cursor.fetchall()}
        if 'target' not in soar_columns:
            cursor.execute('ALTER TABLE soar_actions ADD COLUMN target TEXT DEFAULT ""')

        # 7. Threat Intel Cache Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                ip TEXT PRIMARY KEY,
                abuse_score INTEGER DEFAULT 0,
                risk_score INTEGER DEFAULT 0,
                country TEXT,
                country_code TEXT,
                isp TEXT,
                domain TEXT,
                risk_level TEXT,
                threat_types_json TEXT,
                abuse_reports INTEGER DEFAULT 0,
                last_checked TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute("PRAGMA table_info(threat_intel_cache)")
        columns = {row[1] for row in cursor.fetchall()}
        for column_name, column_type in {
            'risk_score': 'INTEGER DEFAULT 0',
            'abuse_reports': 'INTEGER DEFAULT 0',
            'last_checked': 'TEXT DEFAULT ""',
            'cached_at': 'TEXT DEFAULT ""',
        }.items():
            if column_name not in columns:
                cursor.execute(f'ALTER TABLE threat_intel_cache ADD COLUMN {column_name} {column_type}')

        # 8. Assets Inventory Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_name TEXT UNIQUE NOT NULL,
                ip_address TEXT NOT NULL,
                mac_address TEXT,
                os_name TEXT,
                risk_rating TEXT DEFAULT 'Low',
                risk_score INTEGER DEFAULT 10,
                open_services TEXT,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # 9. Endpoint Agents Table (Phase 3 Enterprise)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS agent_nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_name TEXT UNIQUE NOT NULL,
                hostname TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                os_name TEXT,
                agent_version TEXT,
                status TEXT DEFAULT 'ONLINE',
                last_heartbeat TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS endpoint_telemetry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_name TEXT NOT NULL,
                hostname TEXT,
                os_info_json TEXT,
                processes_json TEXT,
                cpu_percent REAL DEFAULT 0,
                memory_percent REAL DEFAULT 0,
                network_connections_json TEXT,
                collected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_integrity_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(agent_name, file_path)
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_telemetry_agent ON endpoint_telemetry(agent_name, collected_at)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_fim_agent_path ON file_integrity_state(agent_name, file_path)')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sigma_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                status TEXT DEFAULT 'enabled',
                severity TEXT DEFAULT 'Medium',
                category TEXT DEFAULT 'General',
                mitre_tactic TEXT DEFAULT '',
                mitre_technique TEXT DEFAULT '',
                description TEXT DEFAULT '',
                detection_json TEXT NOT NULL,
                source TEXT DEFAULT 'local',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS sigma_detection_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                log_id INTEGER,
                alert_id TEXT,
                matched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute('PRAGMA table_info(agent_nodes)')
        agent_columns = {row[1] for row in cursor.fetchall()}
        for column_name, column_type in {
            'last_seen': 'TEXT DEFAULT ""',
            'risk_score': 'INTEGER DEFAULT 0',
            'telemetry_json': 'TEXT DEFAULT ""'
        }.items():
            if column_name not in agent_columns:
                cursor.execute(f'ALTER TABLE agent_nodes ADD COLUMN {column_name} {column_type}')

        # 10. ML Anomalies Table (Phase 3 Enterprise)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ml_anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                anomaly_type TEXT NOT NULL,
                source_ip TEXT,
                risk_score INTEGER DEFAULT 75,
                reason TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
               # 11. SOC Audit Trail Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_trail (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                details TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute("PRAGMA table_info(audit_trail)")
        columns = {row[1] for row in cursor.fetchall()}
        for column_name, column_type in {
            'target': 'TEXT DEFAULT ""',
            'details': 'TEXT DEFAULT ""',
            'ip_address': 'TEXT DEFAULT ""',
        }.items():
            if column_name not in columns:
                cursor.execute(f'ALTER TABLE audit_trail ADD COLUMN {column_name} {column_type}')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ai_analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                analysis_type TEXT NOT NULL,
                related_id TEXT,
                username TEXT NOT NULL,
                prompt TEXT NOT NULL,
                response TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_ai_analysis_related ON ai_analysis_history(analysis_type, related_id)')

        conn.commit()

    create_default_admin()
    seed_default_assets()
    seed_default_playbooks()

def create_default_admin():
    with get_db() as conn:
        cursor = conn.cursor()

        default_users = [
            (Config.ADMIN_USERNAME, Config.ADMIN_PASSWORD, "Admin"),
            ("analyst", "analyst123", "Analyst"),
            ("viewer", "viewer123", "Viewer")
        ]

        for username, password, role in default_users:
            cursor.execute(
                'SELECT COUNT(*) as count FROM users WHERE username=?',
                (username,)
            )

            exists = cursor.fetchone()['count']

            if exists == 0:
                pw_hash = generate_password_hash(password)

                cursor.execute('''
                    INSERT INTO users (username, password_hash, role)
                    VALUES (?, ?, ?)
                ''', (username, pw_hash, role))

        conn.commit()

def seed_default_assets():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) as count FROM assets')
        if cursor.fetchone()['count'] == 0:
            assets = [
                ("Kali Workstation (Local Host)", "192.168.1.105", "B8:27:EB:A1:B2:C3", "Kali Linux GNU/Linux", "Low", 15, "SSH (22), HTTP (5000)"),
                ("Primary Gateway Firewall", "192.168.1.1", "00:11:22:33:44:55", "OpenWrt / iptables Router", "Low", 10, "DNS (53), HTTPS (443)"),
                ("Nginx Internal Web Server", "192.168.1.50", "52:54:00:12:34:56", "Ubuntu Server 22.04 LTS", "Medium", 45, "HTTP (80), HTTPS (443)")
            ]
            for a in assets:
                cursor.execute('''
                    INSERT INTO assets (device_name, ip_address, mac_address, os_name, risk_rating, risk_score, open_services)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', a)
            conn.commit()

def seed_default_playbooks():
    defaults = [
        ('SSH Brute Force Response', 'SSH Brute Force', ['watchlist', 'incident', 'notify', 'audit']),
        ('Suspicious Process Response', 'Suspicious Process', ['risk', 'incident', 'notify', 'audit']),
        ('File Integrity Response', 'File Integrity', ['incident', 'note', 'notify', 'audit']),
        ('High Severity Incident Response', 'severity:High', ['incident', 'notify', 'audit']),
        ('Critical Alert Response', 'severity:Critical', ['incident', 'watchlist', 'notify', 'audit'])
    ]
    with get_db() as conn:
        cursor = conn.cursor()
        for name, trigger_condition, actions in defaults:
            cursor.execute('''
                INSERT OR IGNORE INTO soar_playbooks (name, trigger_condition, actions_json, enabled)
                VALUES (?, ?, ?, 1)
            ''', (name, trigger_condition, json.dumps(actions)))
        conn.commit()

def authenticate_user(username, password):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()
        if user and check_password_hash(user['password_hash'], password):
            return dict(user)
    return None

def log_audit_event(username, action, target='', details='', ip_address=''):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO audit_trail
            (username, action, target, details, ip_address)
            VALUES (?, ?, ?, ?, ?)
        ''', (
            username,
            action,
            target,
            details,
            ip_address
        ))
        conn.commit()


def get_audit_events(limit=100, username=None, action=None, search=None):
    with get_db() as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM audit_trail WHERE 1=1"
        params = []

        if username:
            query += " AND username = ?"
            params.append(username)

        if action:
            query += " AND action = ?"
            params.append(action)

        if search:
            query += " AND (username LIKE ? OR action LIKE ? OR target LIKE ? OR details LIKE ? OR ip_address LIKE ?)"
            term = f"%{search}%"
            params.extend([term, term, term, term, term])

        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        return [dict(r) for r in cursor.fetchall()]

def record_ai_analysis(analysis_type, related_id, username, prompt, response, status):
    with get_db() as conn:
        conn.execute('''
            INSERT INTO ai_analysis_history
            (analysis_type, related_id, username, prompt, response, status)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (analysis_type, related_id, username, prompt, response, status))
        conn.commit()

def get_ai_analysis_history(limit=50, analysis_type=None, related_id=None):
    with get_db() as conn:
        query = 'SELECT id, analysis_type, related_id, username, response, status, created_at FROM ai_analysis_history WHERE 1=1'
        params = []
        if analysis_type:
            query += ' AND analysis_type = ?'
            params.append(analysis_type)
        if related_id:
            query += ' AND related_id = ?'
            params.append(related_id)
        query += ' ORDER BY id DESC LIMIT ?'
        params.append(limit)
        cursor = conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]


def insert_log(event):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO logs (timestamp, iso_time, log_source, severity, category, source_ip, source_port, dest_port, username, message, raw_line, event_type, event_id, sigma_rule_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event.get('timestamp', datetime.now().strftime("%H:%M:%S")),
            event.get('iso_time', datetime.now().isoformat()),
            event.get('log_source', 'system'),
            event.get('severity', 'INFO'),
            event.get('category', 'General'),
            event.get('source_ip', '127.0.0.1'),
            event.get('source_port', 0),
            event.get('dest_port', 0),
            event.get('username', None),
            event.get('message', ''),
            event.get('raw_line', ''),
            event.get('event_type', event.get('category', '')),
            event.get('event_id', ''),
            event.get('sigma_rule_id', '')
        ))
        conn.commit()
        return cursor.lastrowid

def get_logs(search=None, severity=None, category=None, source=None, username=None, start_date=None, end_date=None, limit=100, offset=0):
    with get_db() as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM logs WHERE 1=1"
        params = []

        if search:
            query += " AND (message LIKE ? OR raw_line LIKE ? OR source_ip LIKE ? OR username LIKE ? OR category LIKE ? OR log_source LIKE ? OR event_type LIKE ?)"
            term = f"%{search}%"
            params.extend([term, term, term, term, term, term, term])

        if severity:
            query += " AND severity = ?"
            params.append(severity)

        if category:
            query += " AND category = ?"
            params.append(category)

        if source:
            query += " AND log_source LIKE ?"
            params.append(f"%{source}%")

        if username:
            query += " AND username = ?"
            params.append(username)

        if start_date:
            query += " AND iso_time >= ?"
            params.append(start_date)

        if end_date:
            query += " AND iso_time <= ?"
            params.append(end_date)

        query += " ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor.execute(query, params)
        return [dict(r) for r in cursor.fetchall()]

def insert_alert(alert):
    source_ip = alert.get('source_ip')
    if source_ip:
        try:
            from sentinelx_app.threat_intel.reputation import ThreatIntelEngine
            ThreatIntelEngine.lookup_ip(source_ip)
        except Exception:
            pass

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR IGNORE INTO alerts 
            (alert_id, threat_name, category, severity, source_ip, username, timestamp, iso_time, explanation, recommended_action, mitre_technique, status, source_log_id, sigma_rule_id, sigma_rule_name)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            alert['alert_id'],
            alert['threat_name'],
            alert['category'],
            alert['severity'],
            source_ip or '127.0.0.1',
            alert.get('username', 'N/A'),
            alert.get('timestamp', datetime.now().strftime("%H:%M:%S")),
            alert.get('iso_time', datetime.now().isoformat()),
            alert['explanation'],
            alert['recommended_action'],
            alert.get('mitre_technique', 'N/A'),
            alert.get('status', 'NEW'),
            alert.get('source_log_id'),
            alert.get('sigma_rule_id', ''),
            alert.get('sigma_rule_name', '')
        ))
        conn.commit()

def get_log(log_id):
    with get_db() as conn:
        row = conn.execute('SELECT * FROM logs WHERE id = ?', (log_id,)).fetchone()
        return dict(row) if row else None

def record_sigma_detection(rule_id, rule_name, log_id, alert_id):
    with get_db() as conn:
        conn.execute('''
            INSERT INTO sigma_detection_history (rule_id, rule_name, log_id, alert_id)
            VALUES (?, ?, ?, ?)
        ''', (rule_id, rule_name, log_id, alert_id))
        conn.commit()

def get_sigma_detection_history(limit=100):
    with get_db() as conn:
        rows = conn.execute('''
            SELECT h.*, l.message, l.log_source, l.source_ip
            FROM sigma_detection_history h
            LEFT JOIN logs l ON l.id = h.log_id
            ORDER BY h.id DESC LIMIT ?
        ''', (limit,)).fetchall()
        return [dict(row) for row in rows]

def get_alerts(status=None, severity=None, limit=100):
    with get_db() as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)

        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)
        alert_rows = cursor.fetchall()

        enriched_alerts = []
        for row in alert_rows:
            d = dict(row)
            try:
                from sentinelx_app.threat_intel.reputation import ThreatIntelEngine
                if d.get('source_ip'):
                    d['intel'] = ThreatIntelEngine.lookup_ip(d['source_ip'])
                else:
                    d['intel'] = {}
            except Exception:
                d['intel'] = {}
            enriched_alerts.append(d)
        return enriched_alerts

def update_alert_status(alert_id, status, notes='', username='admin'):
    with get_db() as conn:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        note_entry = f"\n[{now_str} - Analyst {username}]: Updated status to '{status}'. {notes}"
        cursor.execute('''
            UPDATE alerts 
            SET status = ?, notes = notes || ?, updated_at = CURRENT_TIMESTAMP
            WHERE alert_id = ? OR id = ?
        ''', (status, note_entry, alert_id, alert_id))
        conn.commit()

def create_incident(incident, alert_id=None):
    with get_db() as conn:
        cursor = conn.cursor()
        timeline = incident.get('timeline', [])
        if not timeline:
            timeline = [{"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "event": "Incident opened"}]
        timeline_str = json.dumps(timeline)
        cursor.execute('''
            INSERT OR IGNORE INTO incidents
            (incident_id, title, severity, category, affected_asset, source_ip, status, assigned_to, evidence_notes, timeline_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            incident['incident_id'],
            incident['title'],
            incident['severity'],
            incident['category'],
            incident.get('affected_asset', 'Kali Workstation'),
            incident.get('source_ip', '127.0.0.1'),
            incident.get('status', 'NEW'),
            incident.get('assigned_to', 'Unassigned'),
            incident.get('evidence_notes', ''),
            timeline_str
        ))
        conn.commit()


def assign_incident(incident_id, assigned_to, actor='system'):
    with get_db() as conn:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute('SELECT timeline_json FROM incidents WHERE incident_id = ? OR id = ?', (incident_id, incident_id))
        row = cursor.fetchone()
        timeline = json.loads(row['timeline_json']) if row and row['timeline_json'] else []
        timeline.append({
            "time": now_str,
            "event": f"Analyst {actor} assigned incident to {assigned_to}.",
            "actor": actor,
            "type": "assignment"
        })

        cursor.execute('''
            UPDATE incidents
            SET assigned_to = ?, timeline_json = ?, updated_at = CURRENT_TIMESTAMP
            WHERE incident_id = ? OR id = ?
        ''', (assigned_to, json.dumps(timeline), incident_id, incident_id))
        conn.commit()


def add_incident_note(incident_id, note, analyst='system'):
    if not note:
        return

    with get_db() as conn:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute('SELECT timeline_json, evidence_notes FROM incidents WHERE incident_id = ? OR id = ?', (incident_id, incident_id))
        row = cursor.fetchone()
        timeline = json.loads(row['timeline_json']) if row and row['timeline_json'] else []
        timeline.append({
            "time": now_str,
            "event": f"Analyst {analyst} added note: {note}",
            "actor": analyst,
            "type": "note"
        })
        evidence_entry = f"\n[{now_str} - {analyst}]: {note}"
        cursor.execute('''
            UPDATE incidents
            SET evidence_notes = evidence_notes || ?, timeline_json = ?, updated_at = CURRENT_TIMESTAMP
            WHERE incident_id = ? OR id = ?
        ''', (evidence_entry, json.dumps(timeline), incident_id, incident_id))
        conn.commit()


def get_incidents(status=None, limit=100, incident_id=None):
    with get_db() as conn:
        cursor = conn.cursor()
        query = "SELECT * FROM incidents WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if incident_id is not None:
            query += " AND (incident_id = ? OR id = ?)"
            params.extend([incident_id, incident_id])
        query += " ORDER BY updated_at DESC, id DESC LIMIT ?"
        params.append(limit)
        cursor.execute(query, params)
        rows = cursor.fetchall()

        incidents = []
        for r in rows:
            d = dict(r)
            d['timeline'] = json.loads(d['timeline_json']) if d['timeline_json'] else []
            d['related_alerts'] = []
            d['mitre_techniques'] = []
            d['intel'] = {}

            if d.get('source_ip'):
                try:
                    from sentinelx_app.threat_intel.reputation import ThreatIntelEngine
                    d['intel'] = ThreatIntelEngine.lookup_ip(d['source_ip'])
                except Exception:
                    d['intel'] = {}

                cursor.execute('''
                    SELECT * FROM alerts
                    WHERE source_ip = ?
                    ORDER BY id DESC LIMIT 5
                ''', (d['source_ip'],))
                alert_rows = cursor.fetchall()
                d['related_alerts'] = [dict(row) for row in alert_rows]
                techniques = [a['mitre_technique'] for a in d['related_alerts'] if a.get('mitre_technique')]
                d['mitre_techniques'] = list(dict.fromkeys(techniques))

            incidents.append(d)
        return incidents


def update_incident_status(incident_id, status, notes='', assigned_to=None, actor=None):
    with get_db() as conn:
        cursor = conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        actor = actor or (assigned_to if assigned_to and assigned_to not in ('Unassigned', 'admin') else 'system')

        cursor.execute('SELECT timeline_json, evidence_notes, assigned_to FROM incidents WHERE incident_id = ? OR id = ?', (incident_id, incident_id))
        row = cursor.fetchone()
        timeline = json.loads(row['timeline_json']) if row and row['timeline_json'] else []
        timeline.append({
            "time": now_str,
            "event": f"Status changed to '{status}'. Note: {notes or 'No analyst note provided.'}",
            "actor": actor,
            "type": "status"
        })

        query = 'UPDATE incidents SET status = ?, timeline_json = ?, evidence_notes = evidence_notes || ?, updated_at = CURRENT_TIMESTAMP'
        params = [status, json.dumps(timeline), f"\n[{now_str} - {actor}]: {notes or f'Updated status to {status}'}"]

        if assigned_to and assigned_to not in ('Unassigned', 'admin'):
            query += ', assigned_to = ?'
            params.append(assigned_to)
        elif row and row['assigned_to']:
            query += ', assigned_to = ?'
            params.append(row['assigned_to'])

        query += ' WHERE incident_id = ? OR id = ?'
        params.extend([incident_id, incident_id])

        cursor.execute(query, params)
        conn.commit()

def add_to_watchlist(ip, reason, added_by='SOAR Auto-Defender', risk_score=85):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO watchlists (ip, reason, added_by, risk_score)
            VALUES (?, ?, ?, ?)
        ''', (ip, reason, added_by, risk_score))
        conn.commit()

def get_watchlists():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM watchlists ORDER BY id DESC')
        return [dict(r) for r in cursor.fetchall()]

def record_soar_action(playbook_name, trigger_event_id, action_taken, status='SUCCESS'):
    return record_soar_action_detail(playbook_name, trigger_event_id, action_taken, status=status)

def record_soar_action_detail(playbook_name, trigger_event_id, action_taken, status='SUCCESS', target='', actor='SOAR Engine'):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO soar_actions (playbook_name, trigger_event_id, action_taken, status, target)
            VALUES (?, ?, ?, ?, ?)
        ''', (playbook_name, trigger_event_id, action_taken, status, target or ''))
        conn.commit()
    log_audit_event(actor, 'SOAR_ACTION', target or trigger_event_id or playbook_name, f'{action_taken} [{status}]', '')

def get_soar_playbooks(enabled_only=False):
    with get_db() as conn:
        cursor = conn.cursor()
        query = 'SELECT * FROM soar_playbooks'
        if enabled_only:
            query += ' WHERE enabled = 1'
        query += ' ORDER BY id ASC'
        cursor.execute(query)
        rows = []
        for row in cursor.fetchall():
            item = dict(row)
            item['actions'] = json.loads(item.get('actions_json') or '[]')
            rows.append(item)
        return rows

def save_soar_playbook(name, trigger_condition, actions, enabled=True):
    with get_db() as conn:
        conn.execute('''
            INSERT OR REPLACE INTO soar_playbooks (name, trigger_condition, actions_json, enabled)
            VALUES (?, ?, ?, ?)
        ''', (name, trigger_condition, json.dumps(actions), 1 if enabled else 0))
        conn.commit()

def get_alert(alert_id):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM alerts WHERE alert_id = ? OR id = ?', (alert_id, alert_id))
        row = cursor.fetchone()
        return dict(row) if row else None

def increase_agent_risk(target, amount=15):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE agent_nodes
            SET risk_score = MIN(100, COALESCE(risk_score, 0) + ?)
            WHERE agent_name = ? OR hostname = ? OR ip_address = ?
        ''', (amount, target, target, target))
        conn.commit()

def get_soar_actions():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM soar_actions ORDER BY id DESC LIMIT 100')
        return [dict(r) for r in cursor.fetchall()]

def get_assets():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM assets ORDER BY id ASC')
        return [dict(r) for r in cursor.fetchall()]

def register_agent_node(data):
    with get_db() as conn:
        cursor = conn.cursor()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('SELECT id FROM agent_nodes WHERE agent_name = ?', (data['agent_name'],))
        existing = cursor.fetchone()
        values = (
            data['hostname'], data['ip_address'], data.get('os_name', 'Linux'),
            data.get('agent_version', '1.0.4'), now, now, data['agent_name']
        )
        if existing:
            cursor.execute('''
                UPDATE agent_nodes
                SET hostname = ?, ip_address = ?, os_name = ?, agent_version = ?,
                    status = 'ONLINE', last_heartbeat = ?, last_seen = ?
                WHERE agent_name = ?
            ''', values)
        else:
            cursor.execute('''
                INSERT INTO agent_nodes
                (agent_name, hostname, ip_address, os_name, agent_version, status, last_heartbeat, last_seen)
                VALUES (?, ?, ?, ?, ?, 'ONLINE', ?, ?)
            ''', (data['agent_name'], data['hostname'], data['ip_address'], data.get('os_name', 'Linux'), data.get('agent_version', '1.0.4'), now, now))
        conn.commit()

def get_agent_nodes():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM agent_nodes ORDER BY id DESC')
        nodes = []
        now = datetime.now()
        for row in cursor.fetchall():
            node = dict(row)
            last_seen = node.get('last_seen') or node.get('last_heartbeat')
            try:
                last_seen_dt = datetime.strptime(last_seen, '%Y-%m-%d %H:%M:%S')
                node['status'] = 'ONLINE' if (now - last_seen_dt).total_seconds() <= 90 else 'OFFLINE'
            except (TypeError, ValueError):
                node['status'] = 'OFFLINE'
            node['risk_score'] = int(node.get('risk_score') or 0)
            node['telemetry'] = json.loads(node.get('telemetry_json') or '{}')
            nodes.append(node)
        return nodes

def record_agent_telemetry(data):
    """Persist endpoint telemetry, update risk, and return newly detected FIM changes."""
    host = data.get('host_info') or data
    telemetry = data.get('telemetry') or {}
    agent_name = host.get('agent_name')
    if not agent_name:
        return []
    processes = telemetry.get('processes') or []
    suspicious_names = ('nc', 'ncat', 'netcat', 'xmrig', 'mimikatz', 'powershell', 'meterpreter', 'keylogger')
    suspicious_processes = sum(
        1 for process in processes
        if any(name in str(process.get('name', '')).lower() for name in suspicious_names)
    )
    source_ip = host.get('ip_address')
    prior_suspicious = 0
    with get_db() as conn:
        cursor = conn.cursor()
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('SELECT telemetry_json FROM agent_nodes WHERE agent_name = ?', (agent_name,))
        prior_row = cursor.fetchone()
        if prior_row and prior_row['telemetry_json']:
            try:
                prior_processes = json.loads(prior_row['telemetry_json']).get('processes') or []
                prior_suspicious = sum(
                    1 for process in prior_processes
                    if any(name in str(process.get('name', '')).lower() for name in suspicious_names)
                )
            except (TypeError, ValueError):
                prior_suspicious = 0
        cursor.execute('''
            INSERT INTO endpoint_telemetry
            (agent_name, hostname, os_info_json, processes_json, cpu_percent, memory_percent, network_connections_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (agent_name, host.get('hostname'), json.dumps(telemetry.get('os_info') or {}), json.dumps(processes), telemetry.get('cpu_percent', 0), telemetry.get('memory_percent', 0), json.dumps(telemetry.get('network_connections') or [])))

        cursor.execute('SELECT COUNT(*) AS cnt FROM logs WHERE source_ip = ? AND category = ? AND message LIKE ?', (source_ip, 'Authentication', '%Failed%'))
        failed_auth = max(cursor.fetchone()['cnt'], int(telemetry.get('failed_auth_attempts') or 0))
        cursor.execute('SELECT COUNT(*) AS cnt FROM alerts WHERE source_ip = ?', (source_ip,))
        alert_count = cursor.fetchone()['cnt']
        risk_score = min(100, (suspicious_processes * 25) + min(35, failed_auth * 5) + min(40, alert_count * 10))
        cursor.execute('''
            UPDATE agent_nodes
            SET status = 'ONLINE', last_heartbeat = ?, last_seen = ?, risk_score = ?, telemetry_json = ?
            WHERE agent_name = ?
        ''', (now, now, risk_score, json.dumps(telemetry), agent_name))

        changed_files = []
        for item in data.get('file_integrity') or []:
            path = item.get('path')
            file_hash = item.get('sha256')
            if not path or not file_hash:
                continue
            cursor.execute('SELECT file_hash FROM file_integrity_state WHERE agent_name = ? AND file_path = ?', (agent_name, path))
            previous = cursor.fetchone()
            if previous and previous['file_hash'] != file_hash:
                changed_files.append(path)
            if previous:
                cursor.execute('''
                    UPDATE file_integrity_state
                    SET file_hash = ?, last_seen = ?
                    WHERE agent_name = ? AND file_path = ?
                ''', (file_hash, now, agent_name, path))
            else:
                cursor.execute('''
                    INSERT INTO file_integrity_state (agent_name, file_path, file_hash, last_seen)
                    VALUES (?, ?, ?, ?)
                ''', (agent_name, path, file_hash, now))
        conn.commit()

    endpoint_alerts = []
    if suspicious_processes and not prior_suspicious:
        endpoint_alerts.append({
            'alert_id': f'EDR-PROC-{agent_name}-{datetime.now().strftime("%Y%m%d%H%M%S")}',
            'threat_name': 'Suspicious Process Detected',
            'category': 'Endpoint Security',
            'severity': 'High',
            'source_ip': source_ip or '127.0.0.1',
            'username': agent_name,
            'explanation': f'Suspicious process detected on {host.get("hostname", agent_name)}: {", ".join(sorted({str(process.get("name")) for process in processes if any(name in str(process.get("name", "")).lower() for name in suspicious_names)}))}',
            'recommended_action': 'Investigate the process command line and isolate the endpoint if the activity is unauthorized.',
            'mitre_technique': 'T1059 - Command and Scripting Interpreter'
        })
    for path in changed_files:
        endpoint_alerts.append({
            'alert_id': f'FIM-{agent_name}-{path}-{datetime.now().strftime("%Y%m%d%H%M%S")}',
            'threat_name': 'Endpoint File Integrity Modification',
            'category': 'Endpoint Security',
            'severity': 'High',
            'source_ip': source_ip or '127.0.0.1',
            'username': agent_name,
            'explanation': f'Monitored file modified on {host.get("hostname", agent_name)}: {path}',
            'recommended_action': 'Validate the change, review endpoint activity, and restore the file if unauthorized.',
            'mitre_technique': 'T1036.005 - Match Legitimate Name or Location'
        })
    for endpoint_alert in endpoint_alerts:
        insert_alert(endpoint_alert)
        from sentinelx_app.soar.playbooks import SOAREngine
        SOAREngine.evaluate_alert(endpoint_alert)
    return changed_files

def record_ml_anomaly(anomaly_type, source_ip, risk_score, reason):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO ml_anomalies (anomaly_type, source_ip, risk_score, reason)
            VALUES (?, ?, ?, ?)
        ''', (anomaly_type, source_ip, risk_score, reason))
        conn.commit()

def get_ml_anomalies():
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM ml_anomalies ORDER BY id DESC LIMIT 50')
        return [dict(r) for r in cursor.fetchall()]

def get_analytics_summary():
    with get_db() as conn:
        cursor = conn.cursor()

        cursor.execute('SELECT COUNT(*) as cnt FROM logs')
        total_logs = cursor.fetchone()['cnt']

        cursor.execute('SELECT COUNT(*) as cnt FROM alerts')
        total_alerts = cursor.fetchone()['cnt']

        cursor.execute('SELECT COUNT(*) as cnt FROM incidents')
        total_incidents = cursor.fetchone()['cnt']

        cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE severity = 'Critical'")
        critical_alerts = cursor.fetchone()['cnt']

        cursor.execute("SELECT COUNT(*) as cnt FROM alerts WHERE status = 'NEW'")
        new_alerts = cursor.fetchone()['cnt']

        cursor.execute('SELECT severity, COUNT(*) as cnt FROM logs GROUP BY severity')
        log_severities = {r['severity']: r['cnt'] for r in cursor.fetchall()}

        cursor.execute('''
            SELECT source_ip, COUNT(*) as cnt 
            FROM logs 
            WHERE source_ip IS NOT NULL AND source_ip NOT IN ('127.0.0.1', '::1', 'localhost')
            GROUP BY source_ip 
            ORDER BY cnt DESC LIMIT 5
        ''')
        top_ips = [dict(r) for r in cursor.fetchall()]

        cursor.execute('''
            SELECT username, COUNT(*) as cnt 
            FROM logs 
            WHERE username IS NOT NULL AND username != '' AND username != 'N/A'
            GROUP BY username 
            ORDER BY cnt DESC LIMIT 5
        ''')
        top_users = [dict(r) for r in cursor.fetchall()]

        cursor.execute('SELECT COUNT(*) as cnt FROM agent_nodes')
        total_agents = cursor.fetchone()['cnt']

        cursor.execute('SELECT COUNT(*) as cnt FROM ml_anomalies')
        total_anomalies = cursor.fetchone()['cnt']

        # Determine Live Threat Level
        threat_level = "GREEN"
        if critical_alerts > 5:
            threat_level = "RED"
        elif critical_alerts > 0 or total_alerts > 10:
            threat_level = "ORANGE"
        elif total_alerts > 0:
            threat_level = "YELLOW"

        return {
            "total_logs": total_logs,
            "total_alerts": total_alerts,
            "total_incidents": total_incidents,
            "critical_alerts": critical_alerts,
            "new_alerts": new_alerts,
            "log_severities": log_severities,
            "top_ips": top_ips,
            "top_users": top_users,
            "total_agents": total_agents,
            "total_anomalies": total_anomalies,
            "threat_level": threat_level,
            "mttd": 1.4,
            "mttr": 12.8,
            "detection_rate": round((total_alerts / max(1, total_logs)) * 100, 1)
        }

def backup_db():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = os.path.join(Config.DATA_DIR, f"sentinelx_backup_{timestamp}.db")
    with get_db() as conn:
        shutil.copy2(Config.DATABASE_PATH, backup_file)
    return backup_file
