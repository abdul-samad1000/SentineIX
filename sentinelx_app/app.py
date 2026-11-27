#!/usr/bin/env python3
"""
SentinelX - Enterprise SOC Monitoring & Threat Intelligence Platform
Main Flask Application & API Routes (Phase 3 Enterprise Upgrade)
"""

import os
import json
import time
import csv
import io
from functools import wraps
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response

from sentinelx_app.config import Config
from sentinelx_app.models import (
    log_audit_event,
    init_db, authenticate_user, get_logs, get_alerts, 
    update_alert_status, get_incidents, update_incident_status,
    get_watchlists, get_soar_actions, get_soar_playbooks, get_alert, get_log,
    get_sigma_detection_history,
    get_assets,
    get_agent_nodes, register_agent_node, record_agent_telemetry, get_ml_anomalies,
    get_analytics_summary, backup_db, insert_log, get_audit_events,
    assign_incident, add_incident_note, get_ai_analysis_history
)
from sentinelx_app.collector.log_watcher import LogCollector
from sentinelx_app.detection.engine import ThreatDetectionEngine
from sentinelx_app.detection.sigma_rules import SigmaRuleEngine
from sentinelx_app.threat_intel.reputation import ThreatIntelEngine
from sentinelx_app.soar.playbooks import SOAREngine
from sentinelx_app.ai.ai_engine import LocalAIEngine


def enrich_alert_with_threat_intel(alert):
    if not alert or not alert.get('source_ip'):
        return alert
    intel = ThreatIntelEngine.lookup_ip(alert['source_ip'])
    if intel:
        alert['intel'] = intel
    return alert
from sentinelx_app.network.scanner import NetworkMonitor
from sentinelx_app.reports.report_generator import ReportGenerator
from sentinelx_app.vulnerability.vuln_scanner import get_vulnerabilities

app = Flask(__name__)
app.config.from_object(Config)

# Initialize Database Schema & Seed Assets/Admin
init_db()

# Initialize Detection Engine & Log Collector
detection_engine = ThreatDetectionEngine()
log_collector = LogCollector(log_files=Config.LOG_FILES, detection_engine=detection_engine)
log_collector.start()

# Authentication & RBAC Decorators
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                return redirect(url_for('login'))
            user_role = session.get('role', 'Viewer')
            if user_role not in roles and 'Admin' not in user_role:
                return jsonify({"error": "Forbidden: Insufficient RBAC Permissions"}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def build_ai_soc_context():
    """Build bounded, read-only context for local advisory analysis."""
    return {
        'summary': get_analytics_summary(),
        'alerts': get_alerts(limit=50),
        'incidents': get_incidents(limit=25),
        'logs': get_logs(limit=50)
    }

# ==================== AUTH ROUTES ==================== #

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = authenticate_user(username, password)
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']

            log_audit_event(
                user['username'],
                "LOGIN_SUCCESS",
                "Authentication",
                "User logged into SentinelX",
                request.remote_addr
            )

            return redirect(url_for('dashboard'))

        log_audit_event(
            username or "unknown",
            "LOGIN_FAILED",
            "Authentication",
            "Invalid credentials",
            request.remote_addr
        )

        error = "Invalid username or password credentials."
        return render_template('login.html', error=error)

    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    if 'username' in session:
        log_audit_event(
            session['username'],
            "LOGOUT",
            "Authentication",
            "User logged out",
            request.remote_addr
        )

    session.clear()
    return redirect(url_for('login'))

# ==================== MAIN DASHBOARD & ENTERPRISE VIEWS ==================== #

@app.route('/')
@app.route('/dashboard')
@login_required
def dashboard():
    summary = get_analytics_summary()
    recent_alerts = get_alerts(limit=10)
    recent_incidents = get_incidents(limit=5)
    today = datetime.now().date().isoformat()
    top_threats = [alert for alert in get_alerts(limit=100) if str(alert.get('iso_time', '')).startswith(today)][:5]
    return render_template('dashboard.html', summary=summary, recent_alerts=recent_alerts, recent_incidents=recent_incidents, top_threats=top_threats)

@app.route('/sigma-rules')
@login_required
def sigma_rules():
    rules = SigmaRuleEngine.get_all_rules()
    return render_template('sigma_rules.html', rules=rules, detection_history=get_sigma_detection_history(limit=100))

@app.route('/api/sigma/import', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_sigma_import():
    uploaded = request.files.get('file')
    if not uploaded or not uploaded.filename:
        return jsonify({'success': False, 'error': 'A Sigma YAML file is required'}), 400
    try:
        rule = SigmaRuleEngine.import_yaml(uploaded.read().decode('utf-8'), uploaded.filename)
    except (UnicodeDecodeError, ValueError) as exc:
        return jsonify({'success': False, 'error': str(exc)}), 400
    log_audit_event(session.get('username', 'analyst'), 'SIGMA_IMPORT', rule['rule_id'], f"Imported Sigma rule {rule['title']}", request.remote_addr)
    return jsonify({'success': True, 'rule': rule})

@app.route('/api/sigma/run', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_sigma_run():
    alert_ids = SigmaRuleEngine.run_against_logs(limit=500)
    return jsonify({'success': True, 'generated_alerts': alert_ids, 'count': len(alert_ids)})

@app.route('/api/sigma/<rule_id>/explain/<int:log_id>', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_sigma_explain(rule_id, log_id):
    rule = next((item for item in SigmaRuleEngine.get_all_rules() if item.get('rule_id') == rule_id), None)
    log = get_log(log_id)
    if not rule or not log:
        return jsonify({'success': False, 'error': 'Rule or log not found'}), 404
    return jsonify(LocalAIEngine.explain_sigma(rule, log, session.get('username', 'analyst')))

@app.route('/api/rules/<rule_id>/toggle', methods=['POST'])
@login_required
@role_required(['Admin'])
def api_toggle_rule(rule_id):
    data = request.json or {}
    status = data.get('status', 'enabled')
    SigmaRuleEngine.toggle_rule_status(rule_id, status)
    return jsonify({"success": True, "message": f"Rule {rule_id} status updated to {status}"})

@app.route('/agents')
@login_required
def agents():
    agent_nodes = get_agent_nodes()
    return render_template('agents.html', agents=agent_nodes)

@app.route('/anomalies')
@login_required
def anomalies():
    anomaly_list = get_ml_anomalies()
    return render_template('anomalies.html', anomalies=anomaly_list)

@app.route('/threat-map')
@login_required
def threat_map():
    summary = get_analytics_summary()
    return render_template('threat_map.html', summary=summary)

@app.route('/attack-chain')
@login_required
def attack_chain():
    return render_template('attack_chain.html')

# ==================== ENDPOINT AGENT INGESTION API ==================== #

@app.route('/api/agent/register', methods=['POST'])
def api_agent_register():
    data = request.json or {}
    token = request.headers.get('X-Agent-Token') or data.get('token')
    if token != Config.AGENT_TOKEN:
        return jsonify({"error": "Unauthorized Agent Token"}), 401
    
    register_agent_node(data)
    return jsonify({"success": True, "message": f"Agent {data.get('agent_name')} registered successfully."})

@app.route('/api/agent/heartbeat', methods=['POST'])
def api_agent_heartbeat():
    data = request.json or {}
    token = request.headers.get('X-Agent-Token') or data.get('token')
    if token != Config.AGENT_TOKEN:
        return jsonify({"error": "Unauthorized Agent Token"}), 401
    host_info = data.get('host_info') or {}
    if not host_info.get('agent_name') or not host_info.get('hostname'):
        return jsonify({"error": "host_info with agent_name and hostname is required"}), 400
    register_agent_node(host_info)
    changed_files = record_agent_telemetry(data)
    nodes = [node for node in get_agent_nodes() if node.get('agent_name') == host_info.get('agent_name')]
    risk_score = nodes[0].get('risk_score', 0) if nodes else 0
    return jsonify({"success": True, "risk_score": risk_score, "fim_changes": len(changed_files)})

@app.route('/api/agent/ingest', methods=['POST'])
def api_agent_ingest():
    data = request.json or {}
    token = request.headers.get('X-Agent-Token')
    if token != Config.AGENT_TOKEN:
        return jsonify({"error": "Unauthorized Agent Token"}), 401

    lines = data.get('log_lines', [])
    if data.get('host_info'):
        register_agent_node(data['host_info'])
    processed = 0
    for line in lines:
        evt = log_collector.normalize_log(line, "remote_agent.log")
        if evt:
            insert_log(evt)
            detection_engine.process_event(evt)
            processed += 1

    return jsonify({"success": True, "processed": processed})

# ==================== INCIDENTS & THREAT HUNTING ==================== #

@app.route('/incidents')
@login_required
def incident_management():
    status_filter = request.args.get('status', '')
    incidents_data = get_incidents(status=status_filter)
    return render_template('incidents.html', incidents=incidents_data, current_status=status_filter, soar_playbooks=get_soar_playbooks(enabled_only=True))

@app.route('/api/incidents/<incident_id>/update', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_update_incident(incident_id):
    data = request.json or {}
    status = data.get('status', 'INVESTIGATING')
    notes = data.get('notes', '')
    update_incident_status(incident_id, status, notes, assigned_to=data.get('assigned_to'), actor=session.get('username', 'admin'))
    return jsonify({"success": True, "message": f"Incident {incident_id} updated to {status}"})

@app.route('/api/incidents/<incident_id>/assign', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_assign_incident(incident_id):
    data = request.json or {}
    analyst = data.get('assigned_to') or session.get('username', 'admin')
    assign_incident(incident_id, analyst, session.get('username', 'admin'))
    log_audit_event(session.get('username', 'admin'), 'INCIDENT_ASSIGN', incident_id, f"Assigned incident to {analyst}", request.remote_addr)
    return jsonify({"success": True, "message": f"Incident {incident_id} assigned to {analyst}"})

@app.route('/api/incidents/<incident_id>/note', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_add_incident_note(incident_id):
    data = request.json or {}
    note = data.get('note', '').strip()
    if not note:
        return jsonify({"success": False, "error": "Note is required"}), 400
    analyst = session.get('username', 'admin')
    add_incident_note(incident_id, note, analyst)
    log_audit_event(analyst, 'INCIDENT_NOTE', incident_id, note, request.remote_addr)
    return jsonify({"success": True, "message": "Incident note added."})

@app.route('/api/incidents/<incident_id>/action', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_incident_action(incident_id):
    data = request.json or {}
    action = data.get('action')
    notes = data.get('notes', '')
    analyst = session.get('username', 'admin')

    if action == 'escalate':
        update_incident_status(incident_id, 'INVESTIGATING', f"Escalated by {analyst}. {notes}", actor=analyst)
        return jsonify({"success": True, "message": "Incident escalated."})
    if action == 'resolve':
        update_incident_status(incident_id, 'RESOLVED', f"Resolved by {analyst}. {notes}", actor=analyst)
        return jsonify({"success": True, "message": "Incident marked as resolved."})
    if action == 'reopen':
        update_incident_status(incident_id, 'NEW', f"Reopened by {analyst}. {notes}", actor=analyst)
        return jsonify({"success": True, "message": "Incident reopened."})

    return jsonify({"success": False, "error": "Unsupported action"}), 400

@app.route('/threat-hunting')
@login_required
def threat_hunting():
    search = request.args.get('search', '')
    severity = request.args.get('severity', '')
    category = request.args.get('category', '')
    results = get_logs(search=search, severity=severity, category=category, limit=200)
    return render_template('threat_hunting.html', results=results, query=search, severity=severity, category=category)

@app.route('/ai-assistant')
@login_required
def ai_assistant():
    return render_template(
        'ai_assistant.html',
        ai_status=LocalAIEngine.status(),
        history=get_ai_analysis_history(limit=20)
    )

@app.route('/api/ai/status')
@login_required
def api_ai_status():
    return jsonify(LocalAIEngine.status())

@app.route('/api/ai/alerts/<alert_id>', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_alert_analysis(alert_id):
    alert = get_alert(alert_id)
    if not alert:
        return jsonify({'success': False, 'error': 'Alert not found'}), 404
    return jsonify(LocalAIEngine.analyze_alert(enrich_alert_with_threat_intel(alert), session.get('username', 'analyst')))

@app.route('/api/ai/alerts/<alert_id>/correlate', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_alert_correlation(alert_id):
    alert = get_alert(alert_id)
    if not alert:
        return jsonify({'success': False, 'error': 'Alert not found'}), 404
    alert = enrich_alert_with_threat_intel(alert)
    source_ip = alert.get('source_ip')
    related = {
        'alerts': [item for item in get_alerts(limit=100) if item.get('source_ip') == source_ip][:20],
        'incidents': [item for item in get_incidents(limit=100) if item.get('source_ip') == source_ip][:10],
        'logs': get_logs(search=source_ip, limit=40) if source_ip else [],
        'threat_intelligence': alert.get('intel', {})
    }
    return jsonify(LocalAIEngine.correlate(alert, related, session.get('username', 'analyst')))

@app.route('/api/ai/alerts/<alert_id>/mitre', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_alert_mitre(alert_id):
    alert = get_alert(alert_id)
    if not alert:
        return jsonify({'success': False, 'error': 'Alert not found'}), 404
    return jsonify(LocalAIEngine.map_mitre(enrich_alert_with_threat_intel(alert), session.get('username', 'analyst')))

@app.route('/api/ai/incidents/<incident_id>', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_incident_analysis(incident_id):
    report = ReportGenerator.get_incident_report(incident_id)
    if not report:
        return jsonify({'success': False, 'error': 'Incident not found'}), 404
    return jsonify(LocalAIEngine.analyze_incident(report, session.get('username', 'analyst')))

@app.route('/api/ai/reports', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_report_analysis():
    data = request.json or {}
    incident_id = data.get('incident_id')
    report = ReportGenerator.get_incident_report(incident_id) if incident_id else {
        'summary': get_analytics_summary(),
        'recent_alerts': get_alerts(limit=25),
        'recent_incidents': get_incidents(limit=25)
    }
    if not report:
        return jsonify({'success': False, 'error': 'Report context not found'}), 404
    return jsonify(LocalAIEngine.analyze_report(report, incident_id or 'executive', session.get('username', 'analyst')))

@app.route('/api/ai/investigation-playbook', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_investigation_playbook():
    data = request.json or {}
    context = build_ai_soc_context()
    related_id = None
    if data.get('alert_id'):
        context['focus_alert'] = get_alert(data['alert_id'])
        related_id = data['alert_id']
    if data.get('incident_id'):
        context['focus_incident'] = ReportGenerator.get_incident_report(data['incident_id'])
        related_id = data['incident_id']
    return jsonify(LocalAIEngine.investigation_playbook(context, related_id, session.get('username', 'analyst')))

@app.route('/api/ai/dashboard', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_dashboard_summary():
    return jsonify(LocalAIEngine.dashboard_summary(build_ai_soc_context(), session.get('username', 'analyst')))

@app.route('/api/ai/chat', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_chat():
    data = request.json or {}
    question = (data.get('question') or '').strip()
    if not question:
        return jsonify({'success': False, 'error': 'Question is required'}), 400
    context = build_ai_soc_context()
    return jsonify(LocalAIEngine.chat(question, context, session.get('username', 'analyst')))

@app.route('/soar')
@login_required
def soar_center():
    watchlists = get_watchlists()
    soar_actions = get_soar_actions()
    playbooks = get_soar_playbooks()
    return render_template(
        'soar.html',
        watchlists=watchlists,
        soar_actions=soar_actions,
        playbooks=playbooks,
        successful_actions=sum(1 for action in soar_actions if action.get('status') == 'SUCCESS'),
        failed_actions=sum(1 for action in soar_actions if action.get('status') == 'FAILED')
    )

@app.route('/api/soar/playbooks')
@login_required
def api_soar_playbooks():
    return jsonify({'playbooks': get_soar_playbooks()})

@app.route('/api/soar/playbooks/<path:playbook_name>/run', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_run_soar_playbook(playbook_name):
    data = request.json or {}
    alert = get_alert(data.get('alert_id')) if data.get('alert_id') else None
    incident_id = data.get('incident_id')
    if not alert and incident_id:
        incident = next((item for item in get_incidents(limit=1000) if str(item.get('incident_id')) == str(incident_id)), None)
        if incident:
            alert = {
                'alert_id': f'MANUAL-{incident_id}',
                'threat_name': incident.get('title', 'Manual Incident Response'),
                'category': incident.get('category', 'Security Incident'),
                'severity': incident.get('severity', 'High'),
                'source_ip': incident.get('source_ip', '127.0.0.1'),
                'explanation': incident.get('evidence_notes', 'Manual response requested')
            }
    if not alert:
        return jsonify({'success': False, 'error': 'Alert or incident not found'}), 404
    result = SOAREngine.run_playbook(alert, requested_name=playbook_name, actor=session.get('username', 'admin'), incident_id=incident_id)
    return jsonify(result), 200 if result.get('success') else 400

@app.route('/assets')
@login_required
def assets_view():
    assets_data = get_assets()
    return render_template('assets.html', assets=assets_data)

@app.route('/vulnerabilities')
@login_required
def vulnerabilities_view():
    vulns = get_vulnerabilities()
    return render_template('vulnerabilities.html', vulnerabilities=vulns)

@app.route('/mitre-matrix')
@login_required
def mitre_matrix():
    return render_template('mitre_matrix.html')

@app.route('/alerts')
@login_required
def alert_management():
    status_filter = request.args.get('status', '')
    severity_filter = request.args.get('severity', '')
    alerts = get_alerts(status=status_filter, severity=severity_filter, limit=100)
    return render_template('alerts.html', alerts=alerts, current_status=status_filter, soar_playbooks=get_soar_playbooks(enabled_only=True))

@app.route('/api/alerts/<alert_id>/update', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_update_alert(alert_id):
    data = request.json or {}
    status = data.get('status', 'INVESTIGATING')
    notes = data.get('notes', '')
    update_alert_status(alert_id, status, notes, session.get('username', 'admin'))
    return jsonify({"success": True, "message": f"Alert {alert_id} updated to {status}"})

@app.route('/api/threat-intel/<ip>')
@login_required
def api_threat_intel(ip):
    intel = ThreatIntelEngine.lookup_ip(ip)
    return jsonify({
        'ip': intel.get('ip', ip),
        'risk_score': int(intel.get('risk_score', intel.get('abuse_score', 0))),
        'country': intel.get('country', 'Unknown'),
        'isp': intel.get('isp', 'Unknown ISP'),
        'threat_categories': intel.get('threat_categories') or intel.get('threat_types') or [],
        'cached_timestamp': intel.get('last_checked') or intel.get('cached_at') or datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    })

@app.route('/logs')
@login_required
def log_explorer():
    search = request.args.get('search', '')
    severity = request.args.get('severity', '')
    category = request.args.get('category', '')
    source = request.args.get('source', '')
    username = request.args.get('username', '')
    logs_data = get_logs(search=search, severity=severity, category=category, source=source, username=username, limit=100)
    return render_template('logs.html', logs=logs_data, search=search, severity=severity, category=category, source=source, username=username)

@app.route('/api/logs/import', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_import_logs():
    uploaded = request.files.get('file')
    if not uploaded or not uploaded.filename:
        return jsonify({'success': False, 'error': 'A log file is required'}), 400
    filename = uploaded.filename.lower()
    content = uploaded.read()
    events = []
    try:
        if filename.endswith('.json'):
            payload = json.loads(content.decode('utf-8'))
            records = payload if isinstance(payload, list) else [payload]
            events = [dict(record) for record in records if isinstance(record, dict)]
        elif filename.endswith('.csv'):
            events = [dict(row) for row in csv.DictReader(io.StringIO(content.decode('utf-8', errors='replace')))]
        elif filename.endswith('.evtx'):
            try:
                import Evtx.Evtx as evtx
                import Evtx.Views as views
                with evtx.Evtx(io.BytesIO(content)) as _:
                    raise ValueError('EVTX upload requires a filesystem path; export EVTX records to JSON or CSV for import')
            except ImportError as exc:
                raise ValueError('EVTX parsing is optional; install python-evtx or export the file to JSON/CSV') from exc
        else:
            lines = content.decode('utf-8', errors='replace').splitlines()
            events = [{'raw_line': line} for line in lines if line.strip()]
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return jsonify({'success': False, 'error': str(exc)}), 400

    processed = 0
    for raw_event in events:
        if raw_event.get('raw_line') and not raw_event.get('message'):
            event = log_collector.normalize_log(raw_event['raw_line'], uploaded.filename)
        else:
            event = log_collector.normalize_log(json.dumps(raw_event), uploaded.filename)
            event.update({key: value for key, value in raw_event.items() if value is not None})
        event['log_source'] = uploaded.filename
        insert_log(event)
        if detection_engine:
            detection_engine.process_event(event)
        processed += 1
    return jsonify({'success': True, 'processed': processed, 'source': uploaded.filename})

@app.route('/api/logs/<int:log_id>/ai-summary', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_ai_log_summary(log_id):
    log = get_log(log_id)
    if not log:
        return jsonify({'success': False, 'error': 'Log not found'}), 404
    return jsonify(LocalAIEngine.summarize_logs([log], session.get('username', 'analyst')))

@app.route('/audit-trail')
@login_required
def audit_trail():
    username = request.args.get('username', '')
    action = request.args.get('action', '')
    search = request.args.get('search', '')
    events = get_audit_events(limit=200, username=username or None, action=action or None, search=search or None)
    return render_template('audit_trail.html', events=events, username=username, action=action, search=search)

@app.route('/threat-intel')
@login_required
def threat_intel():
    ip = request.args.get('ip', '185.220.101.5')
    intel_data = ThreatIntelEngine.lookup_ip(ip)
    return render_template('threat_intel.html', intel=intel_data, searched_ip=ip)

@app.route('/api/threat-intel/search', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_manual_threat_intel_lookup():
    data = request.json or {}
    ip = (data.get('ip') or '').strip()
    if not ip:
        return jsonify({"success": False, "error": "IP address is required"}), 400
    intel = ThreatIntelEngine.lookup_ip(ip)
    return jsonify({"success": True, "intel": intel})

@app.route('/api/firewall/block', methods=['POST'])
@login_required
@role_required(['Admin', 'Analyst'])
def api_firewall_block():
    data = request.json or {}
    ip = data.get('ip')
    if not ip:
        return jsonify({"success": False, "error": "IP is required"}), 400

    iptables_applied = False
    try:
        import subprocess
        res = subprocess.run(["sudo", "-n", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0:
            iptables_applied = True
    except Exception:
        pass

    return jsonify({
        "success": True,
        "ip": ip,
        "iptables_enforced": iptables_applied,
        "message": f"IP {ip} blocked in firewall."
    })

@app.route('/network')
@login_required
def network_inspector():
    lan_devices = NetworkMonitor.discover_local_devices()
    sockets = NetworkMonitor.get_listening_sockets()
    scan_results = NetworkMonitor.scan_target_ports("127.0.0.1")
    return render_template('network.html', devices=lan_devices, sockets=sockets, ports=scan_results)

@app.route('/reports')
@login_required
def reports():
    report_data = ReportGenerator.dashboard_data()
    return render_template('reports.html', **report_data)

@app.route('/reports/<incident_id>/json')
@login_required
@role_required(['Admin', 'Analyst'])
def incident_report_json(incident_id):
    report = ReportGenerator.incident_json(incident_id)
    if report is None:
        return jsonify({'success': False, 'error': 'Incident not found'}), 404
    log_audit_event(session.get('username', 'admin'), 'INCIDENT_REPORT_JSON', incident_id, 'Generated JSON incident report', request.remote_addr)
    return Response(report, mimetype='application/json', headers={
        'Content-Disposition': f'attachment; filename=sentinelx_{incident_id}.json'
    })

@app.route('/reports/<incident_id>/pdf')
@login_required
@role_required(['Admin', 'Analyst'])
def incident_report_pdf(incident_id):
    try:
        report = ReportGenerator.incident_pdf(incident_id)
    except RuntimeError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 503
    if report is None:
        return jsonify({'success': False, 'error': 'Incident not found'}), 404
    log_audit_event(session.get('username', 'admin'), 'INCIDENT_REPORT_PDF', incident_id, 'Generated PDF incident report', request.remote_addr)
    return Response(report, mimetype='application/pdf', headers={
        'Content-Disposition': f'attachment; filename=sentinelx_{incident_id}.pdf'
    })

@app.route('/reports/<incident_id>/csv')
@login_required
@role_required(['Admin', 'Analyst'])
def incident_report_csv(incident_id):
    report = ReportGenerator.incident_csv(incident_id)
    if report is None:
        return jsonify({'success': False, 'error': 'Incident not found'}), 404
    log_audit_event(session.get('username', 'admin'), 'INCIDENT_REPORT_CSV', incident_id, 'Generated CSV incident summary', request.remote_addr)
    return Response(report, mimetype='text/csv', headers={
        'Content-Disposition': f'attachment; filename=sentinelx_{incident_id}.csv'
    })

@app.route('/reports/download/html')
@login_required
def download_html_report():
    html_content = ReportGenerator.generate_html_report()
    return Response(html_content, mimetype='text/html', headers={"Content-Disposition": "attachment;filename=sentinelx_soc_report.html"})

@app.route('/reports/export/csv')
@login_required
def export_csv_report():
    csv_data = ReportGenerator.export_alerts_csv()
    return Response(csv_data, mimetype='text/csv', headers={"Content-Disposition": "attachment;filename=sentinelx_alerts.csv"})

@app.route('/educational-lab')
@login_required
def educational_lab():
    return render_template('educational_lab.html')

# ==================== STREAM & STATS ==================== #

@app.route('/api/stats')
@login_required
def api_stats():
    return jsonify(get_analytics_summary())

@app.route('/api/backup', methods=['POST'])
@login_required
@role_required(['Admin'])
def api_backup():
    backup_file = backup_db()
    return jsonify({"success": True, "backup_file": backup_file})

@app.route('/api/alerts/stream')
@login_required
def stream_alerts():
    def event_stream():
        last_alert_id = 0
        while True:
            alerts = get_alerts(limit=10)
            if alerts:
                latest_alert = alerts[0]
                current_alert_id = latest_alert.get('id', 0)
                if current_alert_id != last_alert_id:
                    last_alert_id = current_alert_id
                    payload = json.dumps({
                        "alert": latest_alert,
                        "summary": get_analytics_summary()
                    })
                    yield f"data: {payload}\n\n"
            yield ": keepalive\n\n"
            time.sleep(1.0)

    return Response(event_stream(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no"
    })

@app.route('/api/stream/events')
def stream_events():
    def event_stream():
        last_id = 0
        while True:
            new_logs = get_logs(limit=5)
            if new_logs:
                latest = new_logs[0]
                if latest['id'] != last_id:
                    last_id = latest['id']
                    summary = get_analytics_summary()
                    payload = json.dumps({"event": latest, "summary": summary})
                    yield f"data: {payload}\n\n"
            time.sleep(1.0)
    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    print("=" * 65)
    print("  🛡️  SENTINELX ENTERPRISE SOC PLATFORM (PHASE 3)")
    print("  Server listening at: http://127.0.0.1:5000")
    print("  Analyst Credentials: analyst / analyst123")
    print("  Viewer Credentials: viewer / viewer123")
    print("=" * 65)
    app.run(
    host='0.0.0.0',
    port=5000,
    debug=False
)
