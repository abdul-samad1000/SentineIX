import time
from datetime import datetime

from sentinelx_app.models import (
    add_incident_note,
    add_to_watchlist,
    create_incident,
    get_soar_playbooks,
    increase_agent_risk,
    record_soar_action_detail,
)
from sentinelx_app.notifications.notifier import NotificationEngine


class SOAREngine:
    """Configurable, lab-safe orchestration and response playbook engine."""

    @staticmethod
    def _incident_for_alert(alert, trigger_event_id):
        incident_id = f"INC-{int(time.time() * 1000)}"
        source_ip = alert.get('source_ip', '127.0.0.1')
        incident = {
            'incident_id': incident_id,
            'title': f"Automated Incident: {alert.get('threat_name', 'Security Threat')} (from {source_ip})",
            'severity': alert.get('severity', 'High'),
            'category': alert.get('category', 'Security Incident'),
            'affected_asset': alert.get('username') or 'Endpoint under investigation',
            'source_ip': source_ip,
            'status': 'NEW',
            'assigned_to': 'Unassigned (Pending Triage)',
            'evidence_notes': f"Auto-created by SOAR playbook after detection of {trigger_event_id}.",
            'timeline': [{
                'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'event': f"Alert {trigger_event_id} triggered. Incident spawned by SOAR Engine.",
                'type': 'soar'
            }]
        }
        create_incident(incident, alert_id=trigger_event_id)
        return incident_id

    @staticmethod
    def _matching_playbook(alert, requested_name=None):
        playbooks = get_soar_playbooks(enabled_only=True)
        if requested_name:
            return next((item for item in playbooks if item['name'] == requested_name), None)
        threat_name = str(alert.get('threat_name', '')).lower()
        if 'brute force' in threat_name:
            wanted = 'SSH Brute Force Response'
        elif 'file integrity' in threat_name:
            wanted = 'File Integrity Response'
        elif 'suspicious' in threat_name or 'process' in threat_name or 'sudo' in threat_name:
            wanted = 'Suspicious Process Response'
        elif str(alert.get('severity', '')).lower() == 'critical':
            wanted = 'Critical Alert Response'
        else:
            return None
        return next((item for item in playbooks if item['name'] == wanted), None)

    @staticmethod
    def run_playbook(alert, requested_name=None, actor='SOAR Engine', incident_id=None):
        """Execute a configured playbook; all actions are recorded and audited."""
        trigger_event_id = alert.get('alert_id', 'manual')
        playbook = SOAREngine._matching_playbook(alert, requested_name)
        if not playbook:
            return {'success': False, 'error': 'No enabled playbook matches this alert'}

        source_ip = alert.get('source_ip', '127.0.0.1')
        target = source_ip or alert.get('username', 'endpoint')
        executed = []
        current_incident = incident_id
        for action in playbook.get('actions', []):
            status = 'SUCCESS'
            description = action
            try:
                if action == 'watchlist':
                    if source_ip not in ('127.0.0.1', '::1', 'localhost'):
                        add_to_watchlist(source_ip, f"SOAR trigger: {alert.get('threat_name', 'Security Threat')}", actor, 95)
                        description = f'Added IP {source_ip} to threat watchlist'
                    else:
                        description = 'Skipped watchlist for local source'
                elif action == 'risk':
                    increase_agent_risk(target, 20)
                    description = f'Increased endpoint risk score for {target}'
                elif action == 'incident':
                    current_incident = current_incident or SOAREngine._incident_for_alert(alert, trigger_event_id)
                    description = f'Created incident {current_incident}'
                elif action == 'note':
                    if current_incident:
                        add_incident_note(current_incident, f"SOAR evidence: {alert.get('explanation', 'Automated response evidence')}", actor)
                    description = f'Attached evidence to incident {current_incident or "pending incident"}'
                elif action == 'notify':
                    NotificationEngine.dispatch_alert_notification(alert)
                    description = f'Dispatched notification for {trigger_event_id}'
                elif action == 'audit':
                    description = f'Completed audit record for {trigger_event_id}'
                else:
                    status = 'FAILED'
                    description = f'Unsupported SOAR action: {action}'
            except Exception as exc:
                status = 'FAILED'
                description = f'{action} failed: {exc}'

            record_soar_action_detail(
                playbook_name=playbook['name'],
                trigger_event_id=trigger_event_id,
                action_taken=description,
                status=status,
                target=target,
                actor=actor
            )
            executed.append({'action': action, 'status': status, 'description': description})

        return {
            'success': all(item['status'] == 'SUCCESS' for item in executed),
            'playbook': playbook['name'],
            'incident_id': current_incident,
            'actions': executed
        }

    @staticmethod
    def evaluate_alert(alert):
        """Run the matching automated response without changing detection rules."""
        result = SOAREngine.run_playbook(alert)
        if result.get('playbook'):
            return result
        if alert.get('severity') in ('Critical', 'High'):
            fallback_name = 'Critical Alert Response' if alert.get('severity') == 'Critical' else 'High Severity Incident Response'
            return SOAREngine.run_playbook(alert, requested_name=fallback_name)
        return result
