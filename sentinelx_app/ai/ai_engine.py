import requests

from sentinelx_app.ai.config import LocalAIConfig
from sentinelx_app.ai.prompts import (
    alert_prompt,
    chat_prompt,
    correlation_prompt,
    dashboard_prompt,
    incident_prompt,
    investigation_prompt,
    mitre_prompt,
    report_prompt,
    log_summary_prompt,
    sigma_explanation_prompt,
)


class LocalAIEngine:
    """Advisory-only client for a local Ollama runtime."""

    @staticmethod
    def status():
        try:
            response = requests.get(
                f'{LocalAIConfig.OLLAMA_URL}/api/tags',
                timeout=min(LocalAIConfig.TIMEOUT_SECONDS, 3)
            )
            response.raise_for_status()
            models = [item.get('name') for item in response.json().get('models', [])]
            return {
                'available': True,
                'runtime': 'Ollama (local)',
                'model': LocalAIConfig.MODEL,
                'models': models,
                'message': 'Local AI assistant online'
            }
        except (requests.RequestException, ValueError):
            return {
                'available': False,
                'runtime': 'Ollama (local)',
                'model': LocalAIConfig.MODEL,
                'models': [],
                'message': 'Ollama unavailable; SentinelX continues without AI assistance'
            }

    @staticmethod
    def _complete(prompt):
        try:
            response = requests.post(
                f'{LocalAIConfig.OLLAMA_URL}/api/generate',
                json={
                    'model': LocalAIConfig.MODEL,
                    'prompt': prompt,
                    'stream': False,
                    'options': {'temperature': 0.2}
                },
                timeout=LocalAIConfig.TIMEOUT_SECONDS
            )
            response.raise_for_status()
            body = response.json()
            text = (body.get('response') or '').strip()
            if not text:
                return {'success': False, 'status': 'empty', 'text': 'The local model returned no analysis.'}
            return {'success': True, 'status': 'completed', 'text': text}
        except (requests.RequestException, ValueError) as exc:
            return {
                'success': False,
                'status': 'offline',
                'text': 'Ollama is offline. Start the local runtime and load the configured model to enable AI assistance.',
                'error': str(exc)
            }

    @staticmethod
    def _save(kind, related_id, username, prompt, result):
        from sentinelx_app.models import record_ai_analysis
        record_ai_analysis(
            analysis_type=kind,
            related_id=related_id,
            username=username,
            prompt=prompt,
            response=result.get('text', ''),
            status=result.get('status', 'unknown')
        )
        return result

    @staticmethod
    def analyze_alert(alert, username='analyst'):
        prompt = alert_prompt(alert)
        return LocalAIEngine._save('alert', alert.get('alert_id'), username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def analyze_incident(incident, username='analyst'):
        prompt = incident_prompt(incident)
        return LocalAIEngine._save('incident', incident.get('incident_id'), username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def analyze_report(report, related_id='executive', username='analyst'):
        prompt = report_prompt(report)
        return LocalAIEngine._save('report', related_id, username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def chat(question, context, username='analyst'):
        prompt = chat_prompt(question, context)
        return LocalAIEngine._save('chat', None, username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def correlate(alert, related_context, username='analyst'):
        prompt = correlation_prompt(alert, related_context)
        return LocalAIEngine._save('correlation', alert.get('alert_id'), username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def map_mitre(alert, username='analyst'):
        prompt = mitre_prompt(alert)
        return LocalAIEngine._save('mitre', alert.get('alert_id'), username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def investigation_playbook(context, related_id=None, username='analyst'):
        prompt = investigation_prompt(context)
        return LocalAIEngine._save('investigation_playbook', related_id, username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def dashboard_summary(context, username='analyst'):
        prompt = dashboard_prompt(context)
        return LocalAIEngine._save('dashboard', 'dashboard', username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def summarize_logs(logs, username='analyst'):
        prompt = log_summary_prompt(logs)
        return LocalAIEngine._save('log_summary', str(logs[0].get('id')) if logs else None, username, prompt, LocalAIEngine._complete(prompt))

    @staticmethod
    def explain_sigma(rule, log, username='analyst'):
        prompt = sigma_explanation_prompt(rule, log)
        return LocalAIEngine._save('sigma_explanation', rule.get('rule_id'), username, prompt, LocalAIEngine._complete(prompt))
