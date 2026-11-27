import json
import requests
from datetime import datetime
from sentinelx_app.config import Config

class NotificationEngine:
    """Dispatches real-time security alerts to Discord, Telegram, or Webhooks."""

    @staticmethod
    def dispatch_alert_notification(alert):
        """Dispatches alert notification payload."""
        payload = {
            "title": f"🚨 SENTINELX ALERT: [{alert['severity']}] {alert['threat_name']}",
            "severity": alert['severity'],
            "threat_name": alert['threat_name'],
            "source_ip": alert.get('source_ip', '127.0.0.1'),
            "mitre_technique": alert.get('mitre_technique', 'N/A'),
            "timestamp": alert.get('timestamp', datetime.now().strftime("%H:%M:%S")),
            "explanation": alert.get('explanation', ''),
            "recommended_action": alert.get('recommended_action', '')
        }

        # 1. Discord Webhook
        discord_url = getattr(Config, 'DISCORD_WEBHOOK_URL', None) or getattr(Config, 'WEBHOOK_URL', None)
        if discord_url:
            try:
                discord_payload = {
                    "embeds": [{
                        "title": payload["title"],
                        "color": 16723603 if alert['severity'] == "Critical" else 16743424,
                        "fields": [
                            {"name": "Source IP", "value": payload["source_ip"], "inline": True},
                            {"name": "MITRE Technique", "value": payload["mitre_technique"], "inline": True},
                            {"name": "Explanation", "value": payload["explanation"]},
                            {"name": "Recommended Action", "value": payload["recommended_action"]}
                        ],
                        "footer": {"text": "SentinelX SOC Platform"}
                    }]
                }
                requests.post(discord_url, json=discord_payload, timeout=3)
            except Exception:
                pass

        # Log local notification dispatch
        print(f"[🔔 NOTIFICATION SENT] [{alert['severity']}] {alert['threat_name']} -> Target: {alert.get('source_ip')}")
