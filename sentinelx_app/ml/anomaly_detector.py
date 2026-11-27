"""
SentinelX Machine Learning & Statistical Anomaly Detector
"""

import math
import time
from datetime import datetime
from collections import deque
from sentinelx_app.models import record_ml_anomaly

class AnomalyDetector:
    """Statistical and machine learning anomaly detection engine."""

    def __init__(self):
        self.eps_history = deque(maxlen=60) # 60 seconds history

    def evaluate_event(self, event):
        """Analyzes event for behavioral and statistical anomalies."""
        anomalies = []

        # 1. Unusual Time Window Anomaly (e.g. 02:00 AM - 04:00 AM logins)
        curr_hour = datetime.now().hour
        if curr_hour in [2, 3, 4] and event.get('category') == 'Authentication':
            anomalies.append({
                "type": "Unusual Time Window",
                "score": 78,
                "reason": f"Authentication event logged during off-hours ({curr_hour}:00 AM)"
            })

        # 2. Obfuscated / High Entropy Command Execution
        msg = event.get('message', '')
        if any(term in msg.lower() for term in ['base64', '-d', 'decode', 'gzinflate', 'eval(']):
            anomalies.append({
                "type": "Obfuscated Command Execution",
                "score": 92,
                "reason": f"Detected encoded/obfuscated command payload: {msg[:60]}..."
            })

        # Persist anomalies
        for a in anomalies:
            record_ml_anomaly(
                anomaly_type=a['type'],
                source_ip=event.get('source_ip', '127.0.0.1'),
                risk_score=a['score'],
                reason=a['reason']
            )

        return anomalies

    def record_eps(self, eps_value):
        """Calculates Statistical Z-Score Anomaly on EPS velocity."""
        self.eps_history.append(eps_value)
        if len(self.eps_history) >= 10:
            mean = sum(self.eps_history) / len(self.eps_history)
            variance = sum((x - mean) ** 2 for x in self.eps_history) / len(self.eps_history)
            stddev = math.sqrt(variance)

            if stddev > 0:
                z_score = (eps_value - mean) / stddev
                if z_score > 2.5:
                    record_ml_anomaly(
                        anomaly_type="EPS Burst Anomaly",
                        source_ip="System Wide",
                        risk_score=85,
                        reason=f"Abnormal event volume burst (Z-Score: {z_score:.2f}, EPS: {eps_value})"
                    )
