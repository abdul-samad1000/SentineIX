import os
import re
import time
import threading
from datetime import datetime
from sentinelx_app.models import insert_log
from sentinelx_app.collector.windows_parser import WindowsEventParser
from sentinelx_app.detection.correlation_engine import AttackChainCorrelationEngine
from sentinelx_app.ml.anomaly_detector import AnomalyDetector

class LogCollector:
    """Real-time log reader, normalizer, and multi-stage correlation pipeline."""
    
    def __init__(self, log_files, detection_engine=None):
        self.log_files = log_files
        self.detection_engine = detection_engine
        self.correlation_engine = AttackChainCorrelationEngine()
        self.anomaly_detector = AnomalyDetector()
        self.offsets = {}
        self.running = False
        self.thread = None

    def start(self):
        """Starts background thread watching log files."""
        self.running = True
        self.thread = threading.Thread(target=self._watch_loop, daemon=True)
        self.thread.start()
        print(f"[+] SentinelX Log Collector started watching {len(self.log_files)} file(s).")

    def stop(self):
        self.running = False

    def _watch_loop(self):
        while self.running:
            for filepath in self.log_files:
                if os.path.exists(filepath):
                    self._read_new_lines(filepath)
            time.sleep(1.0)

    def _read_new_lines(self, filepath):
        """Reads newly appended lines from a target file."""
        try:
            file_size = os.path.getsize(filepath)
            last_offset = self.offsets.get(filepath, 0)

            if file_size < last_offset:
                last_offset = 0

            if file_size > last_offset:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(last_offset)
                    lines = f.readlines()
                    self.offsets[filepath] = f.tell()

                    for line in lines:
                        if line.strip():
                            event = self.normalize_log(line, filepath)
                            if event:
                                # 1. Persist to SQLite
                                insert_log(event)
                                
                                # 2. Process Detection Rules
                                if self.detection_engine:
                                    self.detection_engine.process_event(event)

                                # 3. Multi-Stage Correlation Engine
                                self.correlation_engine.process_event(event)

                                # 4. ML Anomaly Detection Layer
                                self.anomaly_detector.evaluate_event(event)
        except Exception:
            pass

    def normalize_log(self, raw_line, source_file):
        """Parses and normalizes unformatted log strings into structured JSON."""
        line = raw_line.strip()
        timestamp = datetime.now().strftime("%H:%M:%S")
        iso_time = datetime.now().isoformat()
        
        # Check for Windows Event logs
        if "EventID" in line or "4624" in line or "4625" in line or "4672" in line or "4720" in line:
            return WindowsEventParser.parse_windows_line(line)

        # Default fallback structure
        event = {
            "timestamp": timestamp,
            "iso_time": iso_time,
            "log_source": os.path.basename(source_file),
            "severity": "INFO",
            "category": "System",
            "source_ip": "127.0.0.1",
            "source_port": 0,
            "dest_port": 0,
            "username": "N/A",
            "message": line,
            "raw_line": line
        }

        # Auth Log Patterns
        if "sshd" in line or "auth" in source_file or "pam" in line:
            event["category"] = "Authentication"
            
            match_fail = re.search(r'Failed password for (invalid user )?(\S+) from (\S+) port (\d+)', line)
            if match_fail:
                event["severity"] = "HIGH"
                event["username"] = match_fail.group(2)
                event["source_ip"] = match_fail.group(3)
                event["source_port"] = int(match_fail.group(4))
                event["dest_port"] = 22
                event["message"] = f"Failed SSH password for user '{event['username']}' from {event['source_ip']}"
                return event

            match_ok = re.search(r'Accepted (password|publickey) for (\S+) from (\S+) port (\d+)', line)
            if match_ok:
                event["severity"] = "INFO"
                event["username"] = match_ok.group(2)
                event["source_ip"] = match_ok.group(3)
                event["source_port"] = int(match_ok.group(4))
                event["dest_port"] = 22
                event["message"] = f"Successful SSH login for user '{event['username']}' from {event['source_ip']}"
                return event

            match_inv = re.search(r'Invalid user (\S+) from (\S+)', line)
            if match_inv:
                event["severity"] = "HIGH"
                event["username"] = match_inv.group(1)
                event["source_ip"] = match_inv.group(2)
                event["dest_port"] = 22
                event["message"] = f"SSH attempt with invalid/non-existent username '{event['username']}'"
                return event

            match_sudo = re.search(r'sudo:\s+(\S+)\s+:.*COMMAND=(.+)', line)
            if match_sudo:
                event["severity"] = "WARNING"
                event["category"] = "Privilege Escalation"
                event["username"] = match_sudo.group(1)
                cmd = match_sudo.group(2).strip()
                event["message"] = f"Sudo command executed by '{event['username']}': {cmd}"
                return event

        # Web Server Logs
        if "GET " in line or "POST " in line or "HTTP/" in line:
            event["category"] = "Web Security"
            web_match = re.search(r'(\S+)\s+-.*"(GET|POST|HEAD|PUT)\s+(\S+)\s+HTTP/\d\.\d"\s+(\d+)', line)
            if web_match:
                event["source_ip"] = web_match.group(1)
                method = web_match.group(2)
                uri = web_match.group(3)
                status_code = int(web_match.group(4))
                event["dest_port"] = 80
                
                if any(sqli in uri.lower() for sqli in ['union', 'select', 'or 1=1', '%27', '--']):
                    event["severity"] = "CRITICAL"
                    event["message"] = f"SQL Injection probe detected: {method} {uri}"
                elif any(trav in uri.lower() for trav in ['../', '..%2f', '/etc/passwd', '/etc/shadow']):
                    event["severity"] = "CRITICAL"
                    event["message"] = f"Directory Traversal probe detected: {method} {uri}"
                else:
                    event["severity"] = "INFO"
                    event["message"] = f"Web request ({status_code}): {method} {uri}"
                return event

        gen_ip = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
        if gen_ip:
            event["source_ip"] = gen_ip.group(0)

        return event
