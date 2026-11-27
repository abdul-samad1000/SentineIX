"""
SentinelX - Windows Security Event & Sysmon Parser
"""

import re
from datetime import datetime

class WindowsEventParser:
    """Parses Windows Security Event Logs and Sysmon records."""

    @staticmethod
    def parse_windows_line(raw_line):
        """Normalizes Windows Event Log strings into SentinelX format."""
        line = raw_line.strip()
        timestamp = datetime.now().strftime("%H:%M:%S")
        iso_time = datetime.now().isoformat()

        event = {
            "timestamp": timestamp,
            "iso_time": iso_time,
            "log_source": "win_security.evtx",
            "severity": "INFO",
            "category": "Windows Security",
            "source_ip": "127.0.0.1",
            "source_port": 0,
            "dest_port": 0,
            "username": "N/A",
            "message": line,
            "raw_line": line
        }

        # Event ID 4625: Failed Logon
        if "4625" in line or "An account failed to log on" in line:
            event["severity"] = "HIGH"
            event["category"] = "Windows Authentication"
            usr_match = re.search(r'TargetUserName:\s*(\S+)', line)
            ip_match = re.search(r'IpAddress:\s*(\S+)', line)
            if usr_match: event["username"] = usr_match.group(1)
            if ip_match: event["source_ip"] = ip_match.group(1)
            event["message"] = f"Windows Event 4625: Failed logon attempt for user '{event['username']}' from {event['source_ip']}"
            return event

        # Event ID 4624: Successful Logon
        if "4624" in line or "An account was successfully logged on" in line:
            event["severity"] = "INFO"
            event["category"] = "Windows Authentication"
            usr_match = re.search(r'TargetUserName:\s*(\S+)', line)
            ip_match = re.search(r'IpAddress:\s*(\S+)', line)
            if usr_match: event["username"] = usr_match.group(1)
            if ip_match: event["source_ip"] = ip_match.group(1)
            event["message"] = f"Windows Event 4624: Successful logon for user '{event['username']}' from {event['source_ip']}"
            return event

        # Event ID 4672: Special privileges assigned
        if "4672" in line or "Special privileges assigned" in line:
            event["severity"] = "WARNING"
            event["category"] = "Windows Privilege"
            usr_match = re.search(r'Account Name:\s*(\S+)', line)
            if usr_match: event["username"] = usr_match.group(1)
            event["message"] = f"Windows Event 4672: Special Admin privileges assigned to logon for '{event['username']}'"
            return event

        # Event ID 4720: Account Created
        if "4720" in line or "A user account was created" in line:
            event["severity"] = "HIGH"
            event["category"] = "Windows Account Management"
            usr_match = re.search(r'TargetAccount:\s*(\S+)', line)
            if usr_match: event["username"] = usr_match.group(1)
            event["message"] = f"Windows Event 4720: New user account '{event['username']}' created on domain"
            return event

        return event
