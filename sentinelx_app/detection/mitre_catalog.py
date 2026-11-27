"""
SentinelX - MITRE ATT&CK Catalog Mapping
Provides structured taxonomy for Blue Team SOC Analysts.
"""

MITRE_CATALOG = {
    "T1110.001": {
        "tactic": "Credential Access",
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "description": "Adversaries may attempt to guess password credentials across accounts using automated dictionary wordlists or credential stuffing.",
        "url": "https://attack.mitre.org/techniques/T1110/001/"
    },
    "T1078": {
        "tactic": "Defense Evasion / Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "description": "Adversaries may obtain and use credentials of existing valid accounts to gain access or bypass access controls.",
        "url": "https://attack.mitre.org/techniques/T1078/"
    },
    "T1548.003": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1548.003",
        "technique_name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "description": "Adversaries may execute commands via sudo or exploit misconfigured sudoers rules to elevate privileges to root.",
        "url": "https://attack.mitre.org/techniques/T1548/003/"
    },
    "T1190": {
        "tactic": "Initial Access",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "description": "Adversaries may attempt to exploit vulnerabilities or web application flaws (such as SQL Injection or Directory Traversal) in internet-facing services.",
        "url": "https://attack.mitre.org/techniques/T1190/"
    },
    "T1046": {
        "tactic": "Reconnaissance / Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "description": "Adversaries may attempt to get a listing of services running on remote hosts to identify vulnerable attack surfaces.",
        "url": "https://attack.mitre.org/techniques/T1046/"
    },
    "T1059": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "description": "Adversaries may abuse command and script interpreters to execute arbitrary commands or scripts.",
        "url": "https://attack.mitre.org/techniques/T1059/"
    }
}

def get_mitre_info(technique_id):
    """Returns MITRE ATT&CK metadata for a given technique ID."""
    return MITRE_CATALOG.get(technique_id, {
        "tactic": "Unknown Tactic",
        "technique_id": technique_id,
        "technique_name": "Custom Threat Detection",
        "description": "Detected security event requiring SOC investigation.",
        "url": "https://attack.mitre.org/"
    })
