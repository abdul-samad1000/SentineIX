#!/usr/bin/env python3
"""
SentinelX Safe Attack Simulator & Test Log Generator
Generates sample safe security logs to test ingestion & rule engine.
"""

import os
import time
import random
from datetime import datetime

TEST_LOG_FILE = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'data', 'test_auth.log'))

ATTACK_SCENARIOS = [
    # SSH Brute Force Campaign (IP 185.220.101.5)
    "Failed password for root from 185.220.101.5 port 44892 ssh2",
    "Failed password for root from 185.220.101.5 port 44894 ssh2",
    "Failed password for root from 185.220.101.5 port 44896 ssh2",
    
    # Invalid User Enumeration (IP 45.154.255.99)
    "Invalid user admin from 45.154.255.99 port 51002",
    "Invalid user guest from 45.154.255.99 port 51004",
    
    # Sudo Abuse
    "sudo: guest : TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/usr/bin/python3 -c 'import pty; pty.spawn(\"/bin/sh\")'",
    
    # Web SQL Injection & Path Traversal
    "103.251.170.8 - - [16/Sep/2026:12:00:00 +0000] \"GET /admin/login.php?id=1%27%20UNION%20SELECT%201,2,3-- HTTP/1.1\" 403 512",
    "103.251.170.8 - - [16/Sep/2026:12:00:05 +0000] \"GET /../../etc/passwd HTTP/1.1\" 403 280",
]

def run_simulation(count=10, delay=1.0):
    os.makedirs(os.path.dirname(TEST_LOG_FILE), exist_ok=True)
    print(f"[+] Generating safe test security events into: {TEST_LOG_FILE}")

    with open(TEST_LOG_FILE, 'a', encoding='utf-8') as f:
        for i in range(count):
            log_line = random.choice(ATTACK_SCENARIOS)
            time_prefix = datetime.now().strftime("%b %d %H:%M:%S")
            full_line = f"{time_prefix} kali-system sshd[{random.randint(1000,9999)}]: {log_line}\n"
            
            f.write(full_line)
            f.flush()
            print(f"  [{i+1}/{count}] Injected: {log_line[:75]}...")
            time.sleep(delay)

    print("[+] Test simulation finished! Check SentinelX Dashboard or Alert Center.")

if __name__ == '__main__':
    run_simulation(count=8, delay=0.8)
