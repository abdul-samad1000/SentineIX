#!/usr/bin/env python3
"""
SentinelX Lightweight Endpoint Agent (Linux/Unix)
Monitors endpoint logs and sends system telemetry to SentinelX Server.
"""

import os
import sys
import time
import json
import socket
import hashlib
import platform
import urllib.request
import urllib.error
import psutil

SERVER_URL = "http://127.0.0.1:5000"
from sentinelx_app.config import Config

AGENT_TOKEN = Config.AGENT_TOKEN
LOG_FILE = "/var/log/auth.log"
MONITORED_FILES = ("/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config")

def get_host_info():
    hostname = socket.gethostname()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        ip = "127.0.0.1"

    return {
        "agent_name": f"Agent-{hostname}",
        "hostname": hostname,
        "ip_address": ip,
        "os_name": f"{platform.system()} {platform.release()}",
        "agent_version": "1.0.4",
        "token": AGENT_TOKEN
    }

def collect_telemetry():
    processes = []
    for process in psutil.process_iter(['pid', 'name', 'username', 'cmdline']):
        try:
            info = process.info
            processes.append({
                'pid': info.get('pid'),
                'name': info.get('name') or 'unknown',
                'username': info.get('username') or '',
                'cmdline': ' '.join(info.get('cmdline') or [])[:240]
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    connections = []
    try:
        for connection in psutil.net_connections(kind='inet')[:100]:
            connections.append({
                'family': str(connection.family),
                'type': str(connection.type),
                'local': f'{connection.laddr.ip}:{connection.laddr.port}' if connection.laddr else '',
                'remote': f'{connection.raddr.ip}:{connection.raddr.port}' if connection.raddr else '',
                'status': connection.status,
                'pid': connection.pid
            })
    except (psutil.AccessDenied, OSError):
        pass

    return {
        'os_info': {
            'system': platform.system(),
            'release': platform.release(),
            'version': platform.version(),
            'machine': platform.machine()
        },
        'processes': processes[:200],
        'cpu_percent': psutil.cpu_percent(interval=0.1),
        'memory_percent': psutil.virtual_memory().percent,
        'network_connections': connections,
        'failed_auth_attempts': count_failed_authentication_attempts()
    }

def collect_file_integrity():
    files = []
    for path in MONITORED_FILES:
        if not os.path.isfile(path):
            continue
        try:
            digest = hashlib.sha256()
            with open(path, 'rb') as stream:
                for chunk in iter(lambda: stream.read(65536), b''):
                    digest.update(chunk)
            files.append({'path': path, 'sha256': digest.hexdigest()})
        except OSError:
            continue
    return files

def count_failed_authentication_attempts():
    if not os.path.isfile(LOG_FILE):
        return 0
    try:
        with open(LOG_FILE, 'r', encoding='utf-8', errors='ignore') as stream:
            recent_lines = stream.readlines()[-2000:]
        return sum(1 for line in recent_lines if 'Failed password' in line or 'authentication failure' in line.lower())
    except OSError:
        return 0

def register_agent():
    info = get_host_info()
    url = f"{SERVER_URL}/api/agent/register"
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(info).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'X-Agent-Token': AGENT_TOKEN}
        )
        with urllib.request.urlopen(req, timeout=3) as res:
            reply = json.loads(res.read().decode('utf-8'))
            print(f"[+] SentinelX Agent registered successfully: {reply.get('message')}")
    except Exception as e:
        print(f"[-] Failed to connect to SentinelX server ({e})")

def monitor_and_send():
    print(f"[+] SentinelX Agent monitoring log: {LOG_FILE}")
    last_offset = 0
    last_heartbeat = 0

    if os.path.exists(LOG_FILE):
        last_offset = os.path.getsize(LOG_FILE)

    while True:
        try:
            if time.time() - last_heartbeat >= 15:
                send_heartbeat()
                last_heartbeat = time.time()
            if os.path.exists(LOG_FILE):
                curr_size = os.path.getsize(LOG_FILE)
                if curr_size > last_offset:
                    with open(LOG_FILE, 'r', encoding='utf-8', errors='ignore') as f:
                        f.seek(last_offset)
                        lines = f.readlines()
                        last_offset = f.tell()

                        batch = [l.strip() for l in lines if l.strip()]
                        if batch:
                            send_batch(batch)
            time.sleep(2.0)
        except KeyboardInterrupt:
            print("\n[+] Stopping SentinelX Agent.")
            break
        except Exception:
            time.sleep(2.0)

def send_heartbeat():
    url = f"{SERVER_URL}/api/agent/heartbeat"
    payload = {
        'host_info': get_host_info(),
        'telemetry': collect_telemetry(),
        'file_integrity': collect_file_integrity()
    }
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'X-Agent-Token': AGENT_TOKEN}
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            reply = json.loads(res.read().decode('utf-8'))
            print(f"[+] Heartbeat acknowledged: risk={reply.get('risk_score', 0)}; FIM changes={reply.get('fim_changes', 0)}")
    except Exception as e:
        print(f"[-] Heartbeat transmission error: {e}")

def send_batch(lines):
    url = f"{SERVER_URL}/api/agent/ingest"
    payload = {
        "host_info": get_host_info(),
        "log_lines": lines
    }
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'X-Agent-Token': AGENT_TOKEN}
        )
        with urllib.request.urlopen(req, timeout=3) as res:
            reply = json.loads(res.read().decode('utf-8'))
            print(f"[+] Agent transmitted {len(lines)} event line(s) -> Server acknowledged: {reply.get('processed')} processed.")
    except Exception as e:
        print(f"[-] Agent transmission error: {e}")

if __name__ == '__main__':
    print("=" * 60)
    print("  🛡️  SENTINELX LIGHTWEIGHT ENDPOINT AGENT")
    print("=" * 60)
    register_agent()
    monitor_and_send()
