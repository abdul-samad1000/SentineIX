#!/bin/bash
# SentinelX Launcher Script for Kali Linux

echo "================================================================="
echo "  🛡️  SENTINELX - LIGHTWEIGHT SOC MONITORING PLATFORM"
echo "================================================================="

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
cd "$DIR"

# Check Python 3
if ! command -v python3 &> /dev/null
then
    echo "[-] Python3 is required."
    exit 1
fi

# Ensure data directory exists
mkdir -p data

echo "[+] Starting SentinelX Platform on http://127.0.0.1:5000 ..."

if command -v xdg-open &> /dev/null
then
    (sleep 1.5 && xdg-open "http://127.0.0.1:5000") &
fi

python3 -m sentinelx_app.app
