#!/bin/bash
# WiFi Audit Pro — Startup Script
# Run this script to launch the server

cd "$(dirname "$0")"

echo "╔══════════════════════════════════════════════════════════╗"
echo "║   WiFi Hotspot Audit & Wireless Risk Assessment System   ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# Check if venv exists
if [ ! -d "venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv venv
    ./venv/bin/pip install -q flask flask-socketio flask-cors eventlet reportlab python-dotenv requests netifaces
fi

echo "[*] Starting WiFi Audit Pro on http://localhost:5000"
echo "[*] Press Ctrl+C to stop"
echo ""

./venv/bin/python app.py
