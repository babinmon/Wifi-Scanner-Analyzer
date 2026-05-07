#!/bin/bash

# WiFi Scanner & Analyzer - Setup Script
# This script installs system dependencies and sets up the Python environment.
# ONLY FOR LINUX SYSTEMS.

set -e

echo "----------------------------------------------------------"
echo " WiFi Scanner & Analyzer - Linux Setup"
echo "----------------------------------------------------------"

# Check if running on Linux
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
    echo "[!] Error: This project only supports Linux systems."
    exit 1
fi

# Check for root/sudo
if [ "$EUID" -ne 0 ]; then
    echo "[*] Please run as root or with sudo to install system dependencies."
    SUDO="sudo"
else
    SUDO=""
fi

echo "[*] Updating package list..."
$SUDO apt update

echo "[*] Installing system dependencies (Python, iw, Aircrack-ng)..."
$SUDO apt install -y python3 python3-venv python3-pip iw aircrack-ng kismet

echo "[*] Creating virtual environment..."
python3 -m venv venv

echo "[*] Installing Python dependencies..."
./venv/bin/pip install --upgrade pip
./venv/bin/pip install -r requirements.txt

echo "[*] Setting permissions for WiFi scanning (optional but recommended)..."
# This allows the scanner to run without sudo for some operations, 
# though aircrack-ng usually still requires it.
$SUDO setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3)) || echo "[!] Could not set capabilities. You may need to run the app with sudo."

echo ""
echo "----------------------------------------------------------"
echo " Setup Complete!"
echo "----------------------------------------------------------"
echo "To run the application:"
echo "  1. sudo ./start.sh"
echo "  OR"
echo "  2. sudo ./venv/bin/python app.py"
echo ""
echo "Note: WiFi scanning usually requires root privileges (sudo)."
echo "----------------------------------------------------------"
