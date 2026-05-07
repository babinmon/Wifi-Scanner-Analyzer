# WiFi Scanner & Analyzer

**A Comprehensive Network Auditing and Security Tool**

The **WiFi Scanner & Analyzer** is a powerful, open-source Python-based application designed for security professionals, network administrators, and cybersecurity enthusiasts to audit, analyze, and secure wireless environments. Built with a focus on real-time feedback and actionable insights, this tool provides a modern, intuitive web interface for monitoring nearby WiFi networks, identifying critical security vulnerabilities, and generating professional-grade audit reports.

> **Important: This application is designed to run exclusively on Linux systems due to its dependency on low-level wireless drivers and tools.**

---

## Key Features

- **Real-Time Network Discovery**: A dynamic dashboard that visualizes discovered SSIDs, BSSIDs, signal strengths, and encryption types (WPA2, WPA3, etc.) via WebSockets.
- **Advanced Security Intelligence**: Evaluates wireless environments for threats like weak security protocols, hidden networks, and rogue access points.
- **Modular Scanning Engine**: Supports industry-standard tools like **Kismet** and **Aircrack-ng** for deep analysis, or native Linux utilities (`iwlist`, `iw`) for lightweight scanning.
- **Professional Reporting**: Generate comprehensive PDF and JSON reports using the **ReportLab** library.
- **Historical Analysis**: Stores all scan data in a structured SQLite database to track network changes over time.
- **Modern UI**: Clean, responsive web interface for easy navigation and data visualization.

---

## Technical Stack

- **Backend**: Python 3, Flask, Flask-SocketIO (WebSockets)
- **Frontend**: HTML5, CSS3, JavaScript (Chart.js for visualizations)
- **Database**: SQLite
- **Security Tools**: `iw`, `aircrack-ng`, `kismet`
- **Report Generation**: ReportLab

---

## Prerequisites

- **Operating System**: Linux (Ubuntu/Debian recommended)
- **Hardware**: A wireless adapter that supports **Monitor Mode** (required for advanced scanning features).
- **Python**: Version 3.8 or higher.

---

## Setup & Installation

Follow these steps to set up the project on your Linux machine:

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/wifi-scanner-analyzer.git
cd wifi-scanner-analyzer
```

### 2. Run the Setup Script
The provided `setup.sh` script will install necessary system dependencies (like `iw`, `aircrack-ng`, `kismet`) and create a Python virtual environment with all required packages.

```bash
chmod +x setup.sh
sudo ./setup.sh
```

---

## Running the Application

Since wireless scanning requires low-level access to network interfaces, the application generally needs to be run with **root privileges**.

### Option 1: Using the Startup Script (Recommended)
```bash
sudo ./start.sh
```

### Option 2: Manual Start
```bash
sudo ./venv/bin/python app.py
```

Once started, open your web browser and navigate to:
**http://localhost:5000**

---

## Usage Note
- Ensure your wireless interface is not being used by other managers (like NetworkManager) if you intend to put it into monitor mode.
- The analyzer module will highlight networks with weak security (e.g., WEP or open networks) in the dashboard.

## License
[MIT License](LICENSE) (Optional - you can add a license file)

---
*Disclaimer: This tool is intended for legal security auditing purposes only. Always obtain permission before testing networks you do not own.*
