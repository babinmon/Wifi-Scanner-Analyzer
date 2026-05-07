"""
Flask Main Application
REST API + WebSocket server for WiFi Audit System
"""

import os
import json
import time
import threading
import logging
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, abort
from flask_socketio import SocketIO, emit
from flask_cors import CORS

from config import Config
from modules.scanner import WiFiScanner
from modules.kismet_client import KismetClient
from modules.aircrack import AircrackerScanner
from modules.analyzer import SecurityAnalyzer
from modules.database import Database
from modules.report_generator import generate_pdf_report, generate_json_report

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)

# ── App Init ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config.from_object(Config)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='eventlet',
                    logger=False, engineio_logger=False)

# ── Module Instances ──────────────────────────────────────────────────────────
scanner = WiFiScanner()
kismet = KismetClient(Config.KISMET_URL, Config.KISMET_USER, Config.KISMET_PASS)
aircracker = AircrackerScanner()
analyzer = SecurityAnalyzer()
db = Database(Config.DATABASE_PATH)

# ── State ─────────────────────────────────────────────────────────────────────
scan_state = {
    'running': False,
    'progress': 0,
    'networks': [],
    'environment': {},
    'scan_id': None,
    'start_time': None,
}


# ───────────────────────────────────────────────────────────────────────────────
# Frontend Routes
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


# ───────────────────────────────────────────────────────────────────────────────
# API: System Status
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/api/status')
def api_status():
    interfaces = scanner.get_interfaces()
    return jsonify({
        'status': 'online',
        'interface': scanner.interface,
        'interfaces': interfaces,
        'kismet_available': False,
        'aircrack_available': aircracker.is_available(),
        'scan_running': scan_state['running'],
        'timestamp': time.time(),
    })


@app.route('/api/interfaces')
def api_interfaces():
    return jsonify({'interfaces': scanner.get_interfaces()})


# ───────────────────────────────────────────────────────────────────────────────
# API: Scan
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/api/scan/start', methods=['POST'])
def api_scan_start():
    if scan_state['running']:
        return jsonify({'error': 'Scan already running'}), 409

    data = request.get_json(silent=True) or {}
    interface = data.get('interface', scanner.interface)
    method = data.get('method', 'auto')  # auto | kismet | aircrack | iwlist
    duration = int(data.get('duration', 15))

    scan_state['running'] = True
    scan_state['progress'] = 0
    scan_state['networks'] = []
    scan_state['environment'] = {}
    scan_state['start_time'] = time.time()

    # Run in background thread
    thread = threading.Thread(
        target=_run_scan,
        args=(interface, method, duration),
        daemon=True
    )
    thread.start()

    return jsonify({'status': 'started', 'interface': interface, 'method': method})


def _run_scan(interface: str, method: str, duration: int):
    """Background scan worker."""
    try:
        socketio.emit('scan_progress', {'progress': 5, 'message': 'Initializing scanner...'})
        time.sleep(0.5)

        networks = []

        # Step 1: Try Kismet first if requested or auto
        if method in ('kismet', 'auto') and False:
            socketio.emit('scan_progress', {'progress': 20, 'message': 'Fetching data from Kismet...'})
            networks = kismet.get_networks()
            if networks:
                socketio.emit('scan_progress', {'progress': 50, 'message': f'Kismet: {len(networks)} networks found'})

        # Step 2: Native scan if Kismet unavailable or auto
        if not networks and method in ('iwlist', 'auto'):
            socketio.emit('scan_progress', {'progress': 25, 'message': f'Scanning on {interface}...'})
            networks = scanner.scan(interface=interface, timeout=duration)
            socketio.emit('scan_progress', {'progress': 60, 'message': f'Found {len(networks)} networks'})

        # Step 3: Emit each discovered network
        for i, net in enumerate(networks):
            socketio.emit('network_discovered', {'network': net})
            if i % 3 == 0:
                progress = 60 + int((i / max(len(networks), 1)) * 20)
                socketio.emit('scan_progress', {'progress': progress, 'message': f'Processing network {i+1}/{len(networks)}'})

        # Step 4: Analyze
        socketio.emit('scan_progress', {'progress': 82, 'message': 'Analyzing security...'})
        environment = analyzer.analyze_environment(networks)

        # Step 5: Save to DB
        socketio.emit('scan_progress', {'progress': 92, 'message': 'Saving results...'})
        scan_id = db.save_scan(
            networks=networks,
            environment=environment,
            interface=interface,
            method=method,
            duration=int(time.time() - scan_state['start_time'])
        )

        scan_state['networks'] = networks
        scan_state['environment'] = environment
        scan_state['scan_id'] = scan_id

        socketio.emit('scan_progress', {'progress': 100, 'message': 'Complete!'})
        socketio.emit('scan_complete', {
            'scan_id': scan_id,
            'network_count': len(networks),
            'environment': environment,
            'networks': networks,
        })

    except Exception as e:
        logger.error(f"Scan error: {e}", exc_info=True)
        socketio.emit('scan_error', {'error': str(e)})
    finally:
        scan_state['running'] = False
        scan_state['progress'] = 0


@app.route('/api/scan/stop', methods=['POST'])
def api_scan_stop():
    scan_state['running'] = False
    aircracker.stop_scan()
    return jsonify({'status': 'stopped'})


@app.route('/api/scan/results')
def api_scan_results():
    return jsonify({
        'networks': scan_state['networks'],
        'environment': scan_state['environment'],
        'scan_id': scan_state['scan_id'],
        'running': scan_state['running'],
    })


# ───────────────────────────────────────────────────────────────────────────────
# API: Analyze specific network / own network
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/api/analyze/network', methods=['POST'])
def api_analyze_network():
    data = request.get_json(silent=True) or {}
    network = data.get('network')
    if not network:
        return jsonify({'error': 'Network data required'}), 400
    result = analyzer.analyze_network(network)
    return jsonify(result.to_dict())


@app.route('/api/analyze/own', methods=['POST'])
def api_analyze_own():
    """Analyze the user's own connected network."""
    data = request.get_json(silent=True) or {}
    # Try to detect current connected network
    connected = _get_connected_network()
    # Merge with any user-provided data
    if data:
        connected.update({k: v for k, v in data.items() if v})

    result = analyzer.analyze_network(connected)
    return jsonify({
        'network': connected,
        'assessment': result.to_dict(),
    })


def _get_connected_network() -> dict:
    """Detect the currently connected WiFi network."""
    import subprocess
    import re
    network = {
        'ssid': '', 'bssid': '', 'channel': 0, 'frequency': 0.0,
        'signal_strength': -70, 'signal_percent': 60,
        'encryption': 'Unknown', 'auth_type': 'Unknown',
        'cipher': '', 'wps_enabled': False, 'hidden': False,
        'vendor': '', 'band': '', 'standard': '', 'max_rate': 0.0,
        'last_seen': time.time(), 'extra': {}
    }
    try:
        result = subprocess.run(['iwconfig'], capture_output=True, text=True, timeout=5)
        ssid_m = re.search(r'ESSID:"([^"]+)"', result.stdout)
        if ssid_m:
            network['ssid'] = ssid_m.group(1)
        freq_m = re.search(r'Frequency:([\d.]+)', result.stdout)
        if freq_m:
            network['frequency'] = float(freq_m.group(1))
            network['band'] = '5GHz' if network['frequency'] > 3.0 else '2.4GHz'
        sig_m = re.search(r'Signal level=(-?\d+)', result.stdout)
        if sig_m:
            network['signal_strength'] = int(sig_m.group(1))
            network['signal_percent'] = max(0, min(100, 2 * (network['signal_strength'] + 100)))
    except Exception:
        pass

    # Try nmcli for more details
    try:
        result = subprocess.run(
            ['nmcli', '-t', '-f', 'ACTIVE,SSID,BSSID,CHAN,SECURITY,SIGNAL', 'dev', 'wifi'],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.splitlines():
            parts = line.split(':')
            if parts[0].lower() == 'yes' and len(parts) >= 6:
                network['ssid'] = parts[1]
                network['bssid'] = parts[2].replace('\\:', ':').upper()
                ch = parts[3]
                network['channel'] = int(ch) if ch.isdigit() else 0
                security = parts[4]
                if 'WPA3' in security.upper():
                    network['encryption'] = 'WPA3'
                    network['auth_type'] = 'WPA3-SAE'
                elif 'WPA2' in security.upper():
                    network['encryption'] = 'WPA2'
                    network['auth_type'] = 'WPA2-PSK'
                elif 'WPA' in security.upper():
                    network['encryption'] = 'WPA'
                    network['auth_type'] = 'WPA-PSK'
                elif 'WEP' in security.upper():
                    network['encryption'] = 'WEP'
                    network['auth_type'] = 'WEP'
                else:
                    network['encryption'] = 'Open'
                    network['auth_type'] = 'None'
                sig = parts[5] if len(parts) > 5 else ''
                if sig.isdigit():
                    network['signal_percent'] = int(sig)
                    network['signal_strength'] = int(int(sig) / 2 - 100)
                break
    except Exception:
        pass

    return network


# ───────────────────────────────────────────────────────────────────────────────
# API: Reports
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/api/report/generate', methods=['POST'])
def api_report_generate():
    data = request.get_json(silent=True) or {}
    scan_id = data.get('scan_id') or scan_state.get('scan_id')

    if scan_id:
        scan = db.get_scan(int(scan_id))
        if not scan:
            return jsonify({'error': 'Scan not found'}), 404
        networks = scan.get('networks', [])
        environment = scan.get('environment', {})
    else:
        networks = scan_state['networks']
        environment = scan_state['environment']

    if not networks:
        return jsonify({'error': 'No scan data available. Run a scan first.'}), 400

    ts = time.time()
    filename = f'wifi_audit_{int(ts)}'

    # Generate JSON report
    json_report = generate_json_report(networks, environment, ts)
    json_path = os.path.join(Config.REPORT_DIR, f'{filename}.json')
    with open(json_path, 'w') as f:
        json.dump(json_report, f, indent=2)

    # Generate PDF report
    pdf_path = os.path.join(Config.REPORT_DIR, f'{filename}.pdf')
    try:
        generate_pdf_report(networks, environment, pdf_path, ts)
        has_pdf = True
    except Exception as e:
        logger.error(f"PDF generation failed: {e}")
        has_pdf = False

    return jsonify({
        'status': 'generated',
        'filename': filename,
        'json_url': f'/api/report/download/{filename}.json',
        'pdf_url': f'/api/report/download/{filename}.pdf' if has_pdf else None,
        'json_report': json_report,
        'has_pdf': has_pdf,
    })


@app.route('/api/report/download/<filename>')
def api_report_download(filename):
    # Security: only allow safe filenames
    if not filename.replace('-', '').replace('_', '').replace('.', '').isalnum():
        abort(400)
    path = os.path.join(Config.REPORT_DIR, filename)
    if not os.path.exists(path):
        abort(404)
    mimetype = 'application/pdf' if filename.endswith('.pdf') else 'application/json'
    return send_file(path, as_attachment=True, mimetype=mimetype)


# ───────────────────────────────────────────────────────────────────────────────
# API: History
# ───────────────────────────────────────────────────────────────────────────────

@app.route('/api/history')
def api_history():
    limit = int(request.args.get('limit', 20))
    history = db.get_scan_history(limit)
    # Format timestamps
    for h in history:
        h['timestamp_formatted'] = _format_timestamp(h['timestamp'])
    return jsonify({'history': history})


@app.route('/api/history/<int:scan_id>')
def api_history_scan(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        abort(404)
    return jsonify(scan)


@app.route('/api/history/<int:scan_id>', methods=['DELETE'])
def api_history_delete(scan_id):
    db.delete_scan(scan_id)
    return jsonify({'status': 'deleted'})


def _format_timestamp(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')


# ───────────────────────────────────────────────────────────────────────────────
# WebSocket Events
# ───────────────────────────────────────────────────────────────────────────────

@socketio.on('connect')
def on_connect():
    emit('connected', {'status': 'ok', 'scan_running': scan_state['running']})


@socketio.on('request_results')
def on_request_results():
    emit('scan_complete', {
        'scan_id': scan_state['scan_id'],
        'network_count': len(scan_state['networks']),
        'environment': scan_state['environment'],
        'networks': scan_state['networks'],
    })


# ───────────────────────────────────────────────────────────────────────────────
# Main
# ───────────────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    print("""
╔══════════════════════════════════════════════════════════╗
║   WiFi Hotspot Audit & Wireless Risk Assessment System   ║
║   Open http://localhost:5000 in your browser             ║
╚══════════════════════════════════════════════════════════╝
    """)
    socketio.run(app, host='0.0.0.0', port=5000, debug=Config.DEBUG)
