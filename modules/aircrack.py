"""
Aircrack-ng Integration Module
Wraps airmon-ng and airodump-ng for passive monitor mode scanning.
Reads airodump-ng CSV output to enhance scan data.
"""

import subprocess
import os
import re
import csv
import time
import signal
import logging
from typing import List, Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class AircrackerScanner:
    def __init__(self):
        self.process = None
        self.capture_dir = '/tmp/wifi_audit_captures'
        os.makedirs(self.capture_dir, exist_ok=True)
        self._tools_available = {}

    def check_tools(self) -> Dict[str, bool]:
        """Check which aircrack-ng tools are available."""
        tools = ['airmon-ng', 'airodump-ng', 'aircrack-ng', 'aireplay-ng']
        for tool in tools:
            try:
                result = subprocess.run(['which', tool], capture_output=True, timeout=3)
                self._tools_available[tool] = result.returncode == 0
            except Exception:
                self._tools_available[tool] = False
        return self._tools_available

    def is_available(self) -> bool:
        """Check if aircrack-ng suite is installed."""
        if not self._tools_available:
            self.check_tools()
        return self._tools_available.get('airodump-ng', False)

    def get_monitor_interfaces(self) -> List[str]:
        """Get interfaces already in monitor mode."""
        interfaces = []
        try:
            result = subprocess.run(['iwconfig'], capture_output=True, text=True, timeout=5)
            for line in result.stdout.splitlines():
                if 'Monitor' in line:
                    iface_match = re.match(r'^(\w+)', line)
                    if iface_match:
                        interfaces.append(iface_match.group(1))
        except Exception:
            pass
        return interfaces

    def enable_monitor_mode(self, interface: str) -> Optional[str]:
        """Enable monitor mode on the specified interface."""
        try:
            # Kill interfering processes first
            subprocess.run(['sudo', 'airmon-ng', 'check', 'kill'],
                           capture_output=True, timeout=10)
            time.sleep(1)
            # Start monitor mode
            result = subprocess.run(
                ['sudo', 'airmon-ng', 'start', interface],
                capture_output=True, text=True, timeout=15
            )
            output = result.stdout + result.stderr
            # Detect new monitor interface name
            mon_match = re.search(r'(mon\d+|\w+mon)', output)
            if mon_match:
                return mon_match.group(1)
            # Try appending 'mon'
            return f'{interface}mon'
        except Exception as e:
            logger.error(f"Monitor mode error: {e}")
            return None

    def disable_monitor_mode(self, monitor_interface: str, original_interface: str = None):
        """Disable monitor mode and restore managed mode."""
        try:
            subprocess.run(['sudo', 'airmon-ng', 'stop', monitor_interface],
                           capture_output=True, timeout=10)
            if original_interface:
                subprocess.run(['sudo', 'ifconfig', original_interface, 'up'],
                               capture_output=True, timeout=5)
        except Exception as e:
            logger.error(f"Disable monitor mode error: {e}")

    def run_passive_scan(self, monitor_interface: str, duration: int = 30,
                         channel: int = None) -> List[Dict]:
        """Run airodump-ng passive scan and parse results."""
        timestamp = int(time.time())
        prefix = os.path.join(self.capture_dir, f'scan_{timestamp}')

        cmd = ['sudo', 'airodump-ng', '--output-format', 'csv',
               '-w', prefix]
        if channel:
            cmd += ['--channel', str(channel)]
        cmd.append(monitor_interface)

        logger.info(f"Starting airodump-ng: {' '.join(cmd)}")

        try:
            self.process = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setsid
            )
            time.sleep(duration)
            os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
            self.process = None
        except Exception as e:
            logger.error(f"airodump-ng error: {e}")
            if self.process:
                try:
                    self.process.terminate()
                except Exception:
                    pass
                self.process = None

        # Parse the CSV output
        csv_file = f'{prefix}-01.csv'
        if os.path.exists(csv_file):
            return self.parse_airodump_csv(csv_file)
        return []

    def parse_airodump_csv(self, csv_path: str) -> List[Dict]:
        """Parse airodump-ng CSV output file."""
        networks = []
        clients = []
        in_clients_section = False

        try:
            with open(csv_path, 'r', errors='ignore') as f:
                reader = csv.reader(f)
                for row in reader:
                    if not row:
                        continue
                    row = [cell.strip() for cell in row]

                    # Detect section headers
                    if row[0].startswith('BSSID'):
                        if 'Station MAC' in row[0] or (len(row) > 1 and 'Station' in row[1]):
                            in_clients_section = True
                        else:
                            in_clients_section = False
                        continue

                    if in_clients_section:
                        if len(row) >= 6:
                            clients.append({
                                'station_mac': row[0],
                                'bssid': row[5] if len(row) > 5 else '',
                                'power': row[3] if len(row) > 3 else '',
                                'packets': row[4] if len(row) > 4 else '',
                            })
                    else:
                        if len(row) < 14:
                            continue
                        try:
                            bssid = row[0].strip()
                            if not re.match(r'[0-9A-Fa-f:]{17}', bssid):
                                continue
                            power = int(row[8].strip()) if row[8].strip().lstrip('-').isdigit() else -100
                            signal_percent = max(0, min(100, 2 * (power + 100)))
                            beacons = int(row[9].strip()) if row[9].strip().isdigit() else 0
                            data_frames = int(row[10].strip()) if row[10].strip().isdigit() else 0
                            channel_str = row[3].strip()
                            channel = int(channel_str) if channel_str.isdigit() else 0
                            encryption = row[5].strip()
                            cipher = row[6].strip()
                            auth = row[7].strip()
                            ssid = row[13].strip()
                            hidden = not bool(ssid)
                            if hidden:
                                ssid = f'<Hidden> {bssid[:8]}'

                            enc_type = self._map_encryption(encryption, cipher, auth)
                            freq = 2.412 + (channel - 1) * 0.005 if channel <= 14 else 5.0 + (channel - 36) * 0.005
                            band = '2.4GHz' if channel <= 14 else '5GHz'

                            networks.append({
                                'ssid': ssid,
                                'bssid': bssid.upper(),
                                'channel': channel,
                                'frequency': round(freq, 3),
                                'signal_strength': power,
                                'signal_percent': signal_percent,
                                'encryption': enc_type,
                                'auth_type': auth,
                                'cipher': cipher,
                                'wps_enabled': False,
                                'hidden': hidden,
                                'vendor': '',
                                'band': band,
                                'standard': '',
                                'max_rate': 0.0,
                                'last_seen': time.time(),
                                'extra': {
                                    'source': 'airodump-ng',
                                    'beacons': beacons,
                                    'data_frames': data_frames,
                                    'iv_count': data_frames,
                                    'raw_encryption': encryption,
                                }
                            })
                        except (ValueError, IndexError) as e:
                            logger.debug(f"Parse row error: {e}")
                            continue

        except Exception as e:
            logger.error(f"CSV parse error: {e}")

        return networks

    def check_weak_ivs(self, network: Dict) -> Dict:
        """
        Check if a WEP network has enough IVs captured to indicate crackability.
        Returns vulnerability flags.
        """
        result = {'crackable': False, 'iv_count': 0, 'recommendation': ''}
        if network.get('encryption') != 'WEP':
            return result
        iv_count = network.get('extra', {}).get('iv_count', 0)
        result['iv_count'] = iv_count
        if iv_count > 5000:
            result['crackable'] = True
            result['recommendation'] = f'WEP network has {iv_count} IVs captured — potentially crackable. Upgrade to WPA2/WPA3 immediately.'
        elif iv_count > 0:
            result['recommendation'] = f'WEP detected with {iv_count} IVs. WEP is deprecated and highly vulnerable.'
        else:
            result['recommendation'] = 'WEP encryption detected. This protocol is completely broken and should be replaced immediately.'
        return result

    def _map_encryption(self, encryption: str, cipher: str, auth: str) -> str:
        """Map airodump-ng encryption fields to standard type."""
        e = encryption.upper()
        if 'WPA2' in e:
            return 'WPA2'
        if 'WPA' in e:
            return 'WPA'
        if 'WEP' in e:
            return 'WEP'
        if 'OPN' in e or 'OPEN' in e or not e:
            return 'Open'
        return encryption or 'Unknown'

    def stop_scan(self):
        """Stop any running airodump-ng process."""
        if self.process:
            try:
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
            except Exception:
                pass
            self.process = None
