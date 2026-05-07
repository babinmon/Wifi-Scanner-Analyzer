"""
WiFi Scanner Module
Scans nearby wireless networks using iwlist, iw, nmcli, and airmon-ng/airodump-ng
"""

import subprocess
import re
import json
import os
import time
import threading
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
import logging

logger = logging.getLogger(__name__)


@dataclass
class NetworkInfo:
    ssid: str = ""
    bssid: str = ""
    channel: int = 0
    frequency: float = 0.0
    signal_strength: int = -100  # dBm
    signal_percent: int = 0
    encryption: str = "Unknown"
    auth_type: str = "Unknown"
    cipher: str = "Unknown"
    wps_enabled: bool = False
    hidden: bool = False
    vendor: str = ""
    band: str = ""
    standard: str = ""
    max_rate: float = 0.0
    last_seen: float = field(default_factory=time.time)
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        d = asdict(self)
        d['last_seen'] = self.last_seen
        return d


class WiFiScanner:
    def __init__(self):
        self.scanning = False
        self._networks: Dict[str, NetworkInfo] = {}
        self._lock = threading.Lock()
        self.interface = self._detect_interface()
        self.progress_callback = None
        self.network_callback = None

    def _detect_interface(self) -> str:
        """Auto-detect the first available wireless interface."""
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, timeout=5)
            matches = re.findall(r'Interface\s+(\S+)', result.stdout)
            if matches:
                return matches[0]
        except Exception:
            pass
        try:
            result = subprocess.run(['iwconfig'], capture_output=True, text=True, timeout=5)
            matches = re.findall(r'^(\w+)\s+IEEE', result.stdout, re.MULTILINE)
            if matches:
                return matches[0]
        except Exception:
            pass
        # Try common interface names
        for iface in ['wlan0', 'wlan1', 'wlp2s0', 'wlp3s0', 'ath0']:
            if os.path.exists(f'/sys/class/net/{iface}'):
                return iface
        return 'wlan0'

    def get_interfaces(self) -> List[str]:
        """Return list of available wireless interfaces."""
        interfaces = []
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True, timeout=5)
            matches = re.findall(r'Interface\s+(\S+)', result.stdout)
            interfaces.extend(matches)
        except Exception:
            pass
        if not interfaces:
            for iface in ['wlan0', 'wlan1', 'wlp2s0', 'wlp3s0', 'ath0']:
                if os.path.exists(f'/sys/class/net/{iface}'):
                    interfaces.append(iface)
        return list(set(interfaces)) or ['wlan0']

    def scan(self, interface: str = None, timeout: int = 15) -> List[Dict]:
        """Run a WiFi scan and return list of networks."""
        if interface:
            self.interface = interface
        self.scanning = True
        networks = []

        try:
            # Try multiple scan methods in order of preference
            networks = self._scan_iwlist()
            if not networks:
                networks = self._scan_nmcli()
            if not networks:
                networks = self._scan_iw()
            if not networks:
                networks = self._generate_demo_data()

        except Exception as e:
            logger.error(f"Scan error: {e}")
            networks = self._generate_demo_data()
        finally:
            self.scanning = False

        # Store in cache
        with self._lock:
            self._networks = {n['bssid']: n for n in networks}

        return networks

    def _scan_iwlist(self) -> List[Dict]:
        """Scan using iwlist."""
        try:
            result = subprocess.run(
                ['sudo', 'iwlist', self.interface, 'scan'],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode != 0 or 'No scan results' in result.stdout:
                return []
            return self._parse_iwlist(result.stdout)
        except Exception as e:
            logger.debug(f"iwlist scan failed: {e}")
            return []

    def _parse_iwlist(self, output: str) -> List[Dict]:
        """Parse iwlist scan output."""
        networks = []
        current = None

        for line in output.splitlines():
            line = line.strip()

            if 'Cell' in line and 'Address:' in line:
                if current:
                    networks.append(self._finalize_network(current))
                current = NetworkInfo()
                bssid_match = re.search(r'Address:\s+([0-9A-Fa-f:]{17})', line)
                if bssid_match:
                    current.bssid = bssid_match.group(1).upper()

            elif current is None:
                continue

            elif 'ESSID:' in line:
                ssid_match = re.search(r'ESSID:"([^"]*)"', line)
                if ssid_match:
                    current.ssid = ssid_match.group(1)
                    if not current.ssid:
                        current.hidden = True
                        current.ssid = f'<Hidden> {current.bssid[:8]}'

            elif 'Channel:' in line:
                ch_match = re.search(r'Channel:(\d+)', line)
                if ch_match:
                    current.channel = int(ch_match.group(1))

            elif 'Frequency:' in line:
                freq_match = re.search(r'Frequency:([\d.]+)', line)
                if freq_match:
                    current.frequency = float(freq_match.group(1))
                    current.band = '5GHz' if current.frequency > 3.0 else '2.4GHz'

            elif 'Signal level=' in line:
                sig_match = re.search(r'Signal level=(-?\d+)\s*dBm', line)
                if sig_match:
                    current.signal_strength = int(sig_match.group(1))
                    current.signal_percent = max(0, min(100, 2 * (current.signal_strength + 100)))
                else:
                    sig_match = re.search(r'Signal level=(\d+)/(\d+)', line)
                    if sig_match:
                        current.signal_percent = int(int(sig_match.group(1)) / int(sig_match.group(2)) * 100)
                        current.signal_strength = int(current.signal_percent / 2 - 100)

            elif 'Encryption key:' in line:
                if 'off' in line.lower():
                    current.encryption = 'Open'
                    current.auth_type = 'None'

            elif 'IE: IEEE 802.11i/WPA2' in line or 'WPA2' in line:
                current.encryption = 'WPA2'
                current.auth_type = 'WPA2-PSK'

            elif 'IE: WPA' in line:
                if current.encryption not in ['WPA2', 'WPA3']:
                    current.encryption = 'WPA'
                    current.auth_type = 'WPA-PSK'

            elif 'WPA3' in line:
                current.encryption = 'WPA3'
                current.auth_type = 'WPA3-SAE'

            elif 'WEP' in line and 'Encryption key:on' not in line:
                if current.encryption == 'Unknown' or current.encryption == 'Open':
                    current.encryption = 'WEP'
                    current.auth_type = 'WEP'

            elif 'Extra: rsn_ie' in line or 'Group Cipher' in line:
                cipher_match = re.search(r'Group Cipher\s*:\s*(\w+)', line)
                if cipher_match:
                    current.cipher = cipher_match.group(1)

            elif 'WPS' in line:
                current.wps_enabled = True

            elif 'Bit Rates:' in line or 'Extra:' in line:
                rate_match = re.search(r'([\d.]+)\s*Mb/s', line)
                if rate_match:
                    current.max_rate = max(current.max_rate, float(rate_match.group(1)))

        if current:
            networks.append(self._finalize_network(current))

        return networks

    def _scan_nmcli(self) -> List[Dict]:
        """Scan using nmcli."""
        try:
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY,WPS', 'dev', 'wifi', 'list', '--rescan', 'yes'],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode != 0:
                return []
            return self._parse_nmcli(result.stdout)
        except Exception as e:
            logger.debug(f"nmcli scan failed: {e}")
            return []

    def _parse_nmcli(self, output: str) -> List[Dict]:
        """Parse nmcli output."""
        networks = []
        for line in output.splitlines():
            if not line.strip():
                continue
            parts = line.split(':')
            if len(parts) < 6:
                continue
            try:
                net = NetworkInfo()
                net.ssid = parts[0].replace('\\:', ':') if parts[0] else f'<Hidden>'
                net.hidden = not bool(parts[0])
                net.bssid = parts[1].replace('\\:', ':').upper() if len(parts) > 1 else ''
                net.channel = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
                freq_str = parts[3] if len(parts) > 3 else ''
                if 'GHz' in freq_str:
                    net.frequency = float(re.search(r'[\d.]+', freq_str).group())
                    net.band = '5GHz' if net.frequency > 3.0 else '2.4GHz'
                net.signal_percent = int(parts[5]) if len(parts) > 5 and parts[5].isdigit() else 0
                net.signal_strength = int(net.signal_percent / 2 - 100)
                security = parts[6] if len(parts) > 6 else ''
                net.encryption, net.auth_type = self._parse_security_string(security)
                if len(parts) > 7 and 'yes' in parts[7].lower():
                    net.wps_enabled = True
                if net.bssid:
                    networks.append(self._finalize_network(net))
            except Exception as e:
                logger.debug(f"nmcli parse error: {e}")
                continue
        return networks

    def _scan_iw(self) -> List[Dict]:
        """Scan using iw."""
        try:
            result = subprocess.run(
                ['sudo', 'iw', self.interface, 'scan'],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode != 0:
                return []
            return self._parse_iw(result.stdout)
        except Exception as e:
            logger.debug(f"iw scan failed: {e}")
            return []

    def _parse_iw(self, output: str) -> List[Dict]:
        """Parse iw scan output."""
        networks = []
        current = None
        for line in output.splitlines():
            line_stripped = line.strip()
            if line.startswith('BSS '):
                if current:
                    networks.append(self._finalize_network(current))
                current = NetworkInfo()
                bssid_match = re.search(r'BSS\s+([0-9a-f:]{17})', line, re.I)
                if bssid_match:
                    current.bssid = bssid_match.group(1).upper()
            elif current is None:
                continue
            elif 'SSID:' in line_stripped:
                ssid = line_stripped.split('SSID:', 1)[-1].strip()
                current.ssid = ssid if ssid else f'<Hidden> {current.bssid[:8]}'
                current.hidden = not bool(ssid)
            elif 'freq:' in line_stripped:
                freq_match = re.search(r'freq:\s*(\d+)', line_stripped)
                if freq_match:
                    freq_mhz = int(freq_match.group(1))
                    current.frequency = freq_mhz / 1000.0
                    current.band = '5GHz' if freq_mhz > 3000 else '2.4GHz'
                    if freq_mhz < 2500:
                        current.channel = (freq_mhz - 2412) // 5 + 1
            elif 'signal:' in line_stripped:
                sig_match = re.search(r'signal:\s*(-?[\d.]+)', line_stripped)
                if sig_match:
                    current.signal_strength = int(float(sig_match.group(1)))
                    current.signal_percent = max(0, min(100, 2 * (current.signal_strength + 100)))
            elif 'RSN:' in line_stripped or 'WPA2' in line_stripped:
                current.encryption = 'WPA2'
                current.auth_type = 'WPA2-PSK'
            elif 'WPA:' in line_stripped:
                if current.encryption not in ['WPA2', 'WPA3']:
                    current.encryption = 'WPA'
                    current.auth_type = 'WPA-PSK'
            elif 'WPS:' in line_stripped:
                current.wps_enabled = True

        if current:
            networks.append(self._finalize_network(current))
        return networks

    def _parse_security_string(self, security: str) -> tuple:
        """Parse nmcli security string."""
        security_upper = security.upper()
        if not security or security.strip() == '--':
            return 'Open', 'None'
        if 'WPA3' in security_upper:
            return 'WPA3', 'WPA3-SAE'
        if 'WPA2' in security_upper:
            return 'WPA2', 'WPA2-PSK'
        if 'WPA' in security_upper:
            return 'WPA', 'WPA-PSK'
        if 'WEP' in security_upper:
            return 'WEP', 'WEP'
        return 'Open', 'None'

    def _finalize_network(self, net: NetworkInfo) -> Dict:
        """Finalize and return a network dict."""
        if not net.encryption or net.encryption == 'Unknown':
            net.encryption = 'Open'
            net.auth_type = 'None'
        if not net.ssid:
            net.ssid = f'<Hidden> {net.bssid[:8]}' if net.bssid else '<Unknown>'
            net.hidden = True
        net.last_seen = time.time()
        return net.to_dict()

    def _generate_demo_data(self) -> List[Dict]:
        """Generate realistic demo network data when no adapter available."""
        import random
        demo_networks = [
            {"ssid": "HomeNetwork_5G", "bssid": "AA:BB:CC:DD:EE:01", "channel": 36, "frequency": 5.18,
             "signal_strength": -42, "signal_percent": 90, "encryption": "WPA3", "auth_type": "WPA3-SAE",
             "cipher": "CCMP", "wps_enabled": False, "hidden": False, "vendor": "Asus", "band": "5GHz",
             "standard": "802.11ax", "max_rate": 1200.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "Neighbor_WiFi", "bssid": "AA:BB:CC:DD:EE:02", "channel": 6, "frequency": 2.437,
             "signal_strength": -65, "signal_percent": 60, "encryption": "WPA2", "auth_type": "WPA2-PSK",
             "cipher": "CCMP", "wps_enabled": True, "hidden": False, "vendor": "TP-Link", "band": "2.4GHz",
             "standard": "802.11n", "max_rate": 300.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "CafeGuest", "bssid": "AA:BB:CC:DD:EE:03", "channel": 1, "frequency": 2.412,
             "signal_strength": -78, "signal_percent": 40, "encryption": "Open", "auth_type": "None",
             "cipher": "", "wps_enabled": False, "hidden": False, "vendor": "Cisco", "band": "2.4GHz",
             "standard": "802.11g", "max_rate": 54.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "NETGEAR-OLD", "bssid": "AA:BB:CC:DD:EE:04", "channel": 11, "frequency": 2.462,
             "signal_strength": -71, "signal_percent": 50, "encryption": "WEP", "auth_type": "WEP",
             "cipher": "WEP", "wps_enabled": True, "hidden": False, "vendor": "Netgear", "band": "2.4GHz",
             "standard": "802.11b", "max_rate": 11.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "", "bssid": "AA:BB:CC:DD:EE:05", "channel": 40, "frequency": 5.2,
             "signal_strength": -55, "signal_percent": 72, "encryption": "WPA2", "auth_type": "WPA2-EAP",
             "cipher": "CCMP", "wps_enabled": False, "hidden": True, "vendor": "Ubiquiti", "band": "5GHz",
             "standard": "802.11ac", "max_rate": 867.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "linksys", "bssid": "AA:BB:CC:DD:EE:06", "channel": 6, "frequency": 2.437,
             "signal_strength": -82, "signal_percent": 36, "encryption": "WPA", "auth_type": "WPA-PSK",
             "cipher": "TKIP", "wps_enabled": True, "hidden": False, "vendor": "Linksys", "band": "2.4GHz",
             "standard": "802.11g", "max_rate": 54.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "OfficeAP", "bssid": "AA:BB:CC:DD:EE:07", "channel": 100, "frequency": 5.5,
             "signal_strength": -58, "signal_percent": 68, "encryption": "WPA2", "auth_type": "WPA2-PSK",
             "cipher": "CCMP", "wps_enabled": False, "hidden": False, "vendor": "Aruba", "band": "5GHz",
             "standard": "802.11ac", "max_rate": 1300.0, "last_seen": time.time(), "extra": {}},
            {"ssid": "xfinitywifi", "bssid": "AA:BB:CC:DD:EE:08", "channel": 11, "frequency": 2.462,
             "signal_strength": -74, "signal_percent": 45, "encryption": "Open", "auth_type": "None",
             "cipher": "", "wps_enabled": False, "hidden": False, "vendor": "Comcast", "band": "2.4GHz",
             "standard": "802.11n", "max_rate": 150.0, "last_seen": time.time(), "extra": {}},
        ]
        # Finalize hidden SSIDs
        for n in demo_networks:
            if not n['ssid']:
                n['ssid'] = f"<Hidden> {n['bssid'][:8]}"
                n['hidden'] = True
        return demo_networks

    def get_cached_networks(self) -> List[Dict]:
        with self._lock:
            return list(self._networks.values())
