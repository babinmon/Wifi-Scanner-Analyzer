"""
Kismet REST API Client
Integrates with Kismet wireless IDS for advanced packet-level data.
"""

import requests
import logging
import time
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)


class KismetClient:
    # Cache TTL — re-check Kismet availability every 30 seconds
    _CACHE_TTL = 30

    def __init__(self, url: str = 'http://localhost:2501', username: str = 'kismet', password: str = 'kismet'):
        self.url = url.rstrip('/')
        self.username = username
        self.password = password
        self._available: Optional[bool] = None
        self._last_check: float = 0.0
        self._build_session()

    def _build_session(self):
        """Build a new requests session with current credentials."""
        self.session = requests.Session()
        # Try HTTP Basic Auth first (Kismet ≥ 2020)
        self.session.auth = (self.username, self.password)
        self.session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        })

    def is_available(self, force: bool = False) -> bool:
        """
        Check if Kismet server is running.
        Result is cached for _CACHE_TTL seconds so the LED refreshes
        automatically when Kismet starts or stops.
        Pass force=True to bypass cache immediately.
        """
        now = time.time()
        if not force and self._available is not None and (now - self._last_check) < self._CACHE_TTL:
            return self._available

        # Invalidate cache and do a fresh check
        self._available = None
        self._last_check = now

        # Attempt 1: unauthenticated server info (works even without login)
        try:
            r = requests.get(f'{self.url}/system/status.json', timeout=3)
            if r.status_code in (200, 401):
                # 401 = server is up but needs auth — still "available"
                self._available = True
                logger.info("Kismet server detected (status %d)", r.status_code)
                return True
        except Exception:
            pass

        # Attempt 2: try with credentials
        try:
            r = self.session.get(f'{self.url}/system/status.json', timeout=3)
            self._available = r.status_code == 200
            if self._available:
                logger.info("Kismet authenticated successfully")
        except requests.exceptions.ConnectionRefusedError:
            logger.debug("Kismet not running on %s", self.url)
            self._available = False
        except requests.exceptions.ConnectTimeout:
            logger.debug("Kismet connection timed out")
            self._available = False
        except Exception as e:
            logger.debug("Kismet check failed: %s", e)
            self._available = False

        return self._available

    def reset(self):
        """Force the next is_available() call to re-check immediately."""
        self._available = None
        self._last_check = 0.0
        self._build_session()

    def get_networks(self) -> List[Dict]:
        """Fetch all devices from Kismet and convert to NetworkInfo format."""
        if not self.is_available():
            return []

        try:
            # Request WiFi access points from Kismet
            payload = {
                "fields": [
                    "kismet.device.base.macaddr",
                    "kismet.device.base.name",
                    "kismet.device.base.commonname",
                    "kismet.device.base.signal/kismet.common.signal.last_signal",
                    "kismet.device.base.channel",
                    "kismet.device.base.frequency",
                    "dot11.device/dot11.device.last_beaconed_ssid_record/dot11.advertisedssid.ssid",
                    "dot11.device/dot11.device.last_bssid",
                    "dot11.device/dot11.device.last_beacon_timestamp",
                    "kismet.device.base.crypt_string",
                    "kismet.device.base.first_time",
                    "kismet.device.base.last_time",
                    "kismet.device.base.manuf",
                ]
            }
            r = self.session.post(
                f'{self.url}/devices/views/phydot11_accesspoints/devices.json',
                json=payload, timeout=15
            )
            if r.status_code != 200:
                return []

            devices = r.json()
            return [self._device_to_network(d) for d in devices if d]

        except Exception as e:
            logger.error(f"Kismet fetch error: {e}")
            return []

    def _device_to_network(self, device: Dict) -> Dict:
        """Convert Kismet device record to standard NetworkInfo dict."""
        import time

        def safe_get(d, *keys, default=None):
            for k in keys:
                if isinstance(d, dict):
                    d = d.get(k, default)
                else:
                    return default
            return d

        macaddr = safe_get(device, 'kismet.device.base.macaddr', default='00:00:00:00:00:00')
        signal = safe_get(device, 'kismet.device.base.signal',
                          'kismet.common.signal.last_signal', default=-100)
        channel_str = safe_get(device, 'kismet.device.base.channel', default='0')
        frequency = safe_get(device, 'kismet.device.base.frequency', default=0.0)
        crypt_str = safe_get(device, 'kismet.device.base.crypt_string', default='')
        manuf = safe_get(device, 'kismet.device.base.manuf', default='')
        ssid = (
            safe_get(device, 'dot11.device', 'dot11.device.last_beaconed_ssid_record',
                     'dot11.advertisedssid.ssid', default='') or
            safe_get(device, 'kismet.device.base.commonname', default='') or
            safe_get(device, 'kismet.device.base.name', default='')
        )

        # Parse encryption
        encryption, auth_type = self._parse_crypt(crypt_str)

        try:
            channel = int(channel_str)
        except (ValueError, TypeError):
            channel = 0

        freq_ghz = float(frequency) / 1000.0 if float(frequency or 0) > 100 else float(frequency or 0)
        band = '5GHz' if freq_ghz > 3.0 else '2.4GHz'
        signal_int = int(signal or -100)
        signal_percent = max(0, min(100, 2 * (signal_int + 100)))
        hidden = not bool(ssid)
        if hidden:
            ssid = f'<Hidden> {macaddr[:8]}'

        return {
            'ssid': ssid,
            'bssid': macaddr.upper(),
            'channel': channel,
            'frequency': freq_ghz,
            'signal_strength': signal_int,
            'signal_percent': signal_percent,
            'encryption': encryption,
            'auth_type': auth_type,
            'cipher': '',
            'wps_enabled': 'WPS' in crypt_str.upper(),
            'hidden': hidden,
            'vendor': manuf,
            'band': band,
            'standard': '',
            'max_rate': 0.0,
            'last_seen': time.time(),
            'extra': {'source': 'kismet', 'crypt_string': crypt_str}
        }

    def _parse_crypt(self, crypt_str: str) -> tuple:
        """Parse Kismet crypt string to encryption type."""
        if not crypt_str:
            return 'Open', 'None'
        c = crypt_str.upper()
        if 'WPA3' in c or 'SAE' in c:
            return 'WPA3', 'WPA3-SAE'
        if 'WPA2' in c or 'RSN' in c:
            return 'WPA2', 'WPA2-PSK'
        if 'WPA' in c:
            return 'WPA', 'WPA-PSK'
        if 'WEP' in c:
            return 'WEP', 'WEP'
        return 'Open', 'None'

    def get_datasources(self) -> List[Dict]:
        """Get active Kismet data sources."""
        if not self.is_available():
            return []
        try:
            r = self.session.get(f'{self.url}/datasource/all_sources.json', timeout=10)
            if r.status_code == 200:
                return r.json()
        except Exception as e:
            logger.error(f"Kismet datasource error: {e}")
        return []
