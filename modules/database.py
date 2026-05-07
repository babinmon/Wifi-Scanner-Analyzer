"""
SQLite Database Module
Persists scan history, network data, and assessment results.
"""

import sqlite3
import json
import time
import os
import logging
from typing import List, Dict, Optional
from contextlib import contextmanager

logger = logging.getLogger(__name__)


class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    @contextmanager
    def _get_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        """Initialize database schema."""
        with self._get_conn() as conn:
            conn.executescript('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    interface TEXT,
                    method TEXT,
                    duration INTEGER,
                    network_count INTEGER DEFAULT 0,
                    environment_data TEXT,
                    created_at REAL DEFAULT (unixepoch('now'))
                );

                CREATE TABLE IF NOT EXISTS networks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
                    bssid TEXT NOT NULL,
                    ssid TEXT,
                    channel INTEGER,
                    frequency REAL,
                    signal_strength INTEGER,
                    signal_percent INTEGER,
                    encryption TEXT,
                    auth_type TEXT,
                    cipher TEXT,
                    wps_enabled INTEGER DEFAULT 0,
                    hidden INTEGER DEFAULT 0,
                    vendor TEXT,
                    band TEXT,
                    standard TEXT,
                    max_rate REAL,
                    extra TEXT,
                    last_seen REAL
                );

                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
                    bssid TEXT NOT NULL,
                    ssid TEXT,
                    risk_score INTEGER,
                    risk_level TEXT,
                    vulnerabilities TEXT,
                    recommendations TEXT,
                    summary TEXT,
                    timestamp REAL
                );

                CREATE INDEX IF NOT EXISTS idx_networks_scan ON networks(scan_id);
                CREATE INDEX IF NOT EXISTS idx_networks_bssid ON networks(bssid);
                CREATE INDEX IF NOT EXISTS idx_assessments_scan ON assessments(scan_id);
            ''')

    def save_scan(self, networks: List[Dict], environment: Dict,
                  interface: str = '', method: str = 'auto',
                  duration: int = 0) -> int:
        """Save a complete scan result. Returns scan_id."""
        with self._get_conn() as conn:
            cursor = conn.execute(
                '''INSERT INTO scans (timestamp, interface, method, duration, network_count, environment_data)
                   VALUES (?, ?, ?, ?, ?, ?)''',
                (time.time(), interface, method, duration,
                 len(networks), json.dumps(environment))
            )
            scan_id = cursor.lastrowid

            for net in networks:
                conn.execute(
                    '''INSERT INTO networks
                       (scan_id, bssid, ssid, channel, frequency, signal_strength, signal_percent,
                        encryption, auth_type, cipher, wps_enabled, hidden, vendor, band,
                        standard, max_rate, extra, last_seen)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                    (scan_id, net.get('bssid', ''), net.get('ssid', ''),
                     net.get('channel', 0), net.get('frequency', 0.0),
                     net.get('signal_strength', -100), net.get('signal_percent', 0),
                     net.get('encryption', ''), net.get('auth_type', ''),
                     net.get('cipher', ''), int(net.get('wps_enabled', False)),
                     int(net.get('hidden', False)), net.get('vendor', ''),
                     net.get('band', ''), net.get('standard', ''),
                     net.get('max_rate', 0.0), json.dumps(net.get('extra', {})),
                     net.get('last_seen', time.time()))
                )

            # Save assessments
            for assessment in environment.get('assessments', []):
                conn.execute(
                    '''INSERT INTO assessments
                       (scan_id, bssid, ssid, risk_score, risk_level, vulnerabilities,
                        recommendations, summary, timestamp)
                       VALUES (?,?,?,?,?,?,?,?,?)''',
                    (scan_id, assessment['bssid'], assessment['ssid'],
                     assessment['risk_score'], assessment['risk_level'],
                     json.dumps(assessment.get('vulnerabilities', [])),
                     json.dumps(assessment.get('recommendations', [])),
                     assessment.get('summary', ''), assessment.get('timestamp', time.time()))
                )

        return scan_id

    def get_scan_history(self, limit: int = 20) -> List[Dict]:
        """Get list of past scans."""
        with self._get_conn() as conn:
            rows = conn.execute(
                '''SELECT id, timestamp, interface, method, duration, network_count
                   FROM scans ORDER BY timestamp DESC LIMIT ?''', (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[Dict]:
        """Get a specific scan with its networks and assessments."""
        with self._get_conn() as conn:
            scan = conn.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()
            if not scan:
                return None
            scan_dict = dict(scan)
            if scan_dict.get('environment_data'):
                scan_dict['environment'] = json.loads(scan_dict['environment_data'])

            networks = conn.execute(
                'SELECT * FROM networks WHERE scan_id = ?', (scan_id,)
            ).fetchall()
            scan_dict['networks'] = []
            for n in networks:
                nd = dict(n)
                nd['wps_enabled'] = bool(nd.get('wps_enabled'))
                nd['hidden'] = bool(nd.get('hidden'))
                if nd.get('extra'):
                    nd['extra'] = json.loads(nd['extra'])
                scan_dict['networks'].append(nd)

            assessments = conn.execute(
                'SELECT * FROM assessments WHERE scan_id = ?', (scan_id,)
            ).fetchall()
            scan_dict['assessments'] = []
            for a in assessments:
                ad = dict(a)
                if ad.get('vulnerabilities'):
                    ad['vulnerabilities'] = json.loads(ad['vulnerabilities'])
                if ad.get('recommendations'):
                    ad['recommendations'] = json.loads(ad['recommendations'])
                scan_dict['assessments'].append(ad)

            return scan_dict

    def get_network_history(self, bssid: str, limit: int = 50) -> List[Dict]:
        """Get history for a specific BSSID."""
        with self._get_conn() as conn:
            rows = conn.execute(
                '''SELECT n.*, s.timestamp as scan_timestamp
                   FROM networks n JOIN scans s ON n.scan_id = s.id
                   WHERE n.bssid = ? ORDER BY n.last_seen DESC LIMIT ?''',
                (bssid.upper(), limit)
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_scan(self, scan_id: int):
        """Delete a scan and its associated data."""
        with self._get_conn() as conn:
            conn.execute('DELETE FROM scans WHERE id = ?', (scan_id,))
