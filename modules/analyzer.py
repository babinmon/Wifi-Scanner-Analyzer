"""
Security Analyzer & Risk Assessment Engine
Evaluates WiFi networks for security vulnerabilities and assigns risk scores.
"""

import time
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass, field, asdict


# Common/default SSIDs that indicate poor security hygiene
DEFAULT_SSIDS = {
    'linksys', 'default', 'netgear', 'dlink', 'tp-link', 'tplink',
    'wifi', 'wireless', 'home', 'network', 'router', 'belkin',
    'asus', 'airport', 'actiontec', 'zyxel', 'motorola', 'arris',
    'xfinitywifi', 'spectrum', 'att', 'verizon', 'optimum',
    'homeoffice', 'myhome', 'mynetwork', 'admin', 'test'
}

@dataclass
class Vulnerability:
    id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    recommendation: str
    cvss_score: float = 0.0

    def to_dict(self):
        return asdict(self)


@dataclass
class AssessmentResult:
    bssid: str
    ssid: str
    risk_score: int  # 0-100
    risk_level: str  # CRITICAL, HIGH, MEDIUM, LOW, SAFE
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    summary: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self):
        d = asdict(self)
        return d


class SecurityAnalyzer:

    RISK_LEVELS = [
        (85, 'CRITICAL', '#ff2442'),
        (65, 'HIGH',     '#ff7733'),
        (40, 'MEDIUM',   '#ffcc00'),
        (20, 'LOW',      '#44dd88'),
        (0,  'SAFE',     '#00ccff'),
    ]

    def analyze_network(self, network: Dict) -> AssessmentResult:
        """Analyze a single network and return full assessment."""
        vulnerabilities = []
        score_deductions = 0

        encryption = network.get('encryption', 'Unknown')
        ssid = network.get('ssid', '')
        bssid = network.get('bssid', '')
        wps = network.get('wps_enabled', False)
        hidden = network.get('hidden', False)
        signal = network.get('signal_strength', -100)
        cipher = network.get('cipher', '')
        auth_type = network.get('auth_type', '')
        extra = network.get('extra', {})

        # ── 1. Encryption Type (40 pts max) ──────────────────────────────
        if encryption == 'Open':
            score_deductions += 40
            vulnerabilities.append(Vulnerability(
                id='ENC-001',
                severity='CRITICAL',
                title='No Encryption (Open Network)',
                description='This network transmits all data in plaintext. Anyone nearby can capture and read all traffic, including passwords, messages, and sensitive data.',
                recommendation='Enable WPA2 or WPA3 encryption immediately. Open networks should only be used for public guest access with a captive portal.',
                cvss_score=9.8
            ))
        elif encryption == 'WEP':
            score_deductions += 38
            vulnerabilities.append(Vulnerability(
                id='ENC-002',
                severity='CRITICAL',
                title='WEP Encryption (Completely Broken)',
                description='WEP (Wired Equivalent Privacy) was deprecated in 2004 and can be cracked in minutes using freely available tools like Aircrack-ng. All traffic is effectively unprotected.',
                recommendation='Immediately upgrade to WPA2-AES or WPA3. Replace any hardware that does not support modern encryption standards.',
                cvss_score=9.5
            ))
        elif encryption == 'WPA':
            score_deductions += 22
            vulnerabilities.append(Vulnerability(
                id='ENC-003',
                severity='HIGH',
                title='WPA (TKIP) — Deprecated Encryption',
                description='WPA with TKIP is deprecated since 2012. TKIP has known cryptographic weaknesses (Beck-Tews, TKIP MIC attacks). Modern hardware can crack it.',
                recommendation='Upgrade to WPA2-AES or WPA3. Ensure your router firmware is up to date.',
                cvss_score=7.5
            ))
        elif encryption == 'WPA2':
            score_deductions += 5
            # Check for TKIP in WPA2 (WPA2 with TKIP is still vulnerable)
            if cipher and 'TKIP' in cipher.upper():
                score_deductions += 10
                vulnerabilities.append(Vulnerability(
                    id='ENC-004',
                    severity='MEDIUM',
                    title='WPA2 with TKIP Cipher',
                    description='Using TKIP cipher with WPA2 weakens security. TKIP is vulnerable to the Beck-Tews attack.',
                    recommendation='Configure your router to use CCMP (AES) as the cipher for WPA2, not TKIP.',
                    cvss_score=5.9
                ))
        elif encryption == 'WPA3':
            score_deductions += 0  # Best current standard
        else:
            score_deductions += 15
            vulnerabilities.append(Vulnerability(
                id='ENC-005',
                severity='MEDIUM',
                title='Unknown/Unverified Encryption',
                description='Encryption type could not be determined. Network may be improperly configured.',
                recommendation='Verify network encryption settings through your router admin panel.',
                cvss_score=5.0
            ))

        # ── 2. WPS Vulnerability (20 pts max) ────────────────────────────
        if wps:
            score_deductions += 20
            vulnerabilities.append(Vulnerability(
                id='WPS-001',
                severity='HIGH',
                title='WPS (Wi-Fi Protected Setup) Enabled',
                description='WPS PIN method is vulnerable to the Reaver/Pixie-Dust brute-force attack (CVE-2011-5053). An attacker can recover the full WPA/WPA2 passphrase regardless of its strength.',
                recommendation='Disable WPS in your router admin panel. Use WPS-PBC (button) only if you must keep WPS, and disable the PIN method.',
                cvss_score=8.1
            ))

        # ── 3. Signal Strength / Proximity Risk (15 pts max) ─────────────
        if signal >= -50:
            score_deductions += 12
            vulnerabilities.append(Vulnerability(
                id='SIG-001',
                severity='MEDIUM',
                title='High Signal Strength — Extends Beyond Premises',
                description=f'Signal strength of {signal} dBm indicates the network is accessible well beyond the intended area, increasing attack surface.',
                recommendation='Reduce transmit power in router settings to limit coverage to your premises. Use directional antennas where possible.',
                cvss_score=4.3
            ))
        elif signal >= -65:
            score_deductions += 5
            vulnerabilities.append(Vulnerability(
                id='SIG-002',
                severity='LOW',
                title='Moderate Signal Overspill',
                description=f'Signal of {signal} dBm extends moderately beyond intended area.',
                recommendation='Consider reducing transmit power slightly to minimize attack surface.',
                cvss_score=2.5
            ))

        # ── 4. Hidden SSID (5 pts — security theater) ────────────────────
        if hidden:
            score_deductions += 3
            vulnerabilities.append(Vulnerability(
                id='HIDE-001',
                severity='INFO',
                title='Hidden SSID (Security Through Obscurity)',
                description='While the SSID is not broadcast, it can be trivially discovered by passive monitoring of probe requests. Hidden SSIDs provide no real security benefit.',
                recommendation='If relying on hidden SSID for security, reconsider. Focus on strong encryption and authentication instead.',
                cvss_score=1.0
            ))

        # ── 5. Default/Common SSID (10 pts) ──────────────────────────────
        ssid_lower = ssid.lower().strip()
        if any(d in ssid_lower for d in DEFAULT_SSIDS):
            score_deductions += 8
            vulnerabilities.append(Vulnerability(
                id='SSID-001',
                severity='LOW',
                title='Default or Common SSID Name',
                description=f'The SSID "{ssid}" matches a known default or common name. This may indicate the router is using factory-default settings including default credentials.',
                recommendation='Change the SSID to a unique name that does not identify the router model or ISP. Change all default router credentials.',
                cvss_score=3.9
            ))

        # ── 6. WEP IV / Crackability ──────────────────────────────────────
        iv_count = extra.get('iv_count', 0)
        if encryption == 'WEP' and iv_count > 5000:
            score_deductions = min(score_deductions + 5, 100)
            vulnerabilities.append(Vulnerability(
                id='WEP-001',
                severity='CRITICAL',
                title=f'WEP: Sufficient IVs for Cracking ({iv_count} IVs captured)',
                description='Enough initialization vectors have been captured to statistically crack this WEP key using aircrack-ng in seconds.',
                recommendation='This network has been compromised or is immediately crackable. Upgrade encryption urgently.',
                cvss_score=10.0
            ))

        # ── 7. Enterprise vs PSK ──────────────────────────────────────────
        if 'EAP' in auth_type.upper() or 'ENTERPRISE' in auth_type.upper():
            score_deductions = max(0, score_deductions - 5)  # Enterprise is more secure
            vulnerabilities.append(Vulnerability(
                id='ENT-001',
                severity='INFO',
                title='Enterprise Authentication (EAP)',
                description='Network uses 802.1X/EAP enterprise authentication, which is more secure than PSK. Ensure the RADIUS server certificate is properly configured.',
                recommendation='Verify RADIUS server certificate validity and revocation checking. Use EAP-TLS for highest security.',
                cvss_score=0.0
            ))

        # ── Final Score ───────────────────────────────────────────────────
        risk_score = min(100, max(0, score_deductions))
        risk_level, _ = self._get_risk_level(risk_score)

        # Build recommendations
        recommendations = self._build_recommendations(vulnerabilities, encryption, wps)
        summary = self._generate_summary(ssid, risk_score, risk_level, vulnerabilities)

        return AssessmentResult(
            bssid=bssid,
            ssid=ssid,
            risk_score=risk_score,
            risk_level=risk_level,
            vulnerabilities=vulnerabilities,
            recommendations=recommendations,
            summary=summary,
        )

    def _get_risk_level(self, score: int) -> Tuple[str, str]:
        for threshold, level, color in self.RISK_LEVELS:
            if score > threshold:
                return level, color
        return 'SAFE', '#00ccff'

    def _build_recommendations(self, vulns: List[Vulnerability],
                                 encryption: str, wps: bool) -> List[str]:
        recs = []
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        sorted_vulns = sorted(vulns, key=lambda v: severity_order.get(v.severity, 5))
        seen = set()
        for v in sorted_vulns:
            if v.recommendation and v.recommendation not in seen:
                recs.append(v.recommendation)
                seen.add(v.recommendation)
        # Generic best practices
        if encryption not in ['WPA2', 'WPA3']:
            recs.append('Enable WPA2 or WPA3 encryption on your router.')
        if wps:
            recs.append('Disable WPS PIN method in router admin settings.')
        recs.append('Use a strong, unique passphrase (12+ characters, mixed case, numbers, symbols).')
        recs.append('Keep router firmware updated to patch known vulnerabilities.')
        recs.append('Change default router admin credentials.')
        return recs[:10]  # Limit to top 10

    def _generate_summary(self, ssid: str, score: int, level: str,
                           vulns: List[Vulnerability]) -> str:
        critical = [v for v in vulns if v.severity == 'CRITICAL']
        high = [v for v in vulns if v.severity == 'HIGH']
        medium = [v for v in vulns if v.severity == 'MEDIUM']
        total = len(vulns)

        if level == 'CRITICAL':
            return (f'Network "{ssid}" is critically insecure (score: {score}/100). '
                    f'Found {len(critical)} critical and {len(high)} high-severity vulnerabilities. '
                    f'Immediate action required.')
        elif level == 'HIGH':
            return (f'Network "{ssid}" has significant security weaknesses (score: {score}/100). '
                    f'{len(high)} high-severity issues detected. Prompt remediation recommended.')
        elif level == 'MEDIUM':
            return (f'Network "{ssid}" has moderate security concerns (score: {score}/100). '
                    f'{len(medium)} medium-severity issues found. Action recommended.')
        elif level == 'LOW':
            return (f'Network "{ssid}" is mostly secure with minor issues (score: {score}/100). '
                    f'{total} low-priority findings noted.')
        else:
            return (f'Network "{ssid}" meets current security best practices (score: {score}/100). '
                    f'Continue monitoring for changes.')

    def analyze_environment(self, networks: List[Dict]) -> Dict:
        """Analyze all networks in scan and return environment-level assessment."""
        if not networks:
            return {'total': 0, 'risk_distribution': {}, 'stats': {}}

        assessments = [self.analyze_network(n) for n in networks]

        # Distribution
        distribution = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'SAFE': 0}
        for a in assessments:
            distribution[a.risk_level] = distribution.get(a.risk_level, 0) + 1

        # Encryption distribution
        enc_dist = {}
        for n in networks:
            enc = n.get('encryption', 'Unknown')
            enc_dist[enc] = enc_dist.get(enc, 0) + 1

        # Average risk score
        avg_score = sum(a.risk_score for a in assessments) / len(assessments)
        env_level, env_color = self._get_risk_level(avg_score)

        # Channel usage
        channel_usage = {}
        for n in networks:
            ch = n.get('channel', 0)
            if ch:
                channel_usage[str(ch)] = channel_usage.get(str(ch), 0) + 1

        # Open and WEP counts
        open_count = sum(1 for n in networks if n.get('encryption') == 'Open')
        wep_count = sum(1 for n in networks if n.get('encryption') == 'WEP')
        wps_count = sum(1 for n in networks if n.get('wps_enabled'))

        return {
            'total': len(networks),
            'average_risk_score': round(avg_score, 1),
            'environment_risk_level': env_level,
            'environment_risk_color': env_color,
            'risk_distribution': distribution,
            'encryption_distribution': enc_dist,
            'channel_usage': channel_usage,
            'open_networks': open_count,
            'wep_networks': wep_count,
            'wps_enabled_count': wps_count,
            'assessments': [a.to_dict() for a in assessments],
        }
