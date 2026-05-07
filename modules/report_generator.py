"""
Report Generator
Creates PDF and JSON assessment reports using ReportLab.
"""

import os
import json
import time
import logging
from typing import Dict, List, Any
from datetime import datetime

logger = logging.getLogger(__name__)


def _format_timestamp(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')


def generate_json_report(scan_data: Dict, environment: Dict, timestamp: float = None) -> Dict:
    """Generate a structured JSON report."""
    ts = timestamp or time.time()
    return {
        'report_type': 'WiFi Security Assessment',
        'generated_at': _format_timestamp(ts),
        'generated_timestamp': ts,
        'version': '1.0',
        'summary': {
            'total_networks': environment.get('total', 0),
            'environment_risk_level': environment.get('environment_risk_level', 'UNKNOWN'),
            'average_risk_score': environment.get('average_risk_score', 0),
            'open_networks': environment.get('open_networks', 0),
            'wep_networks': environment.get('wep_networks', 0),
            'wps_enabled_count': environment.get('wps_enabled_count', 0),
            'encryption_distribution': environment.get('encryption_distribution', {}),
            'risk_distribution': environment.get('risk_distribution', {}),
        },
        'networks': scan_data,
        'assessments': environment.get('assessments', []),
        'recommendations': _global_recommendations(environment),
    }


def _global_recommendations(environment: Dict) -> List[str]:
    recs = []
    if environment.get('open_networks', 0) > 0:
        recs.append('Open (unencrypted) networks detected in vicinity. Avoid transmitting sensitive data on these networks.')
    if environment.get('wep_networks', 0) > 0:
        recs.append('WEP-encrypted networks detected. These are completely insecure and should be upgraded immediately.')
    if environment.get('wps_enabled_count', 0) > 0:
        recs.append('Multiple networks have WPS enabled, which is vulnerable to brute-force attacks.')
    recs.append('Use a VPN when connecting to public or untrusted WiFi networks.')
    recs.append('Enable firewall on all devices when using wireless networks.')
    recs.append('Regularly scan your network environment for new unauthorized access points.')
    return recs


def generate_pdf_report(scan_data: List[Dict], environment: Dict,
                         output_path: str, timestamp: float = None) -> str:
    """Generate a PDF security assessment report."""
    try:
        from reportlab.lib.pagesizes import A4, letter
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm, mm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            HRFlowable, PageBreak, KeepTogether
        )
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    except ImportError:
        logger.error("reportlab not installed. Run: pip install reportlab")
        raise

    ts = timestamp or time.time()
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm
    )

    # Colors
    DARK_BG = colors.HexColor('#0a0e1a')
    PRIMARY = colors.HexColor('#00d4ff')
    DANGER = colors.HexColor('#ff2442')
    WARNING = colors.HexColor('#ff7733')
    CAUTION = colors.HexColor('#ffcc00')
    SUCCESS = colors.HexColor('#44dd88')
    INFO_CLR = colors.HexColor('#aabbcc')
    WHITE = colors.white
    GRAY = colors.HexColor('#334455')

    RISK_COLORS = {
        'CRITICAL': DANGER,
        'HIGH': WARNING,
        'MEDIUM': CAUTION,
        'LOW': SUCCESS,
        'SAFE': PRIMARY,
    }

    styles = getSampleStyleSheet()

    def style(name, **kwargs):
        s = ParagraphStyle(name, parent=styles['Normal'], **kwargs)
        return s

    title_style = style('Title', fontSize=24, textColor=PRIMARY,
                         fontName='Helvetica-Bold', alignment=TA_CENTER)
    subtitle_style = style('Subtitle', fontSize=11, textColor=INFO_CLR,
                            fontName='Helvetica', alignment=TA_CENTER)
    h1_style = style('H1', fontSize=16, textColor=PRIMARY,
                      fontName='Helvetica-Bold', spaceAfter=6)
    h2_style = style('H2', fontSize=13, textColor=WHITE,
                      fontName='Helvetica-Bold', spaceAfter=4)
    body_style = style('Body', fontSize=9, textColor=INFO_CLR,
                        fontName='Helvetica', spaceAfter=3)
    bold_body = style('BoldBody', fontSize=9, textColor=WHITE,
                       fontName='Helvetica-Bold', spaceAfter=3)
    small_style = style('Small', fontSize=8, textColor=INFO_CLR, fontName='Helvetica')

    story = []

    # ── Title Page ────────────────────────────────────────────────────────
    story.append(Spacer(1, 2*cm))
    story.append(Paragraph('WiFi SECURITY ASSESSMENT REPORT', title_style))
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph(f'Generated: {_format_timestamp(ts)}', subtitle_style))
    story.append(HRFlowable(width='100%', thickness=1, color=PRIMARY))
    story.append(Spacer(1, 1*cm))

    # ── Executive Summary ─────────────────────────────────────────────────
    story.append(Paragraph('EXECUTIVE SUMMARY', h1_style))

    env_risk = environment.get('environment_risk_level', 'UNKNOWN')
    avg_score = environment.get('average_risk_score', 0)
    total = environment.get('total', 0)
    open_n = environment.get('open_networks', 0)
    wep_n = environment.get('wep_networks', 0)
    wps_n = environment.get('wps_enabled_count', 0)

    summary_data = [
        ['Metric', 'Value'],
        ['Total Networks Discovered', str(total)],
        ['Environment Risk Level', env_risk],
        ['Average Risk Score', f'{avg_score}/100'],
        ['Open (Unencrypted) Networks', str(open_n)],
        ['WEP (Broken) Networks', str(wep_n)],
        ['WPS-Enabled Networks', str(wps_n)],
    ]

    risk_color = RISK_COLORS.get(env_risk, GRAY)
    summary_table = Table(summary_data, colWidths=[10*cm, 7*cm])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), GRAY),
        ('TEXTCOLOR', (0, 0), (-1, 0), PRIMARY),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 9),
        ('TEXTCOLOR', (0, 1), (-1, -1), WHITE),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#0f1929')),
        ('BACKGROUND', (1, 2), (1, 2), risk_color),
        ('GRID', (0, 0), (-1, -1), 0.5, GRAY),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#0f1929'), colors.HexColor('#111e2e')]),
        ('LEFTPADDING', (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 0.8*cm))

    # ── Risk Distribution ─────────────────────────────────────────────────
    risk_dist = environment.get('risk_distribution', {})
    if risk_dist:
        story.append(Paragraph('RISK DISTRIBUTION', h1_style))
        rd_data = [['Risk Level', 'Count']]
        for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'SAFE']:
            count = risk_dist.get(level, 0)
            rd_data.append([level, str(count)])

        rd_table = Table(rd_data, colWidths=[8*cm, 9*cm])
        rd_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), GRAY),
            ('TEXTCOLOR', (0, 0), (-1, 0), PRIMARY),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('TEXTCOLOR', (0, 1), (-1, -1), WHITE),
            ('GRID', (0, 0), (-1, -1), 0.5, GRAY),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1),
             [RISK_COLORS.get(r, GRAY) for r in ['CRITICAL','HIGH','MEDIUM','LOW','SAFE']]),
        ]))
        story.append(rd_table)
        story.append(Spacer(1, 0.8*cm))

    # ── Network Details ───────────────────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph('NETWORK DETAILS', h1_style))

    assessments_by_bssid = {
        a['bssid']: a for a in environment.get('assessments', [])
    }

    # Sort by risk score (highest first)
    sorted_nets = sorted(
        scan_data,
        key=lambda n: assessments_by_bssid.get(n['bssid'], {}).get('risk_score', 0),
        reverse=True
    )

    for net in sorted_nets:
        bssid = net.get('bssid', 'N/A')
        assessment = assessments_by_bssid.get(bssid, {})
        risk_level = assessment.get('risk_level', 'UNKNOWN')
        risk_score = assessment.get('risk_score', 0)
        risk_clr = RISK_COLORS.get(risk_level, GRAY)

        items = []
        items.append(Paragraph(
            f"{'🔴' if risk_level in ['CRITICAL','HIGH'] else '🟡' if risk_level == 'MEDIUM' else '🟢'} "
            f"{net.get('ssid', 'Unknown')} | Risk: {risk_level} ({risk_score}/100)",
            h2_style
        ))

        net_data = [
            ['BSSID', bssid, 'Channel', str(net.get('channel', 'N/A'))],
            ['Encryption', net.get('encryption', 'N/A'), 'Band', net.get('band', 'N/A')],
            ['Signal', f"{net.get('signal_strength', 'N/A')} dBm", 'WPS', 'Yes' if net.get('wps_enabled') else 'No'],
            ['Auth Type', net.get('auth_type', 'N/A'), 'Hidden', 'Yes' if net.get('hidden') else 'No'],
            ['Vendor', net.get('vendor', 'Unknown'), 'Standard', net.get('standard', 'N/A')],
        ]

        net_table = Table(net_data, colWidths=[4*cm, 6.5*cm, 3*cm, 3.5*cm])
        net_table.setStyle(TableStyle([
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('TEXTCOLOR', (0, 0), (0, -1), PRIMARY),
            ('TEXTCOLOR', (2, 0), (2, -1), PRIMARY),
            ('TEXTCOLOR', (1, 0), (1, -1), WHITE),
            ('TEXTCOLOR', (3, 0), (3, -1), WHITE),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (2, 0), (2, -1), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#0f1929')),
            ('GRID', (0, 0), (-1, -1), 0.3, GRAY),
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#0a1420')),
            ('BACKGROUND', (2, 0), (2, -1), colors.HexColor('#0a1420')),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('LINEABOVE', (0, 0), (-1, 0), 1, risk_clr),
        ]))
        items.append(net_table)

        # Vulnerabilities for this network
        vulns = assessment.get('vulnerabilities', [])
        if vulns:
            items.append(Spacer(1, 0.2*cm))
            items.append(Paragraph('Vulnerabilities:', bold_body))
            for v in vulns:
                sev = v.get('severity', '')
                sev_color = {'CRITICAL': '#ff2442', 'HIGH': '#ff7733',
                             'MEDIUM': '#ffcc00', 'LOW': '#44dd88', 'INFO': '#aabbcc'}.get(sev, '#aabbcc')
                items.append(Paragraph(
                    f'<font color="{sev_color}"><b>[{sev}]</b></font> {v.get("title", "")} — {v.get("description", "")}',
                    small_style
                ))

        items.append(Spacer(1, 0.6*cm))
        story.append(KeepTogether(items))

    # ── Global Recommendations ────────────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph('RECOMMENDATIONS', h1_style))
    recs = _global_recommendations(environment)
    for i, rec in enumerate(recs, 1):
        story.append(Paragraph(f'{i}. {rec}', body_style))
    story.append(Spacer(1, 1*cm))

    # ── Footer ────────────────────────────────────────────────────────────
    story.append(HRFlowable(width='100%', thickness=0.5, color=GRAY))
    story.append(Paragraph(
        'This report was generated by WiFi Hotspot Audit &amp; Wireless Risk Assessment System. '
        'For professional security assessments, consult a certified security professional.',
        small_style
    ))

    # Build PDF
    doc.build(story)
    logger.info(f"PDF report saved to {output_path}")
    return output_path
