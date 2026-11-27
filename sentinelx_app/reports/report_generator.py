import io
import csv
import json
from html import escape
from datetime import datetime
from sentinelx_app.models import get_analytics_summary, get_alerts, get_incidents, get_logs

class ReportGenerator:
    """Generates SOC Incident Reports & CSV Exports."""

    @staticmethod
    def get_incident_report(incident_id):
        """Return a stable, export-friendly report model for one incident."""
        incidents = get_incidents(limit=1000)
        incident = next(
            (item for item in incidents if str(item.get('incident_id')) == str(incident_id)
             or str(item.get('id')) == str(incident_id)),
            None
        )
        if not incident:
            return None

        timeline = incident.get('timeline') or []
        resolution_events = [
            event for event in timeline
            if any(word in str(event.get('event', '')).upper() for word in ('RESOLVED', 'CLOSED', 'CONTAINED'))
        ]
        intel = incident.get('intel') or {}
        return {
            'incident_id': incident.get('incident_id'),
            'title': incident.get('title', ''),
            'severity': incident.get('severity', 'Unknown'),
            'status': incident.get('status', 'NEW'),
            'assigned_analyst': incident.get('assigned_to', 'Unassigned'),
            'source_ip': incident.get('source_ip', 'N/A'),
            'affected_asset': incident.get('affected_asset', 'N/A'),
            'category': incident.get('category', 'Uncategorized'),
            'created_at': incident.get('created_at'),
            'updated_at': incident.get('updated_at'),
            'threat_intelligence': {
                'risk_score': intel.get('risk_score', intel.get('abuse_score', 0)),
                'risk_level': intel.get('risk_level', 'UNKNOWN'),
                'country': intel.get('country', 'Unknown'),
                'country_code': intel.get('country_code', 'UN'),
                'isp': intel.get('isp', 'Unknown ISP'),
                'domain': intel.get('domain', 'N/A'),
                'abuse_reports': intel.get('abuse_reports', 0),
                'categories': intel.get('threat_categories') or intel.get('threat_types') or [],
                'last_checked': intel.get('last_checked') or intel.get('cached_at', 'N/A')
            },
            'related_alerts': incident.get('related_alerts') or [],
            'mitre_techniques': incident.get('mitre_techniques') or [],
            'timeline': timeline,
            'analyst_notes': incident.get('evidence_notes') or 'No analyst notes recorded.',
            'resolution_details': resolution_events[-1] if resolution_events else {
                'event': 'Incident remains open; no resolution details recorded.'
            }
        }

    @staticmethod
    def incident_json(incident_id):
        report = ReportGenerator.get_incident_report(incident_id)
        return json.dumps(report, indent=2, default=str) if report else None

    @staticmethod
    def incident_csv(incident_id):
        report = ReportGenerator.get_incident_report(incident_id)
        if not report:
            return None
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Incident ID', 'Title', 'Severity', 'Status', 'Assigned Analyst', 'Source IP', 'Risk Score', 'Risk Level', 'Related Alerts', 'MITRE Techniques', 'Resolution Details'])
        writer.writerow([
            report['incident_id'], report['title'], report['severity'], report['status'],
            report['assigned_analyst'], report['source_ip'],
            report['threat_intelligence']['risk_score'], report['threat_intelligence']['risk_level'],
            len(report['related_alerts']), '; '.join(report['mitre_techniques']),
            report['resolution_details'].get('event', '')
        ])
        return output.getvalue()

    @staticmethod
    def incident_html(incident_id):
        report = ReportGenerator.get_incident_report(incident_id)
        if not report:
            return None

        def safe(value):
            return escape(str(value if value is not None else 'N/A'))

        intel = report['threat_intelligence']
        alert_rows = ''.join(
            f"<tr><td>{safe(alert.get('alert_id'))}</td><td>{safe(alert.get('threat_name'))}</td>"
            f"<td>{safe(alert.get('severity'))}</td><td>{safe(alert.get('status'))}</td>"
            f"<td>{safe(alert.get('mitre_technique'))}</td></tr>"
            for alert in report['related_alerts']
        ) or '<tr><td colspan="5">No related alerts recorded.</td></tr>'
        timeline_rows = ''.join(
            f"<li><strong>{safe(event.get('time'))}</strong> {safe(event.get('event'))}</li>"
            for event in report['timeline']
        ) or '<li>No timeline events recorded.</li>'
        categories = ', '.join(safe(category) for category in intel['categories']) or 'None recorded'
        techniques = ', '.join(safe(technique) for technique in report['mitre_techniques']) or 'None recorded'

        return f'''<!doctype html><html><head><meta charset="utf-8"><title>SentinelX Incident {safe(report['incident_id'])}</title>
        <style>body{{font-family:Arial,sans-serif;color:#172033;margin:36px;line-height:1.45}}h1{{color:#0f4c5c;border-bottom:3px solid #00a6a6;padding-bottom:10px}}h2{{color:#0f4c5c;margin-top:26px}}.meta{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;background:#eef5f6;padding:16px;border-radius:6px}}.label{{display:block;color:#5d6b78;font-size:11px;text-transform:uppercase}}table{{width:100%;border-collapse:collapse}}th,td{{padding:8px;border-bottom:1px solid #d8e0e3;text-align:left}}th{{background:#17324d;color:white}}li{{margin:6px 0}}.notes{{white-space:pre-wrap;background:#f7f9fa;padding:14px;border-left:4px solid #00a6a6}}</style></head>
        <body><h1>SentinelX SOC Incident Report</h1><div>Generated {safe(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</div>
        <div class="meta"><div><span class="label">Incident ID</span><strong>{safe(report['incident_id'])}</strong></div><div><span class="label">Title</span>{safe(report['title'])}</div><div><span class="label">Severity</span>{safe(report['severity'])}</div><div><span class="label">Status</span>{safe(report['status'])}</div><div><span class="label">Assigned Analyst</span>{safe(report['assigned_analyst'])}</div><div><span class="label">Source IP</span>{safe(report['source_ip'])}</div></div>
        <h2>Threat Intelligence</h2><p><strong>{safe(intel['risk_level'])}</strong> risk, score {safe(intel['risk_score'])}; {safe(intel['country'])} / {safe(intel['isp'])}; abuse reports: {safe(intel['abuse_reports'])}. Categories: {categories}.</p>
        <h2>Related Alerts</h2><table><tr><th>Alert ID</th><th>Threat</th><th>Severity</th><th>Status</th><th>MITRE</th></tr>{alert_rows}</table>
        <h2>MITRE ATT&amp;CK Techniques</h2><p>{techniques}</p><h2>Incident Timeline</h2><ul>{timeline_rows}</ul>
        <h2>Analyst Notes</h2><div class="notes">{safe(report['analyst_notes'])}</div><h2>Resolution Details</h2><p>{safe(report['resolution_details'].get('event'))}</p></body></html>'''

    @staticmethod
    def incident_pdf(incident_id):
        html = ReportGenerator.incident_html(incident_id)
        if html is None:
            return None
        try:
            from weasyprint import HTML
            return HTML(string=html).write_pdf()
        except ImportError as exc:
            raise RuntimeError('PDF export requires the weasyprint package') from exc

    @staticmethod
    def dashboard_data():
        incidents = get_incidents(limit=1000)
        return {
            'total': len(incidents),
            'critical': sum(1 for item in incidents if str(item.get('severity', '')).upper() == 'CRITICAL'),
            'resolved': sum(1 for item in incidents if str(item.get('status', '')).upper() in ('RESOLVED', 'CLOSED')),
            'recent': incidents[:10]
        }

    @staticmethod
    def generate_html_report():
        """Creates an executive HTML security report ready for printing/PDF conversion."""
        summary = get_analytics_summary()
        alerts = get_alerts(limit=50)

        alert_rows_html = ""
        for a in alerts:
            sev_color = "#FF2E93" if a['severity'] == "Critical" else ("#FF7B00" if a['severity'] == "High" else "#00F2FE")
            alert_rows_html += f"""
            <tr>
                <td><strong>{a['alert_id']}</strong></td>
                <td>{a['timestamp']}</td>
                <td style="color:{sev_color}; font-weight:bold;">{a['severity']}</td>
                <td>{a['threat_name']}</td>
                <td><code>{a['source_ip']}</code></td>
                <td><span class="badge">{a['mitre_technique']}</span></td>
                <td>{a['status']}</td>
            </tr>
            """

        top_ips_html = "".join([f"<li><code>{ip['source_ip']}</code> - {ip['cnt']} security events</li>" for ip in summary['top_ips']])

        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>SentinelX Executive SOC Incident Report</title>
            <style>
                body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f8fafc; color: #1e293b; padding: 2rem; line-height: 1.6; }}
                .container {{ max-width: 900px; margin: 0 auto; background: #fff; padding: 2.5rem; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); }}
                .header {{ display: flex; justify-content: space-between; border-bottom: 2px solid #00F2FE; padding-bottom: 1rem; margin-bottom: 2rem; }}
                .title {{ font-size: 1.8rem; color: #0f172a; font-weight: 800; }}
                .stat-box {{ display: flex; gap: 1rem; margin-bottom: 2rem; }}
                .stat-card {{ flex: 1; background: #f1f5f9; padding: 1rem; border-radius: 6px; text-align: center; border-left: 4px solid #00F2FE; }}
                .stat-card.critical {{ border-left-color: #FF2E93; }}
                .stat-val {{ font-size: 1.8rem; font-weight: bold; margin-top: 0.3rem; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; font-size: 0.9rem; }}
                th, td {{ padding: 0.6rem 0.8rem; text-align: left; border-bottom: 1px solid #e2e8f0; }}
                th {{ background: #0f172a; color: #fff; }}
                .badge {{ background: #e2e8f0; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-family: monospace; }}
                .recom-box {{ background: #eff6ff; border: 1px solid #bfdbfe; padding: 1rem; border-radius: 6px; margin-top: 2rem; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <div>
                        <div class="title">🛡️ SentinelX SOC Executive Incident Report</div>
                        <div style="color: #64748b;">Automated Threat Intelligence & Security Audit</div>
                    </div>
                    <div style="text-align: right; color: #64748b; font-size: 0.85rem;">
                        <div>Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                        <div>Generated by: SentinelX SOC Engine</div>
                    </div>
                </div>

                <div class="stat-box">
                    <div class="stat-card">
                        <div>Total Logs Analyzed</div>
                        <div class="stat-val">{summary['total_logs']}</div>
                    </div>
                    <div class="stat-card">
                        <div>Total Alerts Triggered</div>
                        <div class="stat-val">{summary['total_alerts']}</div>
                    </div>
                    <div class="stat-card critical">
                        <div>Critical Threats</div>
                        <div class="stat-val" style="color:#FF2E93;">{summary['critical_alerts']}</div>
                    </div>
                </div>

                <h3>🚨 Recent Incident & Threat Log</h3>
                <table>
                    <thead>
                        <tr>
                            <th>Alert ID</th>
                            <th>Time</th>
                            <th>Severity</th>
                            <th>Threat Name</th>
                            <th>Attacker IP</th>
                            <th>MITRE Technique</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        {alert_rows_html or "<tr><td colspan='7'>No active threat alerts recorded.</td></tr>"}
                    </tbody>
                </table>

                <h3 style="margin-top:2rem;">⚠️ Top Suspicious Origin IPs</h3>
                <ul>
                    {top_ips_html or "<li>No external suspicious IPs identified.</li>"}
                </ul>

                <div class="recom-box">
                    <h4 style="margin-top:0; color:#1e40af;">💡 SOC Analyst Strategic Recommendations</h4>
                    <ol>
                        <li>Enforce SSH Public Key Authentication and change standard SSH listening port.</li>
                        <li>Implement automatic IP drop rules using <code>iptables</code> or Fail2ban for IPs exceeding 3 failed authentication attempts.</li>
                        <li>Audit user permissions in <code>/etc/sudoers</code> and review interactive shell privileges.</li>
                    </ol>
                </div>
            </div>
        </body>
        </html>
        """
        return html

    @staticmethod
    def export_alerts_csv():
        """Generates CSV output buffer for alerts."""
        alerts = get_alerts(limit=500)
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['Alert ID', 'Timestamp', 'Severity', 'Threat Name', 'Category', 'Source IP', 'Username', 'MITRE Technique', 'Status', 'Explanation'])

        for a in alerts:
            writer.writerow([
                a['alert_id'], a['timestamp'], a['severity'], a['threat_name'], 
                a['category'], a['source_ip'], a['username'], a['mitre_technique'], 
                a['status'], a['explanation']
            ])
        return output.getvalue()
