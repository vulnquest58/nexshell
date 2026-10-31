#!/usr/bin/env python3
"""
NexShell v3 — Reports API  (c2/api/reports.py)
REST endpoints for report generation.

All untrusted values (findings, hosts, loot, agent metadata) are HTML-escaped
before being written into the HTML report: report contents come straight from
compromised hosts, so unescaped interpolation was a stored-XSS vector for any
operator who opened the file.
"""

import asyncio
import functools
import html
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from c2.auth import require_auth
from core.timeutil import utcnow

router = APIRouter(prefix="/reports", tags=["reports"],
                   dependencies=[Depends(require_auth)])


class ReportRequest(BaseModel):
    title:       Optional[str]  = "NexShell Engagement Report"
    format:      str            = "json"    # json / html / pdf (pdf requires reportlab)
    report_type: str            = "technical"  # technical / executive
    # Secrets are opt-in: an engagement report is routinely shared with a
    # client, so plaintext credentials must never be included by default.
    include_creds:  bool        = False
    include_loot:   bool        = True
    operation_name: Optional[str] = None


def _esc(value) -> str:
    """HTML-escape an untrusted value for safe interpolation."""
    return html.escape(str(value if value is not None else ''), quote=True)


def get_db(request: Request):
    return request.app.state.nex_db


def get_vault(request: Request):
    return getattr(request.app.state, 'vault', None)


async def _run_sync(fn, *args, **kwargs):
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, functools.partial(fn, *args, **kwargs))


@router.post("/generate")
async def generate_report(body: ReportRequest, request: Request,
                          token_data: dict = Depends(require_auth)):
    """Generate a comprehensive engagement report."""
    db    = get_db(request)
    vault = get_vault(request)

    # Only admins/operators may pull decrypted secrets into a report.
    role = str(token_data.get('role') or '').lower()
    want_creds = bool(body.include_creds) and role in ('admin', 'operator')

    # Gather data from existing NexShell DB
    findings    = _safe_fetch(db, "SELECT * FROM findings ORDER BY severity DESC") or []
    hosts       = _safe_fetch(db, "SELECT * FROM hosts") or []
    loot        = _safe_fetch(db, "SELECT * FROM loot ORDER BY ts DESC LIMIT 500") if body.include_loot else []
    credentials = []
    if want_creds and vault is not None:
        credentials = await _run_sync(vault.get_all)
    agents      = _safe_fetch(db, "SELECT * FROM c2_agents WHERE status='active'") or []

    # Stats
    stats = {
        'total_findings':  len(findings),
        'critical':        sum(1 for f in findings if f.get('severity','').lower() == 'critical'),
        'high':            sum(1 for f in findings if f.get('severity','').lower() == 'high'),
        'medium':          sum(1 for f in findings if f.get('severity','').lower() == 'medium'),
        'low':             sum(1 for f in findings if f.get('severity','').lower() == 'low'),
        'total_hosts':     len(hosts),
        'total_loot':      len(loot or []),
        'total_creds':     len(credentials),
        'total_agents':    len(agents),
    }

    # MITRE coverage
    mitre_ttps = {}
    for f in findings:
        tid = f.get('mitre_id', '')
        if tid:
            mitre_ttps[tid] = mitre_ttps.get(tid, 0) + 1

    data = {
        'title':       body.title,
        'generated':   utcnow().isoformat(),
        'report_type': body.report_type,
        'stats':       stats,
        'findings':    findings,
        'hosts':       hosts,
        'credentials': credentials,
        'loot':        loot or [],
        'agents':      agents,
        'mitre_ttps':  mitre_ttps,
    }

    if body.format == 'json':
        return JSONResponse(content=data)

    elif body.format == 'html':
        html = _build_html_report(data)
        return Response(
            content=html,
            media_type="text/html",
            headers={"Content-Disposition": "attachment; filename=report.html"}
        )

    elif body.format == 'pdf':
        try:
            pdf = _build_pdf_report(data)
            return Response(
                content=pdf,
                media_type="application/pdf",
                headers={"Content-Disposition": "attachment; filename=report.pdf"}
            )
        except ImportError:
            raise HTTPException(422, "PDF generation requires 'reportlab'. Run: pip install reportlab")

    else:
        raise HTTPException(400, f"Unknown format '{body.format}'. Use: json, html, pdf")


def _safe_fetch(db, query: str):
    try:
        import sqlite3
        conn = db._conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query).fetchall()
        return [dict(r) for r in rows] if rows else []
    except Exception:
        return []


def _build_html_report(data: dict) -> str:
    """Generate a standalone HTML report (all untrusted values escaped)."""
    s = data['stats']
    findings_html = ""
    for f in data['findings']:
        sev   = str(f.get('severity', 'info')).lower()
        color = {'critical': '#ff4757', 'high': '#ff6b35',
                 'medium': '#ffa502', 'low': '#2ed573', 'info': '#1e90ff'}.get(sev, '#888')
        findings_html += f"""
        <tr>
            <td style='color:{color};font-weight:bold'>{_esc(str(f.get('severity','')).upper())}</td>
            <td>{_esc(f.get('title',''))}</td>
            <td>{_esc(f.get('host',''))}</td>
            <td>{_esc(f.get('mitre_id',''))}</td>
            <td>{_esc(str(f.get('recommendation',''))[:80])}</td>
        </tr>"""

    creds_html = ""
    for c in data['credentials'][:100]:
        creds_html += f"""
        <tr>
            <td>{_esc(c.get('username',''))}</td>
            <td>{_esc(c.get('domain',''))}</td>
            <td>{_esc(c.get('cred_type',''))}</td>
            <td>{_esc(c.get('source',''))}</td>
            <td><code>{'*' * min(len(str(c.get('secret',''))), 8)}</code></td>
        </tr>"""

    mitre_html = ""
    for tid, count in data['mitre_ttps'].items():
        mitre_html += f"<span style='background:#7c3aed;color:white;padding:4px 8px;margin:4px;border-radius:4px;display:inline-block'>{_esc(tid)} ({_esc(count)})</span>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{_esc(data['title'])}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #c9d1d9; padding: 40px; }}
  h1 {{ color: #7c3aed; font-size: 2.5rem; margin-bottom: 8px; }}
  h2 {{ color: #58a6ff; margin: 32px 0 16px; font-size: 1.4rem; border-bottom: 1px solid #30363d; padding-bottom: 8px; }}
  .meta {{ color: #8b949e; margin-bottom: 32px; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin-bottom: 32px; }}
  .stat-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; text-align: center; }}
  .stat-card .num {{ font-size: 2.5rem; font-weight: bold; color: #7c3aed; }}
  .stat-card .lbl {{ font-size: 0.85rem; color: #8b949e; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 0.9rem; }}
  th {{ background: #7c3aed; color: white; padding: 12px 16px; text-align: left; }}
  td {{ padding: 10px 16px; border-bottom: 1px solid #21262d; }}
  tr:hover td {{ background: #161b22; }}
  code {{ background: #21262d; padding: 2px 6px; border-radius: 4px; font-family: monospace; }}
  .footer {{ margin-top: 48px; color: #8b949e; font-size: 0.8rem; text-align: center; }}
</style>
</head>
<body>
<h1>⚡ {_esc(data['title'])}</h1>
<p class="meta">Generated: {_esc(data['generated'])} | Type: {_esc(str(data['report_type']).title())}</p>

<h2>📊 Executive Summary</h2>
<div class="stats-grid">
  <div class="stat-card"><div class="num">{s['total_agents']}</div><div class="lbl">Agents</div></div>
  <div class="stat-card"><div class="num">{s['total_findings']}</div><div class="lbl">Findings</div></div>
  <div class="stat-card"><div class="num" style="color:#ff4757">{s['critical']}</div><div class="lbl">Critical</div></div>
  <div class="stat-card"><div class="num" style="color:#ff6b35">{s['high']}</div><div class="lbl">High</div></div>
  <div class="stat-card"><div class="num">{s['total_creds']}</div><div class="lbl">Credentials</div></div>
  <div class="stat-card"><div class="num">{s['total_hosts']}</div><div class="lbl">Hosts</div></div>
</div>

<h2>🎯 MITRE ATT&amp;CK Coverage</h2>
<div>{mitre_html or '<p style="color:#8b949e">No MITRE mappings recorded yet.</p>'}</div>

<h2>🔍 Security Findings</h2>
<table>
  <tr><th>Severity</th><th>Title</th><th>Host</th><th>MITRE</th><th>Recommendation</th></tr>
  {findings_html or '<tr><td colspan="5" style="color:#8b949e;text-align:center">No findings recorded</td></tr>'}
</table>

<h2>🔑 Credentials Harvested</h2>
<table>
  <tr><th>Username</th><th>Domain</th><th>Type</th><th>Source</th><th>Secret</th></tr>
  {creds_html or '<tr><td colspan="5" style="color:#8b949e;text-align:center">No credentials in vault</td></tr>'}
</table>

<div class="footer">NexShell C2 v3.0 — For authorized security testing only</div>
</body>
</html>"""


def _build_pdf_report(data: dict) -> bytes:
    """Generate PDF report using ReportLab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                     Table, TableStyle)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from io import BytesIO

    buf  = BytesIO()
    doc  = SimpleDocTemplate(buf, pagesize=A4)
    styl = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle('T', parent=styl['Heading1'],
        fontSize=24, textColor=colors.HexColor('#7c3aed'),
        spaceAfter=12, alignment=1)

    story.append(Paragraph(_esc(data['title']), title_style))
    story.append(Paragraph(_esc(f"Generated: {data['generated']}"), styl['Normal']))
    story.append(Spacer(1, 20))

    # Stats
    s = data['stats']
    story.append(Paragraph("Executive Summary", styl['Heading2']))
    tdata = [["Metric", "Count"],
             ["Active Agents",     str(s['total_agents'])],
             ["Total Findings",    str(s['total_findings'])],
             ["Critical",         str(s['critical'])],
             ["High",             str(s['high'])],
             ["Credentials",      str(s['total_creds'])],
             ["Compromised Hosts", str(s['total_hosts'])]]

    t = Table(tdata, colWidths=[220, 100])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#7c3aed')),
        ('TEXTCOLOR',  (0,0), (-1,0), colors.white),
        ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
        ('GRID',       (0,0), (-1,-1), 0.5, colors.HexColor('#30363d')),
        ('BACKGROUND', (0,1), (-1,-1), colors.HexColor('#161b22')),
        ('TEXTCOLOR',  (0,1), (-1,-1), colors.white),
        ('ROWBACKGROUNDS', (0,1), (-1,-1),
         [colors.HexColor('#161b22'), colors.HexColor('#0d1117')]),
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    # Findings
    if data['findings']:
        story.append(Paragraph("Security Findings", styl['Heading2']))
        fdata = [["Severity", "Title", "Host", "MITRE"]]
        SEV_COLORS = {'critical': '#ff4757', 'high': '#ff6b35',
                      'medium':   '#ffa502', 'low':  '#2ed573'}
        for f in data['findings'][:80]:
            fdata.append([
                _esc(str(f.get('severity', 'info')).upper()),
                _esc(str(f.get('title', ''))[:60]),
                _esc(f.get('host', '')),
                _esc(f.get('mitre_id', '')),
            ])
        ft = Table(fdata, colWidths=[70, 220, 100, 60])
        ft.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#7c3aed')),
            ('TEXTCOLOR',  (0,0), (-1,0), colors.white),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID',       (0,0), (-1,-1), 0.5, colors.grey),
            ('FONTSIZE',   (0,0), (-1,-1), 8),
        ]))
        story.append(ft)

    doc.build(story)
    return buf.getvalue()
