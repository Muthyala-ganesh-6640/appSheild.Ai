import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import get_settings


def _id_str(doc: Dict[str, Any]) -> str:
    return str(doc.get("id") or doc.get("_id") or "")


def _iso(val: Any) -> Optional[str]:
    if val is None:
        return None
    return val.isoformat() if hasattr(val, "isoformat") else str(val)


def build_report_payload(
    website: Dict[str, Any],
    scan: Dict[str, Any],
    findings: List[Dict[str, Any]],
    ai_summary: Optional[str] = None,
    comparison: Optional[Dict[str, Any]] = None,
    is_demo: bool = False,
) -> Dict[str, Any]:
    summary = scan.get("summary_data") or {}
    demo_mode = bool(is_demo or website.get("is_demo") or scan.get("is_demo"))
    disclaimer = (
        "DEMO / SIMULATED DATA: This illustrative report contains simulated sample results for "
        "fictional demo domains and is NOT a real security assessment."
        if demo_mode
        else (
            "This report reflects passive, non-invasive configuration and posture checks performed "
            "at the scan timestamp. It does not constitute a full penetration test."
        )
    )
    return {
        "platform": "AppShield AI — Intelligent Application Security Monitoring Platform",
        "is_demo": demo_mode,
        "watermark": "DEMO / SIMULATED DATA" if demo_mode else None,
        "disclaimer": disclaimer,
        "website": {
            "id": _id_str(website),
            "domain": website["domain"],
            "display_url": website.get("display_url", f"https://{website['domain']}"),
            "verification_status": website.get("demo_status_label") or website.get("verification_status", "pending"),
            "verified_at": _iso(website.get("verified_at")),
        },
        "scan": {
            "id": _id_str(scan),
            "status": scan.get("status"),
            "started_at": _iso(scan.get("started_at")),
            "completed_at": _iso(scan.get("completed_at")),
            "security_score": scan.get("security_score"),
            "score_grade": scan.get("score_grade"),
            "coverage_percentage": scan.get("coverage_percentage"),
            "category_scores": scan.get("category_scores") or {},
        },
        "ssl_results": scan.get("ssl_results") or summary.get("ssl", {}),
        "header_analysis": scan.get("header_results") or summary.get("headers", []),
        "cookie_configuration": scan.get("cookie_results") or summary.get("cookies", []),
        "http_configuration": summary.get("http_config", {}),
        "dns_results": scan.get("dns_results") or summary.get("dns", {}),
        "findings": [
            {
                "id": _id_str(f),
                "category": f.get("category"),
                "check_key": f.get("check_key"),
                "title": f.get("title"),
                "description": f.get("description"),
                "severity": f.get("severity"),
                "status": f.get("status"),
                "evidence": f.get("evidence"),
                "recommendation": f.get("recommendation"),
            }
            for f in findings
        ],
        "comparison_with_previous": comparison,
        "ai_summary": ai_summary,
    }


def write_report_files(
    website: Dict[str, Any],
    scan: Dict[str, Any],
    findings: List[Dict[str, Any]],
    ai_summary: Optional[str] = None,
    comparison: Optional[Dict[str, Any]] = None,
    is_demo: bool = False,
) -> Dict[str, str]:
    settings = get_settings()
    reports_dir = Path(settings.REPORTS_DIR)
    reports_dir.mkdir(parents=True, exist_ok=True)

    demo_mode = bool(is_demo or website.get("is_demo") or scan.get("is_demo"))
    site_id = _id_str(website)
    scan_id = _id_str(scan)
    prefix = "appshield_demo_report" if demo_mode else "appshield_report"
    base_name = f"{prefix}_site{site_id}_scan{scan_id}"
    json_path = reports_dir / f"{base_name}.json"
    pdf_path = reports_dir / f"{base_name}.pdf"

    payload = build_report_payload(
        website,
        scan,
        findings,
        ai_summary=ai_summary,
        comparison=comparison,
        is_demo=demo_mode,
    )
    json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")

    _render_pdf(pdf_path, payload)

    return {
        "pdf_path": str(pdf_path),
        "json_path": str(json_path),
    }


def _safe_para(text: Any, style) -> Paragraph:
    escaped = (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return Paragraph(escaped, style)


def _draw_demo_watermark(canvas, doc) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica-Bold", 42)
    canvas.setFillColor(colors.Color(0.86, 0.25, 0.25, alpha=0.14))
    canvas.translate(letter[0] / 2, letter[1] / 2)
    canvas.rotate(35)
    canvas.drawCentredString(0, 0, "DEMO / SIMULATED DATA")
    canvas.restoreState()


def _render_pdf(pdf_path: Path, payload: Dict[str, Any]) -> None:
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AppShieldTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    demo_banner_style = ParagraphStyle(
        "DemoBanner",
        parent=styles["BodyText"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#991B1B"),
        backColor=colors.HexColor("#FEE2E2"),
        borderPadding=6,
        spaceAfter=8,
    )
    h2_style = ParagraphStyle(
        "AppShieldH2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "AppShieldBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )

    website = payload["website"]
    scan = payload["scan"]
    is_demo = bool(payload.get("is_demo"))
    elements = []

    if is_demo:
        elements.append(
            _safe_para(
                "<b>DEMO / SIMULATED DATA</b> — Illustrative Sample Report Only (Not a Real Security Assessment)",
                demo_banner_style,
            )
        )

    elements.extend(
        [
            _safe_para(
                "AppShield AI — Security Assessment Report" + (" [DEMO]" if is_demo else ""),
                title_style,
            ),
            _safe_para(
                f"Domain: <b>{website['domain']}</b> | Scan ID: <b>{scan['id']}</b> | "
                f"Verification: <b>{str(website['verification_status']).upper()}</b>",
                body_style,
            ),
            _safe_para(
                f"Assessment Date: {scan.get('completed_at') or scan.get('started_at') or 'N/A'} | "
                f"Overall Score: <b>{scan.get('security_score', 0)}/100 ({scan.get('score_grade', 'N/A')})</b> | "
                f"Coverage: <b>{scan.get('coverage_percentage', 0)}%</b>",
                body_style,
            ),
            Spacer(1, 8),
            _safe_para(f"<i>Note: {payload['disclaimer']}</i>", body_style),
        ]
    )

    elements.append(_safe_para("Category Score Breakdown", h2_style))
    cat_rows = [["Category", "Weight", "Score %", "Passed", "Warnings", "Failed", "Skipped/Unknown"]]
    for _key, stats in (scan.get("category_scores") or {}).items():
        pct = f"{stats['percentage']}%" if stats.get("percentage") is not None else "N/A"
        cat_rows.append(
            [
                stats.get("label", _key),
                str(stats.get("target_weight", "")),
                pct,
                str(stats.get("passed", 0)),
                str(stats.get("warning", 0)),
                str(stats.get("failed", 0)),
                f"{stats.get('skipped', 0)} / {stats.get('unknown', 0)}",
            ]
        )
    cat_table = Table(
        cat_rows,
        repeatRows=1,
        colWidths=[1.9 * inch, 0.65 * inch, 0.7 * inch, 0.6 * inch, 0.7 * inch, 0.6 * inch, 1.1 * inch],
    )
    cat_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    elements.append(cat_table)

    ssl_info = payload.get("ssl_results") or {}
    elements.append(_safe_para("SSL/TLS Certificate Summary", h2_style))
    elements.append(
        _safe_para(
            f"HTTPS Available: {ssl_info.get('https_available')} | TLS Version: {ssl_info.get('tls_version') or 'N/A'} | "
            f"Chain Valid: {ssl_info.get('chain_valid')} | Hostname Match: {ssl_info.get('hostname_matched')} | "
            f"Expires: {ssl_info.get('not_after') or 'N/A'} ({ssl_info.get('days_until_expiry')} days left)",
            body_style,
        )
    )

    header_rows = [["Header", "Present", "Status", "Observed Value"]]
    for h in payload.get("header_analysis") or []:
        val = (h.get("current_value") or "—")[:65]
        header_rows.append([h.get("header_name", ""), "Yes" if h.get("present") else "No", h.get("status", ""), val])
    if len(header_rows) > 1:
        elements.append(_safe_para("HTTP Security Header Analysis", h2_style))
        hdr_table = Table(header_rows, repeatRows=1, colWidths=[1.8 * inch, 0.7 * inch, 0.8 * inch, 3.0 * inch])
        hdr_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ]
            )
        )
        elements.append(hdr_table)

    dns_info = payload.get("dns_results") or {}
    elements.append(_safe_para("DNS Configuration Summary", h2_style))
    elements.append(
        _safe_para(
            f"A Records: {', '.join(dns_info.get('A') or []) or 'None'} | "
            f"MX Records: {len(dns_info.get('MX') or [])} | "
            f"DMARC: {', '.join(dns_info.get('DMARC') or []) or 'Not found'}",
            body_style,
        )
    )

    elements.append(_safe_para("Security Findings & Remediation Recommendations", h2_style))
    finding_rows = [["Severity", "Status", "Finding", "Recommendation"]]
    for f in payload.get("findings") or []:
        finding_rows.append(
            [
                str(f.get("severity", "")).upper(),
                str(f.get("status", "")).upper(),
                _safe_para(f"<b>{f.get('title', '')}</b><br/>{str(f.get('description', ''))[:160]}", body_style),
                _safe_para(f.get("recommendation") or "No action needed.", body_style),
            ]
        )
    f_table = Table(finding_rows, repeatRows=1, colWidths=[0.75 * inch, 0.75 * inch, 2.5 * inch, 2.3 * inch])
    f_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    elements.append(f_table)

    if payload.get("ai_summary"):
        elements.append(_safe_para("AI Security Advisor Summary", h2_style))
        for para in str(payload["ai_summary"]).split("\n\n"):
            if para.strip():
                elements.append(_safe_para(para.strip().replace("\n", "<br/>"), body_style))
                elements.append(Spacer(1, 4))

    if is_demo:
        doc.build(elements, onFirstPage=_draw_demo_watermark, onLaterPages=_draw_demo_watermark)
    else:
        doc.build(elements)
