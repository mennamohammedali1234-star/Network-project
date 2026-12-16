"""Report exporters in JSON, Markdown, and standalone printable HTML formats."""

from __future__ import annotations

import html
import json
from typing import Any


def export_json(report: dict[str, Any]) -> str:
    """Serialize analysis report to pretty-printed UTF-8 JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2)


def export_markdown(report: dict[str, Any], lang: str = "en") -> str:
    """Render an analysis report as structured Markdown in English or Arabic."""
    is_ar = lang.lower() == "ar"
    title_key = "title_ar" if is_ar else "title_en"
    category_key = "category_ar" if is_ar else "category_en"
    severity_key = "severity_ar" if is_ar else "severity_en"
    explanation_key = "explanation_ar" if is_ar else "explanation_en"
    remediation_key = "remediation_ar" if is_ar else "remediation_en"
    risk_level_label = report.get("risk_level_ar" if is_ar else "risk_level_en", "")
    summary_text = report.get("summary_ar" if is_ar else "summary_en", "")

    if is_ar:
        lines = [
            "# تقرير الفحص الأمني الدفاعي",
            "",
            f"- **رقم الفحص (Scan ID):** `{report.get('scan_id', '')}`",
            f"- **نوع الفحص:** `{report.get('scan_type', '')}`",
            f"- **الهدف المفحوص:** `{report.get('target_preview', '')}`",
            f"- **درجة الخطورة:** `{report.get('risk_score', 0)}/100` ({risk_level_label})",
            f"- **التاريخ (UTC):** `{report.get('created_at', '')}`",
            "",
            "## الملخص التنفيذي",
            summary_text,
            "",
            "## المؤشرات والنتائج المكتشفة",
        ]
    else:
        lines = [
            "# Defensive Security Analysis Report",
            "",
            f"- **Scan ID:** `{report.get('scan_id', '')}`",
            f"- **Scan Type:** `{report.get('scan_type', '')}`",
            f"- **Target:** `{report.get('target_preview', '')}`",
            f"- **Risk Score:** `{report.get('risk_score', 0)}/100` ({risk_level_label})",
            f"- **Timestamp (UTC):** `{report.get('created_at', '')}`",
            "",
            "## Executive Summary",
            summary_text,
            "",
            "## Detected Findings & Indicators",
        ]

    findings = report.get("findings", [])
    if not findings:
        lines.append(
            "- لم يتم رصد أي مؤشرات خطر في الفحص الساكن."
            if is_ar
            else "- No risk indicators were detected during static analysis."
        )
    else:
        for idx, item in enumerate(findings, start=1):
            title = item.get(title_key) or item.get("title_en") or item.get("title_ar", "")
            category = item.get(category_key) or item.get("category", "")
            sev_label = item.get(severity_key) or item.get("severity", "")
            explanation = item.get(explanation_key) or item.get("explanation_en") or item.get("explanation_ar", "")
            remediation = item.get(remediation_key) or item.get("remediation_en") or item.get("remediation_ar", "")
            if is_ar:
                lines.extend(
                    [
                        f"### {idx}. {title} (`{item.get('rule_id', '')}`)",
                        f"- **الفئة:** {category}",
                        f"- **الشدة:** {sev_label} (`{item.get('severity', '')}`)",
                        f"- **الدليل المرصود:** `{item.get('evidence', '')}`",
                        f"- **التحليل:** {explanation}",
                        f"- **التوصية الوقائية:** {remediation}",
                        "",
                    ]
                )
            else:
                lines.extend(
                    [
                        f"### {idx}. {title} (`{item.get('rule_id', '')}`)",
                        f"- **Category:** {category}",
                        f"- **Severity:** {sev_label} (`{item.get('severity', '')}`)",
                        f"- **Evidence:** `{item.get('evidence', '')}`",
                        f"- **Analysis:** {explanation}",
                        f"- **Remediation:** {remediation}",
                        "",
                    ]
                )

    metadata = report.get("metadata", {})
    if metadata:
        heading = "## البيانات الوصفية للفحص" if is_ar else "## Scan Metadata"
        lines.extend([heading, "```json", json.dumps(metadata, ensure_ascii=False, indent=2), "```"])

    return "\n".join(lines)


def export_html(report: dict[str, Any], lang: str = "en") -> str:
    """Render a standalone printable HTML report in English (LTR) or Arabic (RTL)."""
    esc = html.escape
    is_ar = lang.lower() == "ar"
    html_lang = "ar" if is_ar else "en"
    direction = "rtl" if is_ar else "ltr"
    border_side = "border-right" if is_ar else "border-left"
    badge_margin = "margin-left" if is_ar else "margin-right"

    findings = report.get("findings", [])
    if not findings:
        empty_msg = (
            "لم يتم رصد أي مؤشرات خطر في الفحص الساكن."
            if is_ar
            else "No risk indicators were detected during static analysis."
        )
        findings_html = f'<p class="empty">{empty_msg}</p>'
    else:
        cards: list[str] = []
        for item in findings:
            sev = esc(str(item.get("severity", "low")))
            sev_label = esc(str(item.get("severity_ar" if is_ar else "severity_en", sev)))
            title = esc(str(item.get("title_ar" if is_ar else "title_en", "")))
            category = esc(str(item.get("category_ar" if is_ar else "category_en", "")))
            explanation = esc(str(item.get("explanation_ar" if is_ar else "explanation_en", "")))
            remediation = esc(str(item.get("remediation_ar" if is_ar else "remediation_en", "")))
            lbl_cat = "الفئة" if is_ar else "Category"
            lbl_ev = "الدليل" if is_ar else "Evidence"
            lbl_exp = "الشرح" if is_ar else "Analysis"
            lbl_rem = "الوقاية" if is_ar else "Remediation"

            cards.append(
                f"""
                <article class="finding sev-{sev}">
                    <header>
                        <span class="badge badge-{sev}">{sev_label}</span>
                        <strong>{title}</strong>
                        <code>{esc(str(item.get('rule_id', '')))}</code>
                    </header>
                    <p><strong>{lbl_cat}:</strong> {category}</p>
                    <p><strong>{lbl_ev}:</strong> <code>{esc(str(item.get('evidence', '')))}</code></p>
                    <p><strong>{lbl_exp}:</strong> {explanation}</p>
                    <p><strong>{lbl_rem}:</strong> {remediation}</p>
                </article>
                """
            )
        findings_html = "\n".join(cards)

    risk_level = esc(str(report.get("risk_level", "safe")))
    risk_level_label = esc(str(report.get("risk_level_ar" if is_ar else "risk_level_en", risk_level)))
    summary = esc(str(report.get("summary_ar" if is_ar else "summary_en", "")))
    page_title = "تقرير الفحص الأمني" if is_ar else "Security Analysis Report"
    main_heading = "تقرير الفحص الأمني الدفاعي" if is_ar else "Defensive Security Analysis Report"
    lbl_id = "رقم الفحص" if is_ar else "Scan ID"
    lbl_type = "نوع الفحص" if is_ar else "Scan Type"
    lbl_date = "التاريخ (UTC)" if is_ar else "Timestamp (UTC)"
    lbl_target = "الهدف" if is_ar else "Target"
    lbl_score = "درجة الخطورة" if is_ar else "Risk Score"
    lbl_findings = "المؤشرات والتوصيات" if is_ar else "Findings & Recommendations"

    return f"""<!DOCTYPE html>
<html lang="{html_lang}" dir="{direction}">
<head>
<meta charset="UTF-8">
<title>{page_title} - {esc(str(report.get('scan_id', '')))}</title>
<style>
  body {{ font-family: "Segoe UI", Tahoma, sans-serif; margin: 32px; color: #0f172a; background: #f8fafc; line-height: 1.6; }}
  .container {{ max-width: 920px; margin: 0 auto; background: #fff; padding: 28px; border-radius: 12px; border: 1px solid #cbd5e1; }}
  h1, h2 {{ color: #0f172a; margin-top: 0; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; background: #f1f5f9; padding: 14px; border-radius: 8px; margin-bottom: 20px; }}
  .score-box {{ padding: 14px; border-radius: 8px; margin-bottom: 20px; font-weight: bold; }}
  .score-safe {{ background: #dcfce7; color: #166534; }}
  .score-low {{ background: #e0f2fe; color: #075985; }}
  .score-medium {{ background: #fef3c7; color: #92400e; }}
  .score-high {{ background: #ffedd5; color: #9a3412; }}
  .score-critical {{ background: #fee2e2; color: #991b1b; }}
  .finding {{ border: 1px solid #cbd5e1; {border_side}: 5px solid #64748b; padding: 14px; border-radius: 8px; margin-bottom: 12px; }}
  .sev-critical {{ {border_side}-color: #dc2626; }}
  .sev-high {{ {border_side}-color: #ea580c; }}
  .sev-medium {{ {border_side}-color: #d97706; }}
  .sev-low {{ {border_side}-color: #0284c7; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; {badge_margin}: 8px; color: #fff; }}
  .badge-critical {{ background: #dc2626; }}
  .badge-high {{ background: #ea580c; }}
  .badge-medium {{ background: #d97706; }}
  .badge-low {{ background: #0284c7; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; direction: ltr; unicode-bidi: embed; }}
  @media print {{ body {{ background: #fff; margin: 0; }} .container {{ border: none; }} }}
</style>
</head>
<body>
  <div class="container">
    <h1>{main_heading}</h1>
    <div class="meta">
      <div><strong>{lbl_id}:</strong> <code>{esc(str(report.get('scan_id', '')))}</code></div>
      <div><strong>{lbl_type}:</strong> {esc(str(report.get('scan_type', '')))}</div>
      <div><strong>{lbl_date}:</strong> <code>{esc(str(report.get('created_at', '')))}</code></div>
      <div><strong>{lbl_target}:</strong> <code>{esc(str(report.get('target_preview', '')))}</code></div>
    </div>
    <div class="score-box score-{risk_level}">
      {lbl_score}: {esc(str(report.get('risk_score', 0)))}/100 ({risk_level_label}) — {summary}
    </div>
    <h2>{lbl_findings} ({len(findings)})</h2>
    {findings_html}
  </div>
</body>
</html>"""
