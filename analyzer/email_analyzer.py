"""Defensive analyzer for email authentication headers, spoofing cues, and embedded links."""

from __future__ import annotations

from email.parser import Parser
from email.policy import default as email_default_policy
from email.utils import parseaddr
import re

from .models import AnalysisReport, Finding, build_report
from .url_analyzer import PROTECTED_BRAND_DOMAINS, analyze_url

URGENCY_CUES: tuple[str, ...] = (
    "urgent",
    "immediately",
    "suspended",
    "verify your account",
    "unauthorized login",
    "click here",
    "action required",
    "password expires",
    "فوراً",
    "عاجل",
    "تعليق حساب",
    "تأكيد الحساب",
    "إيقاف الحساب",
    "تحديث كلمة المرور",
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)


def _domain_of(address: str) -> str:
    """Return lowercase domain part of an email address, or empty string."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower()


def _split_headers_and_body(raw_email: str) -> tuple[str, str]:
    """Split pasted raw email text into header block and body block."""
    normalized = raw_email.replace("\r\n", "\n").strip()
    if "\n\n" in normalized:
        header_part, body_part = normalized.split("\n\n", 1)
        return header_part, body_part

    lines = normalized.split("\n")
    header_lines: list[str] = []
    body_lines: list[str] = []
    in_headers = True
    for line in lines:
        if in_headers and re.match(r"^[A-Za-z0-9-]+:\s*", line):
            header_lines.append(line)
        elif in_headers and line.startswith((" ", "\t")) and header_lines:
            header_lines.append(line)
        else:
            in_headers = False
            body_lines.append(line)
    return "\n".join(header_lines), "\n".join(body_lines)


def analyze_email(raw_email: str) -> AnalysisReport:
    """Inspect email headers and body for spoofing, auth failures, and suspicious links."""
    cleaned = raw_email.strip()
    header_block, body_block = _split_headers_and_body(cleaned)
    parsed = Parser(policy=email_default_policy).parsestr(header_block)

    findings: list[Finding] = []

    from_display, from_addr = parseaddr(str(parsed.get("From", "")))
    _, reply_to_addr = parseaddr(str(parsed.get("Reply-To", "")))
    _, return_path_addr = parseaddr(str(parsed.get("Return-Path", "")))
    subject = str(parsed.get("Subject", ""))

    from_domain = _domain_of(from_addr)
    reply_domain = _domain_of(reply_to_addr)
    return_domain = _domain_of(return_path_addr)

    auth_blob = "\n".join(
        str(val)
        for val in (
            parsed.get_all("Authentication-Results", [])
            + parsed.get_all("Received-SPF", [])
        )
    ).lower()

    # 1. SPF / DKIM / DMARC status checks
    auth_protocols = [
        ("spf", "MAIL-01", "SPF Check Failed or Missing", "فشل أو غياب تحقق SPF"),
        ("dkim", "MAIL-02", "DKIM Signature Failed or Missing", "فشل أو غياب توقيع DKIM"),
        ("dmarc", "MAIL-03", "DMARC Policy Failed or Missing", "فشل أو غياب سياسة DMARC"),
    ]
    for proto, rule_id, title_en, title_ar in auth_protocols:
        match = re.search(rf"\b{proto}\s*=\s*(fail|softfail|none|temperror|permerror)", auth_blob)
        if match:
            status = match.group(1)
            severity = "high" if status == "fail" else "medium"
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="email_auth",
                    title_en=f"{title_en} ({status})",
                    title_ar=f"{title_ar} ({status})",
                    severity=severity,
                    evidence=f"{proto}={status}",
                    explanation_en=f"Authentication headers indicate {proto.upper()} failed or is missing, raising the likelihood of sender spoofing.",
                    explanation_ar=f"تشير ترويسة المصادقة إلى أن فحص {proto.upper()} لم ينجح، ما يرفع احتمال تزوير عنوان المرسل.",
                    remediation_en=f"Verify {proto.upper()} DNS records for the sender domain and enforce strict DMARC policies (p=quarantine or p=reject).",
                    remediation_ar=f"تحقق من سجلات {proto.upper()} في نطاق المرسل وطبق سياسة DMARC صارمة (p=quarantine أو p=reject).",
                )
            )

    # 2. From vs Reply-To / Return-Path mismatch
    if from_domain and reply_domain and from_domain != reply_domain:
        findings.append(
            Finding(
                rule_id="MAIL-04",
                category="email_spoofing",
                title_en="Reply-To Domain Differs from From Domain",
                title_ar="اختلاف نطاق Reply-To عن نطاق المرسل From",
                severity="high",
                evidence=f"From: {from_addr} | Reply-To: {reply_to_addr}",
                explanation_en="Replies to this message will be routed to a completely different domain than the visible From sender.",
                explanation_ar="عند الرد على الرسالة سيتم توجيه الرد إلى نطاق مختلف تماماً عن الظاهر في حقل From.",
                remediation_en="Inspect the Reply-To address carefully and verify through an independent official channel before replying.",
                remediation_ar="قارن عنوان الرد بعناية وتجنب إرسال أي معلومات قبل التحقق عبر قناة رسمية مستقلة.",
            )
        )

    if from_domain and return_domain and from_domain != return_domain:
        findings.append(
            Finding(
                rule_id="MAIL-05",
                category="email_spoofing",
                title_en="Return-Path Domain Differs from From Domain",
                title_ar="اختلاف نطاق Return-Path عن نطاق From",
                severity="medium",
                evidence=f"From: {from_domain} | Return-Path: {return_domain}",
                explanation_en="A mismatched Return-Path indicates the actual bounce/sending infrastructure belongs to another domain.",
                explanation_ar="يشير اختلاف Return-Path إلى أن الخادم الفعلي الذي أرسل الرسالة ينتمي لنطاق آخر.",
                remediation_en="Inspect Received headers and verify DMARC domain alignment.",
                remediation_ar="افحص ترويسات Received وتأكد من محاذاة النطاقات في DMARC Alignment.",
            )
        )

    # 3. Display-name spoofing
    display_lower = from_display.lower()
    if from_display and from_domain:
        for brand, official_domain in PROTECTED_BRAND_DOMAINS.items():
            if brand in display_lower and not from_domain.endswith(official_domain):
                findings.append(
                    Finding(
                        rule_id="MAIL-06",
                        category="email_spoofing",
                        title_en=f"Display Name Brand Spoofing ({brand})",
                        title_ar=f"انتحال اسم عرض لعلامة تجارية ({brand})",
                        severity="high",
                        evidence=f'"{from_display}" <{from_addr}>',
                        explanation_en="The visible display name impersonates a trusted organization while the actual email domain is unofficial.",
                        explanation_ar="الاسم الظاهر للمرسل يوحي بجهة موثوقة بينما عنوان البريد الفعلي ينتمي لنطاق غير رسمي.",
                        remediation_en="Always inspect the full sender email address in angle brackets, not just the display name.",
                        remediation_ar="اعرض دائماً عنوان البريد الكامل وليس اسم العرض فقط قبل الوثوق بالرسالة.",
                    )
                )
                break

        if "@" in from_display and from_domain not in display_lower:
            findings.append(
                Finding(
                    rule_id="MAIL-07",
                    category="email_spoofing",
                    title_en="Misleading Email Address Embedded Inside Display Name",
                    title_ar="تضمين عنوان بريد مضلل داخل اسم العرض",
                    severity="high",
                    evidence=f'"{from_display}" <{from_addr}>',
                    explanation_en="Attackers place a trusted email address inside the display-name field to deceive mobile and webmail readers.",
                    explanation_ar="يضع المهاجم عنوان بريد موثوقاً داخل خانة الاسم الظاهر لخداع قارئ البريد على الهواتف.",
                    remediation_en="Verify that the actual address inside < > matches the expected trusted domain.",
                    remediation_ar="تأكد من تطابق العنوان الموجود بين علامتي < > مع الجهة الموثوقة.",
                )
            )

    # 4. Social engineering urgency cues
    text_to_scan = f"{subject}\n{body_block}".lower()
    matched_cues = [cue for cue in URGENCY_CUES if cue in text_to_scan]
    if matched_cues:
        findings.append(
            Finding(
                rule_id="MAIL-08",
                category="phishing",
                title_en="Social Engineering Urgency or Pressure Language",
                title_ar="لغة استعجال أو ضغط نفسي شائعة في الهندسة الاجتماعية",
                severity="medium" if len(matched_cues) >= 2 else "low",
                evidence=", ".join(matched_cues[:5]),
                explanation_en="Phishing emails create artificial urgency (e.g., account suspension) to pressure users into clicking without verifying.",
                explanation_ar="تعتمد رسائل التصيد على خلق ذعر أو استعجال (مثل تعليق الحساب فوراً) لدفع الضحية للنقر دون تدقيق.",
                remediation_en="Pause and verify directly through the official website or app rather than clicking email links.",
                remediation_ar="توقف وتحقق عبر الموقع الرسمي أو التطبيق مباشرة دون النقر على الروابط داخل الرسالة.",
            )
        )

    # 5. Inspect embedded URLs inside email body
    extracted_urls = list(dict.fromkeys(URL_EXTRACT_RE.findall(body_block or cleaned)))
    for url in extracted_urls[:5]:
        url_report = analyze_url(url)
        findings.extend(url_report.findings)

    preview = subject or from_addr or (cleaned[:120] if cleaned else "(empty email)")
    return build_report(
        scan_type="email",
        target_preview=preview,
        findings=findings,
        metadata={
            "from": from_addr or "none",
            "reply_to": reply_to_addr or "none",
            "return_path": return_path_addr or "none",
            "subject": subject or "none",
            "extracted_urls": extracted_urls,
        },
    )
