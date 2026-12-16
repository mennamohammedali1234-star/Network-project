"""Data models and risk scoring utilities for defensive analysis reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

SEVERITY_WEIGHTS: dict[str, int] = {
    "info": 0,
    "low": 12,
    "medium": 25,
    "high": 40,
    "critical": 60,
}

SEVERITY_LABELS_EN: dict[str, str] = {
    "safe": "Safe",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}

SEVERITY_LABELS_AR: dict[str, str] = {
    "safe": "آمن",
    "low": "منخفض",
    "medium": "متوسط",
    "high": "مرتفع",
    "critical": "حرج",
}

CATEGORY_LABELS_EN: dict[str, str] = {
    "phishing": "Phishing",
    "homograph": "IDN Homograph / Lookalike Domain",
    "open_redirect": "Open Redirect",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting (XSS)",
    "path_traversal": "Path Traversal / LFI",
    "cmd_injection": "Command Injection",
    "email_auth": "Email Authentication (SPF / DKIM / DMARC)",
    "email_spoofing": "Email Spoofing",
    "transport": "Transport Security",
    "file_spoofing": "File Extension / Magic-Byte Spoofing",
    "file_executable": "Executable / Dangerous File Type",
    "file_payload": "Embedded Script / Polyglot Payload",
    "file_macro": "Active Document Script / Macro Risk",
    "file_privacy": "Metadata / EXIF Privacy Exposure",
    "file_integrity": "High Entropy / Packed Content",
}

CATEGORY_LABELS_AR: dict[str, str] = {
    "phishing": "تصيد احتيالي (Phishing)",
    "homograph": "تشابه أحرف / نطاقات مضللة (Homograph / IDN)",
    "open_redirect": "إعادة توجيه مفتوحة (Open Redirect)",
    "ssrf": "تزوير طلب الخادم (SSRF)",
    "sqli": "حقن قواعد البيانات (SQL Injection)",
    "xss": "حقن نصوص برمجية (XSS)",
    "path_traversal": "اجتياز المسارات (Path Traversal)",
    "cmd_injection": "حقن أوامر النظام (Command Injection)",
    "email_auth": "مصادقة البريد الإلكتروني (SPF / DKIM / DMARC)",
    "email_spoofing": "انتحال هوية المرسل (Email Spoofing)",
    "transport": "أمان النقل والبروتوكول (Transport Security)",
    "file_spoofing": "انتحال امتداد أو توقيع الملف (Magic-Byte Spoofing)",
    "file_executable": "ملف تنفيذي أو نوع خطير (Executable File)",
    "file_payload": "شيفرة مضمنة أو ملف متعدد الصيغ (Polyglot / Script)",
    "file_macro": "مؤشرات ماكرو أو سكربت في المستندات (Document Macro)",
    "file_privacy": "كشف بيانات وصفية حساسة (EXIF / Metadata Leak)",
    "file_integrity": "عشوائية عالية أو ضغط مشبوه (High Entropy)",
}


@dataclass(frozen=True)
class Finding:
    """Single defensive indicator detected during static inspection."""

    rule_id: str
    category: str
    title_ar: str
    severity: str
    evidence: str
    explanation_ar: str
    remediation_ar: str
    title_en: str = ""
    explanation_en: str = ""
    remediation_en: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding with localized category and severity labels."""
        data = asdict(self)
        data["title_en"] = self.title_en or self.title_ar
        data["explanation_en"] = self.explanation_en or self.explanation_ar
        data["remediation_en"] = self.remediation_en or self.remediation_ar
        data["category_en"] = CATEGORY_LABELS_EN.get(self.category, self.category)
        data["category_ar"] = CATEGORY_LABELS_AR.get(self.category, self.category)
        data["severity_en"] = SEVERITY_LABELS_EN.get(self.severity, self.severity)
        data["severity_ar"] = SEVERITY_LABELS_AR.get(self.severity, self.severity)
        return data


@dataclass
class AnalysisReport:
    """Full defensive analysis report for a URL, payload, email, or file."""

    scan_id: str
    scan_type: str
    target_preview: str
    risk_score: int
    risk_level: str
    risk_level_ar: str
    summary_ar: str
    risk_level_en: str = ""
    summary_en: str = ""
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert report to a JSON-serializable dictionary."""
        return {
            "scan_id": self.scan_id,
            "scan_type": self.scan_type,
            "target_preview": self.target_preview,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "risk_level_en": self.risk_level_en or SEVERITY_LABELS_EN.get(self.risk_level, self.risk_level),
            "risk_level_ar": self.risk_level_ar,
            "summary_en": self.summary_en or self.summary_ar,
            "summary_ar": self.summary_ar,
            "findings": [item.to_dict() for item in self.findings],
            "findings_count": len(self.findings),
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


def compute_risk_score(findings: list[Finding]) -> tuple[int, str, str, str]:
    """Compute a bounded 0-100 risk score and localized severity levels."""
    if not findings:
        return 0, "safe", SEVERITY_LABELS_EN["safe"], SEVERITY_LABELS_AR["safe"]

    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 10) for f in findings)
    has_critical = any(f.severity == "critical" for f in findings)
    has_high = any(f.severity == "high" for f in findings)

    score = min(100, raw_score)
    if has_critical:
        score = max(score, 75)
    elif has_high:
        score = max(score, 50)

    if score >= 75:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"

    return score, level, SEVERITY_LABELS_EN[level], SEVERITY_LABELS_AR[level]


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Preserve order while removing duplicate rule_id + evidence pairs."""
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def build_report(
    scan_type: str,
    target_preview: str,
    findings: list[Finding],
    metadata: dict[str, Any] | None = None,
) -> AnalysisReport:
    """Create a normalized AnalysisReport with calculated risk score and bilingual summaries."""
    unique_findings = deduplicate_findings(findings)
    score, level, level_en, level_ar = compute_risk_score(unique_findings)

    if not unique_findings:
        summary_en = (
            "Static inspection found no known attack, phishing, or malicious payload indicators. "
            "Always verify the official source and keep strong access controls enabled."
        )
        summary_ar = (
            "لم يظهر الفحص الساكن مؤشرات هجوم أو تصيد معروفة في المدخل المقدم. "
            "يُنصح دائماً بالتحقق من المصدر الرسمي وتفعيل المصادقة متعددة العوامل."
        )
    else:
        categories_en = sorted(
            {CATEGORY_LABELS_EN.get(f.category, f.category) for f in unique_findings}
        )
        categories_ar = sorted(
            {CATEGORY_LABELS_AR.get(f.category, f.category) for f in unique_findings}
        )
        summary_en = (
            f"Detected {len(unique_findings)} risk indicator(s) with a score of {score}/100 ({level_en}) "
            f"across categories: {', '.join(categories_en)}."
        )
        summary_ar = (
            f"تم رصد {len(unique_findings)} مؤشر/مؤشرات خطر بدرجة تقييم {score}/100 ({level_ar}) "
            f"ضمن الفئات: {'، '.join(categories_ar)}."
        )

    truncated_preview = (
        target_preview if len(target_preview) <= 180 else target_preview[:177] + "..."
    )

    return AnalysisReport(
        scan_id=uuid.uuid4().hex[:10],
        scan_type=scan_type,
        target_preview=truncated_preview,
        risk_score=score,
        risk_level=level,
        risk_level_ar=level_ar,
        summary_ar=summary_ar,
        risk_level_en=level_en,
        summary_en=summary_en,
        findings=unique_findings,
        metadata=metadata or {},
    )
