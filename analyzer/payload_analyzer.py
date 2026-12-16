"""Static heuristic detector for web attack patterns in inputs and URLs."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import unquote_plus

from .models import AnalysisReport, Finding, build_report


@dataclass(frozen=True)
class PatternRule:
    """Compiled defensive detection rule for web attack patterns."""

    rule_id: str
    category: str
    severity: str
    title_en: str
    title_ar: str
    pattern: re.Pattern[str]
    explanation_en: str
    explanation_ar: str
    remediation_en: str
    remediation_ar: str


def _compile_rules() -> tuple[PatternRule, ...]:
    """Define uniform regex-based detection rules across attack families."""
    raw_specs = [
        # SQL Injection
        (
            "SQLI-01",
            "sqli",
            "critical",
            "UNION SELECT Clause Detected (SQL Injection Indicator)",
            "رصد عبارة UNION SELECT (مؤشر SQL Injection)",
            r"\bUNION\s+(?:ALL\s+)?SELECT\b",
            "Attempt to append an additional SQL query to extract data from unauthorized tables.",
            "محاولة دمج استعلام SQL إضافي لاستخراج بيانات من جداول غير مصرح بها.",
            "Use parameterized queries (prepared statements) and never concatenate user input directly into SQL.",
            "استخدم الاستعلامات المعلمة (Parameterized Queries / Prepared Statements) ولا تدمج مدخلات المستخدم مباشرة في SQL.",
        ),
        (
            "SQLI-02",
            "sqli",
            "high",
            "Manipulated Boolean Condition Detected (SQL Tautology)",
            "رصد شرط منطقي متلاعب به (SQL Tautology)",
            r"(?:['\"`]\s*(?:OR|AND)\s+(?:['\"`]?[a-z0-9_]+['\"`]?\s*=\s*['\"`]?[a-z0-9_]+['\"`]?|TRUE|\d+\s*[=<>]\s*\d+))",
            "Attempt to alter WHERE clause logic so the condition always evaluates true and bypasses authentication.",
            "محاولة تغيير منطق شرط WHERE لجعل الاستعلام يتحقق دائماً وتجاوز التحقق أو المصادقة.",
            "Use prepared statements and enforce strict server-side input type and format validation.",
            "اعتمد على Prepared Statements وتحقق من نوع وشكل المدخلات (Strict Input Validation) في الخادم.",
        ),
        (
            "SQLI-03",
            "sqli",
            "critical",
            "Stacked SQL Query or Destructive Statement Detected",
            "رصد استعلام SQL متسلسل أو تعديل هيكلي (Stacked Query)",
            r";\s*(?:DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|EXEC|EXECUTE)\b",
            "A semicolon followed by a SQL statement may indicate an attempt to chain destructive or unauthorized commands.",
            "وجود فاصلة منقوطة متبوعة بأمر SQL قد يشير لمحاولة تنفيذ أوامر إضافية أو تخريب البيانات.",
            "Disable multi-statement execution on database connections and apply least-privilege database accounts.",
            "امنع تنفيذ الاستعلامات المتعددة في اتصال قاعدة البيانات وطبّق مبدأ أقل الصلاحيات (Least Privilege).",
        ),
        (
            "SQLI-04",
            "sqli",
            "high",
            "Time-Delay Functions Detected (Time-Based Blind SQLi)",
            "رصد دوال تأخير زمني (Time-Based Blind SQLi)",
            r"\b(?:SLEEP|BENCHMARK|PG_SLEEP)\s*\(|\bWAITFOR\s+DELAY\b",
            "Time-delay database functions are used to probe for blind SQL injection by measuring response latency.",
            "استخدام دوال التأخير الزمني لاختبار وجود ثغرة SQL Injection عبر قياس زمن استجابة الخادم.",
            "Use parameterized queries and enforce strict query execution timeouts.",
            "استخدم الاستعلامات المعلمة وحدّد مهلة زمنية صارمة لاستعلامات قاعدة البيانات.",
        ),
        # Cross-Site Scripting (XSS)
        (
            "XSS-01",
            "xss",
            "critical",
            "<script> Tag Detected (XSS Indicator)",
            "رصد وسم <script> (مؤشر XSS)",
            r"<\s*/?\s*script\b[^>]*>",
            "Attempt to inject JavaScript code into the page for execution inside the victim's browser.",
            "محاولة حقن شيفرة JavaScript داخل الصفحة لتنفيذها في متصفح الضحية.",
            "Apply context-aware output encoding and enforce a strong Content Security Policy (CSP).",
            "قم بترميز المخرجات حسب السياق (Context-Aware Output Encoding) وفعّل سياسة أمان المحتوى (CSP).",
        ),
        (
            "XSS-02",
            "xss",
            "high",
            "Inline HTML Event Handler Detected (XSS Event Handler)",
            "رصد معالج أحداث HTML مضمن (XSS Event Handler)",
            r"\bon(?:error|load|click|mouseover|mouseenter|focus|blur|input|submit|toggle)\s*=",
            "Event attributes like onerror or onload execute JavaScript without requiring an explicit <script> tag.",
            "استخدام خصائص الأحداث مثل onerror أو onload لتنفيذ JavaScript دون وسم script صريح.",
            "Sanitize untrusted HTML with vetted libraries such as DOMPurify and reject unauthorized attributes.",
            "نظّف المدخلات بمكتبات موثوقة مثل DOMPurify ورفض وسوم وخصائص HTML غير المصرح بها.",
        ),
        (
            "XSS-03",
            "xss",
            "high",
            "Executable Script URI Scheme Detected (javascript:/vbscript:/data:)",
            "رصد مخطط تنفيذ نص برمجي (javascript:/vbscript:/data:)",
            r"\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html",
            "Embedding an executable scheme or HTML payload inside a link or attribute can run malicious code on interaction.",
            "تضمين مخطط تنفيذ أو HTML داخل رابط أو خاصية قد يؤدي لتشغيل شيفرة ضارة عند التفاعل.",
            "Allow only http and https schemes in user-supplied URLs and block executable URI schemes.",
            "اسمح فقط بمخططات https و http في الروابط التي يزودها المستخدم وارفض المخططات التنفيذية.",
        ),
        (
            "XSS-04",
            "xss",
            "medium",
            "Sensitive DOM Sink or Storage Access Detected (XSS DOM Sink)",
            "رصد دوال DOM أو كائنات حساسة (XSS DOM Sink)",
            r"\b(?:document\.cookie|document\.write|localStorage|sessionStorage|eval\s*\()",
            "References to cookies, web storage, or dynamic evaluation sinks can be abused in XSS payloads.",
            "إشارة إلى قراءة ملفات تعريف الارتباط أو دوال تنفيذ ديناميكية قد تُستغل في XSS.",
            "Protect session tokens with HttpOnly cookies and avoid eval or unsafe innerHTML sinks.",
            "احمِ الجلسات بخاصية HttpOnly Cookies وتجنب eval و innerHTML مع بيانات المستخدم.",
        ),
        # Path Traversal / LFI
        (
            "PT-01",
            "path_traversal",
            "high",
            "Directory Traversal Sequence Detected (Path Traversal)",
            "رصد محاولة الخروج من المجلد (Path Traversal)",
            r"(?:\.\./|\.\.\\){1,}|%2e%2e(?:%2f|%5c|/|\\)",
            "Parent-directory traversal sequences (../) attempt to escape the intended root directory.",
            "استخدام تسلسلات الرجوع للمجلد الأعلى (../) للوصول إلى ملفات خارج المجلد المسموح.",
            "Canonicalize file paths and verify the resolved path stays inside the approved base directory.",
            "طبّق تطبيع المسار (Path Canonicalization) وتحقق أن المسار النهائي يبدأ بالمجلد الآمن المعتمد.",
        ),
        (
            "PT-02",
            "path_traversal",
            "critical",
            "Sensitive System File Target Detected (LFI Target)",
            "رصد استهداف ملفات نظام حساسة (LFI Target)",
            r"(?:/etc/passwd|/etc/shadow|/proc/self/environ|windows[/\\]+win\.ini|boot\.ini)",
            "Explicit targeting of sensitive OS files to read server configuration or credential data.",
            "محاولة صريحة للإشارة إلى ملفات نظام تشغيل حساسة لقراءة بيانات أو إعدادات الخادم.",
            "Never pass user-supplied filenames directly to filesystem APIs; map fixed allowlisted IDs instead.",
            "لا تمرر أسماء الملفات مباشرة من مدخلات المستخدم؛ استخدم معرفات ثابتة (Allowlist IDs).",
        ),
        # Command Injection
        (
            "CMD-01",
            "cmd_injection",
            "critical",
            "OS Command Chaining Detected (Command Injection)",
            "رصد تسلسل أوامر نظام تشغيل (Command Injection)",
            r"(?:;|&&|\|\||\||`)\s*(?:cat|ls|dir|whoami|id|uname|pwd|nc|netcat|curl|wget|bash|sh|cmd|powershell|python)\b",
            "Attempt to chain operating-system commands via shell separators for server-side execution.",
            "محاولة ربط أوامر نظام تشغيل عبر فواصل الأوامر لتنفيذها على الخادم.",
            "Avoid invoking a shell (use shell=False) and pass validated arguments via safe APIs.",
            "تجنب استدعاء الصدفة (shell=False) واستخدم واجهات برمجية آمنة بدون تمرير مدخلات غير منقحة.",
        ),
        (
            "CMD-02",
            "cmd_injection",
            "high",
            "Command Substitution Syntax Detected",
            "رصد تعبير استبدال أوامر (Command Substitution)",
            r"\$\([^)]+\)|`[^`]{2,}`",
            "Use of $(...) or backticks to execute a subshell command inside an input string.",
            "استخدام $(...) أو علامات الاقتباس الخلفية لتنفيذ أمر فرعي داخل سلسلة نصية.",
            "Apply strict input allowlists and reject shell metacharacters.",
            "طبّق قائمة بيضاء صارمة (Allowlist) على المدخلات وارفض محارف التحكم في الصدفة.",
        ),
        # SSRF
        (
            "SSRF-01",
            "ssrf",
            "high",
            "Cloud Metadata or Internal Endpoint Detected (SSRF Indicator)",
            "رصد عنوان بيانات السحابة أو الشبكة الداخلية (SSRF Indicator)",
            r"\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\b",
            "References to cloud instance metadata endpoints may indicate an SSRF attempt to steal internal credentials.",
            "الإشارة إلى عنوان بيانات التعريف السحابية (Cloud Metadata) قد تعني محاولة SSRF للوصول لمفاتيح داخلية.",
            "Block outbound server requests to RFC1918 private networks and link-local metadata addresses.",
            "احظر الطلبات الصادرة من الخادم نحو نطاقات الشبكة الخاصة (RFC1918) وعناوين Link-Local.",
        ),
    ]

    return tuple(
        PatternRule(
            rule_id=rule_id,
            category=category,
            severity=severity,
            title_en=title_en,
            title_ar=title_ar,
            pattern=re.compile(pattern_str, re.IGNORECASE),
            explanation_en=explanation_en,
            explanation_ar=explanation_ar,
            remediation_en=remediation_en,
            remediation_ar=remediation_ar,
        )
        for (
            rule_id,
            category,
            severity,
            title_en,
            title_ar,
            pattern_str,
            explanation_en,
            explanation_ar,
            remediation_en,
            remediation_ar,
        ) in raw_specs
    )


PAYLOAD_RULES: tuple[PatternRule, ...] = _compile_rules()


def normalize_input_variants(raw_text: str) -> list[str]:
    """Produce raw and URL-decoded variants (up to 2 passes) for accurate inspection."""
    variants = [raw_text]
    current = raw_text
    for _ in range(2):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    return variants


def detect_payload_findings(raw_text: str) -> list[Finding]:
    """Run all static web-attack pattern rules against input variants."""
    if not raw_text or not raw_text.strip():
        return []

    variants = normalize_input_variants(raw_text)
    findings: list[Finding] = []

    for rule in PAYLOAD_RULES:
        for variant in variants:
            match = rule.pattern.search(variant)
            if match:
                snippet = match.group(0).strip()
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        title_en=rule.title_en,
                        title_ar=rule.title_ar,
                        severity=rule.severity,
                        evidence=snippet[:120],
                        explanation_en=rule.explanation_en,
                        explanation_ar=rule.explanation_ar,
                        remediation_en=rule.remediation_en,
                        remediation_ar=rule.remediation_ar,
                    )
                )
                break

    return findings


def analyze_payload(raw_text: str) -> AnalysisReport:
    """Analyze a raw text payload, query string, or HTTP input and build a report."""
    cleaned = raw_text.strip()
    findings = detect_payload_findings(cleaned)
    return build_report(
        scan_type="payload",
        target_preview=cleaned or "(empty payload)",
        findings=findings,
        metadata={
            "input_length": len(cleaned),
            "decoded_preview": normalize_input_variants(cleaned)[-1][:180]
            if cleaned
            else "",
        },
    )
