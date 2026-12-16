"""Static heuristic analyzer for suspicious URLs, phishing cues, and redirects."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import ParseResult, parse_qs, urlparse

from .models import AnalysisReport, Finding, build_report
from .payload_analyzer import detect_payload_findings

SHORTENER_DOMAINS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "xyz",
        "top",
        "click",
        "work",
        "country",
        "loan",
    }
)

PROTECTED_BRAND_DOMAINS: dict[str, str] = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "github": "github.com",
    "netflix": "netflix.com",
    "linkedin": "linkedin.com",
}

PHISHING_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "update-password",
    "reset-password",
    "suspend",
    "suspended",
    "confirm-account",
    "security-alert",
    "unlock",
    "webscr",
    "billing",
    "wallet",
)

REDIRECT_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "next",
        "url",
        "target",
        "r",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "returnurl",
        "return_to",
        "dest",
        "destination",
        "continue",
        "goto",
    }
)


def _levenshtein(a: str, b: str) -> int:
    """Compute edit distance between two short strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ch_a in enumerate(a):
        current = [i + 1]
        for j, ch_b in enumerate(b):
            cost = 0 if ch_a == ch_b else 1
            current.append(
                min(previous[j + 1] + 1, current[j] + 1, previous[j] + cost)
            )
        previous = current
    return previous[-1]


def _normalize_leetspeak(text: str) -> str:
    """Normalize common digit/symbol lookalikes used in typosquatting."""
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
    )


def _extract_registered_domain(host: str) -> str:
    """Best-effort extraction of eTLD+1 for common two-part or standard TLDs."""
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in {"co", "com", "org", "net", "edu", "gov"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip_host(host: str) -> bool:
    """Check whether host is a literal IPv4, IPv6, or integer/hex IP representation."""
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    return bool(re.fullmatch(r"(?:0x[0-9a-f]+|\d{8,10})", cleaned, re.IGNORECASE))


def _detect_homograph_scripts(host: str) -> tuple[bool, list[str]]:
    """Detect punycode labels or non-ASCII / mixed Unicode scripts in hostname."""
    reasons: list[str] = []
    if "xn--" in host.lower():
        reasons.append("يحتوي على ترميز Punycode (xn--)")

    scripts: set[str] = set()
    non_ascii_chars: list[str] = []
    for ch in host:
        if ord(ch) > 127 and ch.isalpha():
            non_ascii_chars.append(ch)
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("Cyrillic")
            elif "GREEK" in name:
                scripts.add("Greek")
            else:
                scripts.add("Non-ASCII")

    if non_ascii_chars:
        reasons.append(
            f"أحرف غير لاتينية ({', '.join(sorted(scripts))}): {''.join(non_ascii_chars[:6])}"
        )

    return bool(reasons), reasons


def _parse_url_safely(raw_url: str) -> tuple[str, ParseResult]:
    """Parse URL, preserving explicit dangerous schemes or assuming http when omitted."""
    trimmed = raw_url.strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", trimmed):
        return trimmed, urlparse(trimmed)
    return trimmed, urlparse(f"http://{trimmed}")


def analyze_url(raw_url: str) -> AnalysisReport:
    """Perform static, offline phishing and attack-indicator analysis on a URL."""
    cleaned, parsed = _parse_url_safely(raw_url)
    findings: list[Finding] = []

    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    # 1. Dangerous non-HTTP schemes
    if scheme in {"javascript", "vbscript", "data"}:
        findings.append(
            Finding(
                rule_id="URL-00",
                category="xss",
                title_en="Dangerous Executable URI Scheme",
                title_ar="مخطط رابط تنفيذي خطير (Executable URI Scheme)",
                severity="critical",
                evidence=f"{scheme}:...",
                explanation_en="The URL uses an executable URI scheme instead of a standard web protocol, which can trigger direct script execution.",
                explanation_ar="الرابط يستخدم مخططاً تنفيذياً بدلاً من بروتوكول ويب قياسي، ما قد ينفذ شيفرة مباشرة.",
                remediation_en="Reject links starting with javascript:, vbscript:, or data: and allow only https:// URLs.",
                remediation_ar="ارفض أي روابط تبدأ بـ javascript: أو vbscript: أو data: واقبل https:// فقط.",
            )
        )

    # 2. Transport security (HTTP vs HTTPS)
    if scheme == "http" and raw_url.strip().lower().startswith("http://"):
        findings.append(
            Finding(
                rule_id="URL-01",
                category="transport",
                title_en="Unencrypted Connection (HTTP without TLS)",
                title_ar="اتصال غير مشفر (HTTP بدون TLS)",
                severity="medium",
                evidence="http://",
                explanation_en="HTTP does not encrypt traffic or verify server identity with TLS certificates, exposing data to interception or tampering.",
                explanation_ar="البروتوكول HTTP لا يوفر تشفيراً أو شهادة موثقة للتحقق من هوية الخادم، ما يعرض البيانات للتنصت أو التعديل.",
                remediation_en="Verify that the destination uses HTTPS and check the site certificate before submitting sensitive data.",
                remediation_ar="تأكد من استخدام HTTPS وتحقق من شهادة الموقع قبل إدخال أي بيانات.",
            )
        )

    # 3. Embedded userinfo (@) obfuscation
    if "@" in netloc:
        findings.append(
            Finding(
                rule_id="URL-03",
                category="phishing",
                title_en="URL Obfuscation Using '@' Userinfo",
                title_ar="تضليل باستخدام الرمز @ في بنية الرابط",
                severity="high",
                evidence=netloc[:100],
                explanation_en="Text before '@' in a URL authority is treated as credentials and ignored by browsers, while the actual host follows '@'.",
                explanation_ar="في عناوين URL يتم تجاهل الجزء قبل @ كاسم مستخدم، بينما يتصل المتصفح فعلياً بالمضيف بعد @.",
                remediation_en="Inspect the real host immediately after '@' and avoid links containing embedded credentials.",
                remediation_ar="اقرأ النطاق الفعلي الواقع بعد علامة @ وقبل أول / وتجنب الروابط التي تحتوي على @.",
            )
        )

    if host:
        # 4. IP-literal host
        if _is_ip_host(host):
            findings.append(
                Finding(
                    rule_id="URL-02",
                    category="phishing",
                    title_en="Direct IP Address Used Instead of Domain Name",
                    title_ar="استخدام عنوان IP مباشر بدلاً من اسم نطاق",
                    severity="high",
                    evidence=host,
                    explanation_en="Legitimate services rely on registered domain names, whereas phishing pages often use raw IP addresses to evade domain checks.",
                    explanation_ar="المواقع الرسمية تعتمد على أسماء نطاقات مسجلة، بينما تستخدم صفحات التصيد غالباً عناوين IP لإخفاء الهوية.",
                    remediation_en="Do not enter credentials on links pointing directly to raw IP addresses.",
                    remediation_ar="لا تدخل بيانات حساسة في روابط تعتمد على عناوين IP مباشرة.",
                )
            )

        # 5. Homograph / IDN / Punycode detection
        has_homograph, homo_reasons = _detect_homograph_scripts(host)
        if has_homograph:
            findings.append(
                Finding(
                    rule_id="URL-04",
                    category="homograph",
                    title_en="Suspected IDN Homograph / Punycode Spoofing",
                    title_ar="اشتباه هجوم تشابه الأحرف (IDN Homograph / Punycode)",
                    severity="critical",
                    evidence=f"{host} ({'؛ '.join(homo_reasons)})",
                    explanation_en="Non-Latin lookalike characters (e.g. Cyrillic) or xn-- Punycode encoding make a spoofed domain visually mimic a trusted brand.",
                    explanation_ar="استخدام أحرف من أبجديات أخرى (مثل السيريلية) أو ترميز xn-- يجعل النطاق المزيف يبدو مطابقاً بصرياً للنطاق الأصلي.",
                    remediation_en="Inspect the domain in Punycode form to ensure no lookalike script characters are hidden.",
                    remediation_ar="افحص النطاق بصيغة Punycode أو انسخه إلى أداة تحقق للتأكد من عدم وجود أحرف متشابهة.",
                )
            )

        # 6. URL Shortener
        registered_domain = _extract_registered_domain(host)
        if registered_domain in SHORTENER_DOMAINS:
            findings.append(
                Finding(
                    rule_id="URL-05",
                    category="phishing",
                    title_en="URL Shortener Hiding Final Destination",
                    title_ar="استخدام خدمة اختصار روابط تخفي الوجهة الحقيقية",
                    severity="medium",
                    evidence=registered_domain,
                    explanation_en="Shortened links obscure the actual destination domain until the user clicks and is redirected.",
                    explanation_ar="الروابط المختصرة تخفي النطاق النهائي الذي سينتقل إليه المستخدم عند النقر.",
                    remediation_en="Expand shortened URLs using a safe offline/preview expander before opening them.",
                    remediation_ar="استخدم أداة كشف الروابط المختصرة دون زيارتها للتحقق من الوجهة النهائية أولاً.",
                )
            )

        # 7. Subdomain depth and hyphen abuse
        labels = [lbl for lbl in host.split(".") if lbl]
        if len(labels) >= 4 or host.count("-") >= 3:
            findings.append(
                Finding(
                    rule_id="URL-06",
                    category="phishing",
                    title_en="Complex Subdomain Nesting or Excessive Hyphens",
                    title_ar="بنية نطاق فرعي معقدة أو كثرة الشرطات",
                    severity="medium",
                    evidence=host,
                    explanation_en="Deep subdomains and multiple hyphens are commonly used to place trusted brand names ahead of an attacker-controlled domain.",
                    explanation_ar="كثرة النطاقات الفرعية أو الشرطات تُستخدم لإيهام الضحية بوجود اسم خدمة موثوقة في بداية الرابط.",
                    remediation_en="Always check the rightmost registered domain rather than leading subdomain labels.",
                    remediation_ar="تحقق دائماً من النطاق الأساسي المسجل (أخر جزأين قبل المسار) وليس النطاقات الفرعية في البداية.",
                )
            )

        # 8. Brand impersonation / typosquatting check
        if not _is_ip_host(host):
            domain_label = registered_domain.split(".")[0]
            normalized_label = _normalize_leetspeak(domain_label)
            subdomain_part = host[: -len(registered_domain)].strip(".")

            for brand, official_domain in PROTECTED_BRAND_DOMAINS.items():
                if registered_domain == official_domain:
                    continue

                is_in_subdomain = brand in subdomain_part
                is_typosquat = (
                    brand in normalized_label
                    or _levenshtein(normalized_label, brand) <= 1
                    or _levenshtein(domain_label, brand) == 1
                )

                if is_in_subdomain or is_typosquat:
                    findings.append(
                        Finding(
                            rule_id="URL-07",
                            category="phishing",
                            title_en=f"Suspected Brand Impersonation / Typosquatting ({brand})",
                            title_ar=f"اشتباه انتحال أو تشابه مع علامة تجارية ({brand})",
                            severity="high",
                            evidence=f"Host: {host} (Official: {official_domain})",
                            explanation_en="The domain closely mimics a well-known brand or embeds it as a subdomain while the registered domain belongs elsewhere.",
                            explanation_ar="النطاق الحالي يشابه اسماً معروفاً أو يضعه داخل نطاق فرعي رغم أن النطاق المسجل الفعلي مختلف.",
                            remediation_en=f"Navigate directly to the official domain ({official_domain}) via bookmarks or manual entry.",
                            remediation_ar=f"تأكد من زيارة النطاق الرسمي فقط ({official_domain}) عبر كتابته يدوياً أو من المفضلة.",
                        )
                    )
                    break

        # 9. Suspicious TLD
        tld = labels[-1] if labels else ""
        if tld in SUSPICIOUS_TLDS:
            findings.append(
                Finding(
                    rule_id="URL-08",
                    category="phishing",
                    title_en=f"High-Risk or Commonly Abused TLD (.{tld})",
                    title_ar=f"امتداد نطاق شائع الاستخدام في الحملات المشبوهة (.{tld})",
                    severity="low",
                    evidence=f".{tld}",
                    explanation_en="Certain low-cost, free, or file-extension-like TLDs (e.g. .zip) appear frequently in phishing campaigns.",
                    explanation_ar="بعض الامتدادات المجانية أو منخفضة التكلفة أو الشبيهة بامتدادات الملفات (.zip) تُستغل بكثرة في التصيد.",
                    remediation_en="Verify the domain owner's legitimacy carefully before trusting this link.",
                    remediation_ar="تحقق بحذر من موثوقية الجهة المالكة للنطاق قبل التعامل مع الرابط.",
                )
            )

    # 10. Phishing keywords in URL
    combined_lower = f"{host}{path}?{query}".lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in combined_lower]
    if matched_keywords:
        findings.append(
            Finding(
                rule_id="URL-09",
                category="phishing",
                title_en="Credential Harvesting or Urgency Keywords in URL",
                title_ar="كلمات مرتبطة بطلب بيانات الدخول أو الاستعجال في الرابط",
                severity="medium" if len(matched_keywords) >= 2 else "low",
                evidence=", ".join(matched_keywords[:5]),
                explanation_en="Phishing URLs commonly include terms like login, verify, or suspend to lure users into credential forms.",
                explanation_ar="الروابط الاحتيالية تستخدم كلمات مثل login أو verify أو suspend لاستدراج المستخدم إلى نموذج إدخال بيانات.",
                remediation_en="Do not judge trust by keywords in the path; verify the registered domain and rely on a password manager.",
                remediation_ar="لا تعتمد على مظهر الرابط أو كلماته؛ تحقق من النطاق المسجل الفعلي واستخدم مدير كلمات المرور.",
            )
        )

    # 11. Open Redirect check in query parameters
    query_params = parse_qs(query, keep_blank_values=True)
    for param_name, values in query_params.items():
        if param_name.lower() in REDIRECT_PARAM_NAMES:
            for val in values:
                stripped_val = val.strip()
                if stripped_val.startswith(("http://", "https://", "//")):
                    target_host = urlparse(stripped_val).hostname or stripped_val
                    if target_host and target_host.lower() != host:
                        findings.append(
                            Finding(
                                rule_id="URL-10",
                                category="open_redirect",
                                title_en="External Open Redirect Indicator",
                                title_ar="مؤشر إعادة توجيه مفتوحة نحو نطاق خارجي (Open Redirect)",
                                severity="high",
                                evidence=f"{param_name}={stripped_val[:80]}",
                                explanation_en="A redirect query parameter points to an external domain, which attackers abuse to bounce users from a trusted domain to a phishing site.",
                                explanation_ar="معامل إعادة التوجيه يشير إلى نطاق خارجي مختلف، وقد يُستغل لتمرير المستخدم من موقع موثوق إلى صفحة مزيفة.",
                                remediation_en="Restrict redirect targets to an allowlist of approved domains or internal route IDs.",
                                remediation_ar="استخدم قائمة بيضاء للنطاقات المسموح بالتحويل إليها أو اعتمد معرفات مسارات داخلية فقط.",
                            )
                        )
                        break

    # 12. Run web-attack payload rules against full URL (path + query + fragment)
    findings.extend(detect_payload_findings(cleaned))

    return build_report(
        scan_type="url",
        target_preview=cleaned or "(empty URL)",
        findings=findings,
        metadata={
            "scheme": scheme or "none",
            "host": host or "none",
            "registered_domain": _extract_registered_domain(host) if host else "none",
            "path": path or "/",
            "query_params_count": len(query_params),
        },
    )


def analyze_batch_urls(urls: list[str]) -> dict[str, object]:
    """Analyze multiple URLs safely and return per-URL reports plus aggregate stats."""
    cleaned_urls = [u.strip() for u in urls if u and u.strip()]
    reports = [analyze_url(url) for url in cleaned_urls]
    level_counts = {"safe": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for report in reports:
        level_counts[report.risk_level] = level_counts.get(report.risk_level, 0) + 1

    avg_score = (
        round(sum(r.risk_score for r in reports) / len(reports), 1) if reports else 0.0
    )

    return {
        "total_scanned": len(reports),
        "average_risk_score": avg_score,
        "level_counts": level_counts,
        "reports": [r.to_dict() for r in reports],
    }
