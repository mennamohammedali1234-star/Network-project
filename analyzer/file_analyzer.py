"""Offline static heuristic security analyzer for uploaded files and images."""

from __future__ import annotations

from collections import Counter
import hashlib
import io
import math
import os
import re
import struct
import zipfile

from .models import AnalysisReport, Finding, build_report
from .payload_analyzer import detect_payload_findings

MAX_FILE_BYTES: int = 10 * 1024 * 1024  # 10 MB

DANGEROUS_EXTENSIONS: set[str] = {
    "exe",
    "dll",
    "scr",
    "com",
    "pif",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "msi",
    "msp",
    "jar",
    "reg",
    "lnk",
    "sh",
    "bash",
    "elf",
    "bin",
    "app",
    "dmg",
    "iso",
}

IMAGE_EXTENSIONS: set[str] = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "svg"}

EXTENSION_TO_FAMILY: dict[str, str] = {
    "png": "png",
    "jpg": "jpg",
    "jpeg": "jpg",
    "gif": "gif",
    "webp": "webp",
    "bmp": "bmp",
    "ico": "ico",
    "svg": "svg",
    "pdf": "pdf",
    "zip": "zip",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
    "odt": "zip",
    "jar": "zip",
    "apk": "zip",
    "doc": "ole",
    "xls": "ole",
    "ppt": "ole",
    "msi": "ole",
    "exe": "pe",
    "dll": "pe",
    "scr": "pe",
    "sys": "pe",
    "gz": "gz",
    "tgz": "gz",
    "rar": "rar",
    "7z": "7z",
    "elf": "elf",
}

FAMILY_TO_MIME: dict[str, str] = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "bmp": "image/bmp",
    "ico": "image/x-icon",
    "svg": "image/svg+xml",
    "pdf": "application/pdf",
    "zip": "application/zip",
    "ole": "application/x-ole-storage",
    "pe": "application/x-dosexec",
    "elf": "application/x-executable",
    "macho": "application/x-mach-binary",
    "gz": "application/gzip",
    "rar": "application/vnd.rar",
    "7z": "application/x-7z-compressed",
    "text": "text/plain",
    "unknown": "application/octet-stream",
}

EXECUTABLE_FAMILIES: set[str] = {"pe", "elf", "macho"}

POLYGLOT_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "ZIP archive header"),
    (b"MZ", "Windows PE header"),
    (b"\x7fELF", "ELF binary header"),
    (b"<?php", "PHP code tag"),
    (b"<script", "HTML <script> tag"),
    (b"javascript:", "javascript: URI"),
)

PDF_RISK_TOKENS: tuple[tuple[bytes, str, str], ...] = (
    (b"/JavaScript", "PDF embedded /JavaScript action", "high"),
    (b"/JS", "PDF embedded /JS action", "high"),
    (b"/OpenAction", "PDF automatic /OpenAction trigger", "high"),
    (b"/AA", "PDF additional automatic actions (/AA)", "medium"),
    (b"/Launch", "PDF external application /Launch action", "critical"),
    (b"/EmbeddedFile", "PDF contains /EmbeddedFile attachment", "medium"),
    (b"/RichMedia", "PDF contains /RichMedia content", "medium"),
)

SCRIPT_CODE_RE = re.compile(
    r"<\s*/?\s*script\b|<?php|<\s*foreignObject\b|\bon(?:load|error|click|mouseover|focus)\s*=|\b(?:javascript|vbscript)\s*:",
    re.IGNORECASE,
)


def _format_size(num_bytes: int) -> str:
    """Format byte size into a compact human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    sample = data[:262_144]  # Bound CPU work on large files while staying representative
    length = len(sample)
    counts = Counter(sample)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def _detect_magic_family(data: bytes) -> str:
    """Identify the file format family from magic bytes without trusting extension."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"BM"):
        return "bmp"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ico"
    if data.lstrip().startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        return "macho"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gz"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"

    head_text = data[:2048].decode("utf-8", errors="ignore").lower()
    if "<svg" in head_text:
        return "svg"
    if data and sum(1 for b in data[:1024] if b == 0) == 0:
        printable = sum(1 for b in data[:1024] if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / max(1, len(data[:1024])) > 0.85:
            return "text"
    return "unknown"


def _extract_image_dimensions(family: str, data: bytes) -> str:
    """Safely extract width x height from common raster image headers."""
    try:
        if family == "png" and len(data) >= 24 and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return f"{w}x{h}"
        if family == "gif" and len(data) >= 10:
            w, h = struct.unpack("<HH", data[6:10])
            return f"{w}x{h}"
        if family == "bmp" and len(data) >= 26:
            w, h = struct.unpack("<ii", data[18:26])
            return f"{abs(w)}x{abs(h)}"
        if family == "jpg":
            idx = 2
            while idx + 9 < len(data):
                if data[idx] != 0xFF:
                    break
                marker = data[idx + 1]
                if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
                    idx += 2
                    continue
                seg_len = struct.unpack(">H", data[idx + 2 : idx + 4])[0]
                if marker in {0xC0, 0xC1, 0xC2, 0xC3} and idx + 9 <= len(data):
                    h, w = struct.unpack(">HH", data[idx + 5 : idx + 9])
                    return f"{w}x{h}"
                if seg_len < 2:
                    break
                idx += 2 + seg_len
    except struct.error:
        return "unknown"
    return "unknown"


def _inspect_trailing_image_data(family: str, data: bytes) -> bytes:
    """Return any trailing bytes appended past PNG IEND or JPEG FFD9 EOF markers."""
    if family == "png":
        iend_idx = data.find(b"IEND")
        if iend_idx != -1 and iend_idx + 8 < len(data):
            return data[iend_idx + 8 :]
    elif family == "jpg":
        eoi_idx = data.rfind(b"\xff\xd9")
        if eoi_idx != -1 and eoi_idx + 2 < len(data):
            return data[eoi_idx + 2 :]
    return b""


def _inspect_image_metadata_privacy(family: str, data: bytes) -> list[str]:
    """Detect EXIF / GPS / text metadata chunks in images without external libraries."""
    indicators: list[str] = []
    if family == "jpg":
        if b"Exif\x00\x00" in data[:65536]:
            indicators.append("EXIF header")
        if b"GPS" in data[:65536] and b"Exif\x00\x00" in data[:65536]:
            indicators.append("possible GPS coordinates")
    elif family == "png":
        for chunk in (b"tEXt", b"iTXt", b"zTXt", b"eXIf"):
            if chunk in data[:65536]:
                indicators.append(f"PNG {chunk.decode('ascii')} metadata")
    return indicators


def analyze_file_bytes(filename: str, data: bytes) -> AnalysisReport:
    """Perform safe, in-memory static security inspection on a file or image."""
    clean_name = os.path.basename((filename or "uploaded-file").strip()) or "uploaded-file"
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("File exceeds the 10 MB maximum analysis limit.")

    findings: list[Finding] = []
    name_parts = [part.lower() for part in clean_name.split(".") if part]
    declared_ext = name_parts[-1] if len(name_parts) >= 2 else ""
    expected_family = EXTENSION_TO_FAMILY.get(declared_ext, "")
    detected_family = _detect_magic_family(data)
    detected_mime = FAMILY_TO_MIME.get(detected_family, "application/octet-stream")
    sha256_hex = hashlib.sha256(data).hexdigest()
    entropy = _shannon_entropy(data)
    dimensions = _extract_image_dimensions(detected_family, data)
    exif_notes = _inspect_image_metadata_privacy(detected_family, data)

    # 1. Unicode RLO or control characters in filename
    if any(ord(ch) in {0x202E, 0x202D, 0x200F, 0x200E} or ord(ch) < 32 for ch in clean_name):
        findings.append(
            Finding(
                rule_id="FILE-11",
                category="file_spoofing",
                title_en="Hidden Unicode Control / RLO Character in Filename",
                title_ar="وجود محرف تحكم مخفي (RLO) في اسم الملف لتضليل الامتداد",
                severity="high",
                evidence=repr(clean_name),
                explanation_en="Right-to-Left Override or control characters can visually reverse filenames so an executable looks like an image or PDF.",
                explanation_ar="محارف التحكم مثل RLO تغيّر اتجاه عرض الاسم بصرياً لتبدو الملفات التنفيذية وكأنها صور أو مستندات.",
                remediation_en="Rename or reject files containing bidirectional override or control characters.",
                remediation_ar="ارفض الملفات التي تحتوي على محارف تحكم مخفية وأعد تسمية الملفات من مصدر موثوق.",
            )
        )

    # 2. Double extension obfuscation (e.g. photo.jpg.exe)
    if len(name_parts) >= 3 and declared_ext in DANGEROUS_EXTENSIONS:
        prior_exts = [p for p in name_parts[1:-1] if p in IMAGE_EXTENSIONS or p in {"pdf", "doc", "docx", "txt", "zip"}]
        if prior_exts:
            findings.append(
                Finding(
                    rule_id="FILE-01",
                    category="file_executable",
                    title_en="Double-Extension Masquerading Detected",
                    title_ar="تمويه الملف بامتداد مزدوج (Double Extension)",
                    severity="critical",
                    evidence=clean_name,
                    explanation_en="The filename places a benign image/document extension before a dangerous executable extension to deceive users when extensions are hidden.",
                    explanation_ar="يضع الملف امتداد صورة أو مستند قبل امتداد تنفيذي خطير لخداع المستخدمين عند إخفاء الامتدادات.",
                    remediation_en="Never open files with double extensions; block executable uploads on servers.",
                    remediation_ar="لا تفتح أبداً ملفات بامتداد مزدوج وامنع رفع الملفات التنفيذية على الخوادم.",
                )
            )

    # 3. Executable binary or dangerous script extension
    if detected_family in EXECUTABLE_FAMILIES or declared_ext in DANGEROUS_EXTENSIONS:
        findings.append(
            Finding(
                rule_id="FILE-02",
                category="file_executable",
                title_en="Executable Binary or High-Risk Script File",
                title_ar="ملف تنفيذي أو سكربت عالي الخطورة",
                severity="critical" if detected_family in EXECUTABLE_FAMILIES or declared_ext in {"exe", "dll", "scr", "bat", "ps1", "hta", "vbs"} else "high",
                evidence=f"ext=.{declared_ext or 'none'}, magic={detected_family}",
                explanation_en="This file is an executable binary or OS script capable of running arbitrary code if opened or executed.",
                explanation_ar="هذا الملف عبارة عن برنامج تنفيذي أو سكربت نظام قادر على تشغيل شيفرة مباشرة عند فتحه.",
                remediation_en="Quarantine the file and do not run it unless verified by a trusted signature and sandbox.",
                remediation_ar="اعزل الملف ولا تقم بتشغيله إلا بعد التحقق من التوقيع الرقمي وفحصه في بيئة معزولة.",
            )
        )

    # 4. Extension vs magic-byte mismatch
    if expected_family and detected_family != "unknown":
        is_mismatch = expected_family != detected_family
        if expected_family == "svg" and detected_family == "text":
            is_mismatch = False
        if is_mismatch:
            findings.append(
                Finding(
                    rule_id="FILE-03",
                    category="file_spoofing",
                    title_en="File Extension Does Not Match Binary Signature",
                    title_ar="عدم تطابق امتداد الملف مع توقيع البايتات الفعلي (Magic Bytes)",
                    severity="critical",
                    evidence=f"declared=.{declared_ext} ({expected_family}) vs actual={detected_family}",
                    explanation_en="The file claims one format by name but its internal header signature belongs to a completely different format, a classic spoofing technique.",
                    explanation_ar="اسم الملف يدّعي صيغة معينة بينما توقيعه الداخلي الفعلي يعود لصيغة مختلفة تماماً، وهو أسلوب تمويه شائع.",
                    remediation_en="Validate files strictly using server-side magic-byte inspection and reject mismatched uploads.",
                    remediation_ar="تحقق من نوع الملف عبر توقيع البايتات في الخادم وارفض أي ملف يختلف امتداده عن محتواه.",
                )
            )

    # 5. Embedded script / XSS / PHP inside SVG, HTML, or text payloads
    text_slice = data[:524_288].decode("utf-8", errors="ignore")
    if declared_ext in {"svg", "html", "htm", "xml", "txt"} or detected_family in {"svg", "text"}:
        script_match = SCRIPT_CODE_RE.search(text_slice)
        if script_match:
            findings.append(
                Finding(
                    rule_id="FILE-04",
                    category="file_payload",
                    title_en="Active Script or Event Handler Inside File Content",
                    title_ar="رصد شيفرة برمجية نشطة أو معالج أحداث داخل محتوى الملف",
                    severity="critical",
                    evidence=script_match.group(0)[:100],
                    explanation_en="SVG images and markup files containing <script>, event attributes, or PHP tags can execute malicious code when rendered in a browser or server.",
                    explanation_ar="ملفات الصور SVG أو النصوص التي تحتوي على <script> أو معالجات أحداث قد تنفذ شيفرة ضارة عند عرضها.",
                    remediation_en="Sanitize SVG files, serve uploads with Content-Disposition: attachment and nosniff headers, or rasterize untrusted images.",
                    remediation_ar="نظّف ملفات SVG وقدّم الملفات المرفوعة مع ترويسة nosniff أو حوّل الصور غير الموثوقة لصيغ نقطية.",
                )
            )

        for payload_finding in detect_payload_findings(text_slice[:20_000]):
            findings.append(payload_finding)

    # 6. Polyglot / hidden trailing data past image EOF
    trailing = _inspect_trailing_image_data(detected_family, data)
    if trailing:
        trailing_hits = [label for sig, label in POLYGLOT_SIGNATURES if sig in trailing or sig.lower() in trailing.lower()]
        if trailing_hits or len(trailing) > 128:
            findings.append(
                Finding(
                    rule_id="FILE-05",
                    category="file_payload",
                    title_en="Trailing Data / Possible Polyglot Payload After Image EOF",
                    title_ar="بيانات زائدة أو حمولة مخفية بعد نهاية الصورة (Polyglot)",
                    severity="critical" if trailing_hits else "medium",
                    evidence=f"{len(trailing)} trailing bytes" + (f" ({', '.join(trailing_hits)})" if trailing_hits else ""),
                    explanation_en="Extra bytes appended after the image end-of-file marker may hide an embedded archive, executable, or script inside a valid image.",
                    explanation_ar="وجود بيانات إضافية بعد علامة نهاية الصورة قد يُستخدم لإخفاء أرشيف أو سكربت أو ملف تنفيذي داخل صورة صالحة.",
                    remediation_en="Re-encode uploaded images on the server to strip trailing payloads and hidden segments.",
                    remediation_ar="أعد ترميز الصور المرفوعة على الخادم لإزالة أي بيانات لاحقة أو مقاطع مخفية.",
                )
            )

    # 7. Also scan raw binary images for embedded <script> or <?php tags
    if detected_family in {"png", "jpg", "gif", "webp", "bmp"} and not trailing:
        lower_sample = data[:524_288].lower()
        for sig, label in ((b"<script", "<script"), (b"<?php", "<?php")):
            if sig in lower_sample:
                findings.append(
                    Finding(
                        rule_id="FILE-06",
                        category="file_payload",
                        title_en="Embedded Script Signature Found Inside Binary Image",
                        title_ar="رصد توقيع شيفرة برمجية مضمنة داخل ملف الصورة",
                        severity="high",
                        evidence=label,
                        explanation_en="Script tags embedded inside image comments or chunks can trigger polyglot execution if served improperly.",
                        explanation_ar="تضمين وسوم برمجية داخل تعليقات الصورة قد يؤدي لتنفيذ هجمات متعددة الصيغ إذا عُرضت بطريقة غير آمنة.",
                        remediation_en="Strip non-essential image chunks/comments and enforce X-Content-Type-Options: nosniff.",
                        remediation_ar="احذف التعليقات والمقاطع غير الضرورية من الصورة وفعّل ترويسة nosniff.",
                    )
                )

    # 8. PDF active content indicators
    if detected_family == "pdf":
        for token, desc_en, sev in PDF_RISK_TOKENS:
            if token in data:
                findings.append(
                    Finding(
                        rule_id="FILE-07",
                        category="file_macro",
                        title_en=desc_en,
                        title_ar=f"مؤشر محتوى نشط في PDF ({token.decode('ascii')})",
                        severity=sev,
                        evidence=token.decode("ascii"),
                        explanation_en="PDF files containing JavaScript, automatic actions, or launch commands can execute scripts or trigger external programs when opened.",
                        explanation_ar="ملفات PDF التي تحتوي على JavaScript أو أوامر تشغيل تلقائي قد تنفذ إجراءات خطيرة عند فتحها.",
                        remediation_en="Open untrusted PDFs in a hardened sandboxed viewer with JavaScript disabled.",
                        remediation_ar="افتح ملفات PDF غير الموثوقة في عارض معزول مع تعطيل JavaScript.",
                    )
                )

    # 9. ZIP / Office OOXML macro and Zip-Slip checks
    if detected_family == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                if any(".." in name or name.startswith(("/", "\\")) for name in names):
                    findings.append(
                        Finding(
                            rule_id="FILE-08",
                            category="file_payload",
                            title_en="Zip Slip Path Traversal Entry Inside Archive",
                            title_ar="محاولة اجتياز مسار (Zip Slip) داخل ملف الأرشيف",
                            severity="critical",
                            evidence=next(n for n in names if ".." in n or n.startswith(("/", "\\")))[:100],
                            explanation_en="Archive entries contain parent-directory traversal paths that can overwrite arbitrary files during extraction.",
                            explanation_ar="يحتوي الأرشيف على مسارات رجوع للخلف قد تؤدي للكتابة فوق ملفات حساسة أثناء فك الضغط.",
                            remediation_en="Validate and normalize every archive member path before extracting.",
                            remediation_ar="تحقق من سلامة مسار كل عنصر داخل الأرشيف وطبع المسارات قبل الاستخراج.",
                        )
                    )
                macro_entries = [n for n in names if "vbaproject.bin" in n.lower()]
                if macro_entries:
                    findings.append(
                        Finding(
                            rule_id="FILE-08M",
                            category="file_macro",
                            title_en="VBA Macro Project Detected Inside Office Document",
                            title_ar="رصد مشروع ماكرو (vbaProject.bin) داخل مستند Office",
                            severity="high",
                            evidence=macro_entries[0],
                            explanation_en="Embedded VBA macros can run automated payloads as soon as macros are enabled by a user.",
                            explanation_ar="تستطيع وحدات الماكرو المضمنة تشغيل حمولات ضارة بمجرد تفعيل المحتوى.",
                            remediation_en="Keep macros disabled by default and verify the document origin before enabling.",
                            remediation_ar="أبقِ الماكرو معطلاً افتراضياً وتحقق من مصدر المستند قبل السماح بتشغيله.",
                        )
                    )
                exec_entries = [
                    n for n in names if "." in n and n.rsplit(".", 1)[-1].lower() in DANGEROUS_EXTENSIONS
                ]
                if exec_entries:
                    findings.append(
                        Finding(
                            rule_id="FILE-08E",
                            category="file_executable",
                            title_en="Executable or Script File Bundled Inside Archive",
                            title_ar="وجود ملف تنفيذي أو سكربت مخفي داخل الأرشيف",
                            severity="high",
                            evidence=", ".join(exec_entries[:3]),
                            explanation_en="Archives are commonly used to deliver executable payloads past email and web filters.",
                            explanation_ar="تُستخدم ملفات الضغط غالباً لتمرير برامج تنفيذية وتجاوز فلاتر الحماية.",
                            remediation_en="Inspect archive contents before extraction and block nested executables.",
                            remediation_ar="افحص محتويات الأرشيف قبل فكه وامنع الملفات التنفيذية المضمنة.",
                        )
                    )
        except zipfile.BadZipFile:
            pass

    # 10. Image EXIF / metadata privacy leak
    if exif_notes:
        findings.append(
            Finding(
                rule_id="FILE-09",
                category="file_privacy",
                title_en="Embedded Image Metadata / EXIF Detected",
                title_ar="رصد بيانات وصفية (EXIF / Metadata) مضمنة داخل الصورة",
                severity="low",
                evidence=", ".join(exif_notes),
                explanation_en="Images often retain camera details, software versions, timestamps, or GPS coordinates that leak private information when shared.",
                explanation_ar="قد تحتفظ الصور بتفاصيل الجهاز أو البرنامج أو الموقع الجغرافي GPS مما يكشف معلومات خاصة عند مشاركتها.",
                remediation_en="Strip EXIF and metadata chunks automatically before publishing user-uploaded images.",
                remediation_ar="احذف بيانات EXIF والبيانات الوصفية تلقائياً قبل نشر الصور أو مشاركتها.",
            )
        )

    # 11. High entropy check for non-compressed / script / executable formats
    if detected_family in {"pe", "elf", "macho", "pdf", "svg", "text", "unknown"} and len(data) >= 256 and entropy >= 7.5:
        findings.append(
            Finding(
                rule_id="FILE-10",
                category="file_integrity",
                title_en="Unusually High File Entropy (Possible Packing or Obfuscation)",
                title_ar="عشوائية عالية غير معتادة في الملف (احتمال تشفير أو تعمية)",
                severity="medium",
                evidence=f"entropy={entropy} bits/byte",
                explanation_en="Very high byte entropy in executables, scripts, or text-based files often indicates packed, encrypted, or obfuscated payloads.",
                explanation_ar="ارتفاع العشوائية في الملفات التنفيذية أو النصية يشير غالباً إلى حمولات مضغوطة أو معمّاة لإخفاء محتواها.",
                remediation_en="Inspect the file in a controlled malware sandbox before trusting it.",
                remediation_ar="افحص الملف في بيئة تحليل معزولة قبل الاعتماد عليه.",
            )
        )

    return build_report(
        scan_type="file",
        target_preview=clean_name,
        findings=findings,
        metadata={
            "filename": clean_name,
            "declared_extension": f".{declared_ext}" if declared_ext else "none",
            "detected_format": detected_family,
            "detected_mime": detected_mime,
            "size": f"{_format_size(len(data))} ({len(data)} bytes)",
            "sha256": sha256_hex,
            "entropy": f"{entropy} / 8.0",
            "image_dimensions": dimensions,
            "metadata_tags": exif_notes if exif_notes else ["none"],
        },
    )
