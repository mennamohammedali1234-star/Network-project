"""Defensive phishing, web-attack, email, and file/image heuristic analysis package."""

from .email_analyzer import analyze_email
from .file_analyzer import MAX_FILE_BYTES, analyze_file_bytes
from .models import AnalysisReport, Finding, build_report
from .payload_analyzer import analyze_payload
from .presets import SAFE_TEST_PRESETS, build_synthetic_file_preset
from .report_exporter import export_html, export_json, export_markdown
from .url_analyzer import analyze_batch_urls, analyze_url

__all__ = [
    "AnalysisReport",
    "Finding",
    "MAX_FILE_BYTES",
    "SAFE_TEST_PRESETS",
    "analyze_batch_urls",
    "analyze_email",
    "analyze_file_bytes",
    "analyze_payload",
    "analyze_url",
    "build_report",
    "build_synthetic_file_preset",
    "export_html",
    "export_json",
    "export_markdown",
]
