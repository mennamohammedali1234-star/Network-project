"""Flask web application for defensive phishing, payload, email, and file analysis."""

from __future__ import annotations

from collections import deque
import threading
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from analyzer import (
    MAX_FILE_BYTES,
    SAFE_TEST_PRESETS,
    analyze_batch_urls,
    analyze_email,
    analyze_file_bytes,
    analyze_payload,
    analyze_url,
    build_synthetic_file_preset,
    export_html,
    export_json,
    export_markdown,
)


def create_app() -> Flask:
    """Create and configure the Flask defensive analyzer application."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 1024  # 11 MB request cap
    history_lock = threading.Lock()
    scan_history: deque[dict[str, Any]] = deque(maxlen=100)

    def _record_report(report_dict: dict[str, Any]) -> dict[str, Any]:
        with history_lock:
            scan_history.appendleft(report_dict)
        return report_dict

    def _find_report(scan_id: str) -> dict[str, Any] | None:
        with history_lock:
            for entry in scan_history:
                if entry.get("scan_id") == scan_id:
                    return entry
        return None

    def _render_export(
        report_dict: dict[str, Any], fmt: str, lang: str = "en"
    ) -> Response | tuple[Response, int]:
        scan_id = str(report_dict.get("scan_id", "report"))
        normalized_lang = "ar" if str(lang).lower() == "ar" else "en"
        exporters = {
            "json": (
                lambda r: export_json(r),
                "application/json; charset=utf-8",
                f"security-report-{scan_id}.json",
            ),
            "markdown": (
                lambda r: export_markdown(r, lang=normalized_lang),
                "text/markdown; charset=utf-8",
                f"security-report-{scan_id}.md",
            ),
            "md": (
                lambda r: export_markdown(r, lang=normalized_lang),
                "text/markdown; charset=utf-8",
                f"security-report-{scan_id}.md",
            ),
            "html": (
                lambda r: export_html(r, lang=normalized_lang),
                "text/html; charset=utf-8",
                f"security-report-{scan_id}.html",
            ),
        }
        spec = exporters.get(fmt.lower())
        if not spec:
            return jsonify({"error": "Unsupported export format."}), 400
        fn, mimetype, filename = spec
        content = fn(report_dict)
        headers = {}
        if request.args.get("download", "1") == "1":
            headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        return Response(content, mimetype=mimetype, headers=headers)

    @app.errorhandler(413)
    def handle_file_too_large(_err: Exception) -> tuple[Response, int]:
        return jsonify({"error": "File exceeds the 10 MB maximum upload limit."}), 413

    @app.get("/")
    def index() -> str:
        return render_template("index.html", presets=SAFE_TEST_PRESETS)

    @app.get("/api/presets")
    def get_presets() -> Response:
        return jsonify({"presets": SAFE_TEST_PRESETS})

    @app.post("/api/scan/url")
    def scan_url_endpoint() -> Response | tuple[Response, int]:
        data = request.get_json(silent=True) or {}
        raw_url = str(data.get("url", "")).strip()
        if not raw_url:
            return jsonify({"error": "Please enter a URL to scan."}), 400
        report = analyze_url(raw_url).to_dict()
        return jsonify(_record_report(report))

    @app.post("/api/scan/payload")
    def scan_payload_endpoint() -> Response | tuple[Response, int]:
        data = request.get_json(silent=True) or {}
        raw_payload = str(data.get("payload", "")).strip()
        if not raw_payload:
            return jsonify({"error": "Please enter a payload or input string to analyze."}), 400
        report = analyze_payload(raw_payload).to_dict()
        return jsonify(_record_report(report))

    @app.post("/api/scan/email")
    def scan_email_endpoint() -> Response | tuple[Response, int]:
        data = request.get_json(silent=True) or {}
        raw_email = str(data.get("raw_email", "")).strip()
        if not raw_email:
            return jsonify({"error": "Please paste email headers or body text to inspect."}), 400
        report = analyze_email(raw_email).to_dict()
        return jsonify(_record_report(report))

    @app.post("/api/scan/file")
    def scan_file_endpoint() -> Response | tuple[Response, int]:
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Please select or drop a file or image to inspect."}), 400
        data = uploaded.read()
        if not data:
            return jsonify({"error": "The uploaded file is empty (0 bytes)."}), 400
        try:
            report = analyze_file_bytes(uploaded.filename, data).to_dict()
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(_record_report(report))

    @app.post("/api/scan/file-preset/<preset_key>")
    def scan_file_preset_endpoint(preset_key: str) -> Response | tuple[Response, int]:
        sample = build_synthetic_file_preset(preset_key)
        if not sample:
            return jsonify({"error": "Unknown file test preset."}), 404
        filename, data = sample
        report = analyze_file_bytes(filename, data).to_dict()
        return jsonify(_record_report(report))

    @app.post("/api/scan/batch")
    def scan_batch_endpoint() -> Response | tuple[Response, int]:
        data = request.get_json(silent=True) or {}
        urls = data.get("urls")
        if isinstance(urls, list):
            url_list = [str(item).strip() for item in urls if str(item).strip()]
        else:
            raw_text = str(data.get("urls_text", ""))
            url_list = [line.strip() for line in raw_text.splitlines() if line.strip()]

        if not url_list:
            return jsonify({"error": "Please enter at least one URL for batch scanning."}), 400
        if len(url_list) > 50:
            return jsonify({"error": "Batch scan supports up to 50 URLs per request."}), 400

        batch_result = analyze_batch_urls(url_list)
        for report in reversed(batch_result["reports"]):
            _record_report(report)
        return jsonify(batch_result)

    @app.get("/api/history")
    def get_history() -> Response:
        with history_lock:
            return jsonify({"items": list(scan_history)})

    @app.delete("/api/history")
    def clear_history() -> Response:
        with history_lock:
            scan_history.clear()
        return jsonify({"cleared": True})

    @app.get("/api/history/<scan_id>/export/<fmt>")
    def export_from_history(scan_id: str, fmt: str) -> Response | tuple[Response, int]:
        report = _find_report(scan_id)
        if not report:
            return jsonify({"error": "Requested report was not found in session history."}), 404
        lang = request.args.get("lang", "en")
        return _render_export(report, fmt, lang=lang)

    @app.post("/api/export/<fmt>")
    def export_from_payload(fmt: str) -> Response | tuple[Response, int]:
        data = request.get_json(silent=True) or {}
        report = data.get("report")
        if not isinstance(report, dict):
            return jsonify({"error": "Invalid report payload for export."}), 400
        lang = str(data.get("lang", request.args.get("lang", "en")))
        return _render_export(report, fmt, lang=lang)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
