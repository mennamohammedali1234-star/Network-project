"""Automated unit and API tests for the defensive analyzer application."""

from __future__ import annotations

from io import BytesIO
import json
import unittest
import zipfile

from analyzer import (
    MAX_FILE_BYTES,
    SAFE_TEST_PRESETS,
    analyze_email,
    analyze_file_bytes,
    analyze_payload,
    analyze_url,
    build_synthetic_file_preset,
    export_html,
    export_json,
    export_markdown,
)
from app import create_app


class AnalyzerUnitTests(unittest.TestCase):
    """Test core offline heuristic detectors across all threat families."""

    def test_safe_official_url_scores_zero(self) -> None:
        report = analyze_url("https://github.com/advisories")
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.risk_level, "safe")
        self.assertEqual(len(report.findings), 0)

    def test_phishing_lookalike_and_open_redirect(self) -> None:
        report = analyze_url(
            "http://login.paypa1-security-check.example/verify?next=https://evil.example/steal"
        )
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("URL-01", rule_ids)  # HTTP
        self.assertIn("URL-07", rule_ids)  # Brand lookalike
        self.assertIn("URL-09", rule_ids)  # Phishing keywords
        self.assertIn("URL-10", rule_ids)  # Open redirect
        self.assertGreaterEqual(report.risk_score, 50)

    def test_homograph_and_punycode_detection(self) -> None:
        cyrillic_report = analyze_url("https://аpple.example/login")
        self.assertIn("URL-04", {f.rule_id for f in cyrillic_report.findings})
        self.assertEqual(cyrillic_report.risk_level, "critical")

        punycode_report = analyze_url("https://xn--pple-43d.example/")
        self.assertIn("URL-04", {f.rule_id for f in punycode_report.findings})

    def test_ip_host_and_userinfo_obfuscation(self) -> None:
        report = analyze_url("https://trusted.com@192.0.2.45/login")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("URL-02", rule_ids)
        self.assertIn("URL-03", rule_ids)

    def test_sqli_and_xss_in_url_and_payload(self) -> None:
        sqli_report = analyze_url(
            "https://shop.example/items?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--"
        )
        self.assertIn("SQLI-01", {f.rule_id for f in sqli_report.findings})
        self.assertEqual(sqli_report.risk_level, "critical")

        xss_report = analyze_payload('<img src=x onerror="alert(document.cookie)">')
        rule_ids = {f.rule_id for f in xss_report.findings}
        self.assertIn("XSS-02", rule_ids)
        self.assertIn("XSS-04", rule_ids)

    def test_path_traversal_cmd_injection_and_ssrf(self) -> None:
        cmd_report = analyze_payload("../../../../etc/passwd; whoami")
        rule_ids = {f.rule_id for f in cmd_report.findings}
        self.assertIn("PT-01", rule_ids)
        self.assertIn("PT-02", rule_ids)
        self.assertIn("CMD-01", rule_ids)

        ssrf_report = analyze_url(
            "https://app.example/fetch?url=http://169.254.169.254/latest/meta-data/"
        )
        self.assertIn("SSRF-01", {f.rule_id for f in ssrf_report.findings})

    def test_email_header_and_spoofing_detection(self) -> None:
        report = analyze_email(SAFE_TEST_PRESETS["spoofed_email"]["value"])
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("MAIL-01", rule_ids)
        self.assertIn("MAIL-02", rule_ids)
        self.assertIn("MAIL-03", rule_ids)
        self.assertIn("MAIL-04", rule_ids)
        self.assertIn("MAIL-06", rule_ids)
        self.assertIn("MAIL-08", rule_ids)
        self.assertGreaterEqual(report.risk_score, 75)

    def test_report_exporters(self) -> None:
        report_dict = analyze_url("http://paypa1.example/login").to_dict()
        parsed_json = json.loads(export_json(report_dict))
        self.assertEqual(parsed_json["scan_id"], report_dict["scan_id"])

        md_out = export_markdown(report_dict, lang="en")
        self.assertIn("# Defensive Security Analysis Report", md_out)
        self.assertIn(report_dict["scan_id"], md_out)

        md_ar = export_markdown(report_dict, lang="ar")
        self.assertIn("# تقرير الفحص الأمني الدفاعي", md_ar)

        html_out = export_html(report_dict, lang="en")
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertIn('dir="ltr"', html_out)

        html_ar = export_html(report_dict, lang="ar")
        self.assertIn('dir="rtl"', html_ar)

    def test_file_and_image_security_checks(self) -> None:
        # 1. Clean PNG preset
        png_sample = build_synthetic_file_preset("safe_png")
        self.assertIsNotNone(png_sample)
        clean_report = analyze_file_bytes(*png_sample)
        self.assertEqual(clean_report.risk_level, "safe")
        self.assertEqual(clean_report.risk_score, 0)
        self.assertEqual(clean_report.metadata["image_dimensions"], "1x1")
        self.assertEqual(clean_report.metadata["detected_format"], "png")

        # 2. Malicious SVG with script & event handler
        svg_sample = build_synthetic_file_preset("xss_svg")
        self.assertIsNotNone(svg_sample)
        svg_report = analyze_file_bytes(*svg_sample)
        svg_rules = {f.rule_id for f in svg_report.findings}
        self.assertIn("FILE-04", svg_rules)
        self.assertEqual(svg_report.risk_level, "critical")

        # 3. Polyglot JPEG with appended ZIP/PHP after FFD9
        poly_sample = build_synthetic_file_preset("polyglot_jpg")
        self.assertIsNotNone(poly_sample)
        poly_report = analyze_file_bytes(*poly_sample)
        self.assertIn("FILE-05", {f.rule_id for f in poly_report.findings})
        self.assertEqual(poly_report.risk_level, "critical")

        # 4. Spoofed double-extension executable
        exe_sample = build_synthetic_file_preset("spoofed_exe")
        self.assertIsNotNone(exe_sample)
        exe_report = analyze_file_bytes(*exe_sample)
        exe_rules = {f.rule_id for f in exe_report.findings}
        self.assertIn("FILE-01", exe_rules)
        self.assertIn("FILE-02", exe_rules)

        # 5. Extension spoofing (MZ binary named photo.jpg)
        spoofed_report = analyze_file_bytes("photo.jpg", b"MZ\x90\x00" + b"\x00" * 64)
        spoof_rules = {f.rule_id for f in spoofed_report.findings}
        self.assertIn("FILE-02", spoof_rules)
        self.assertIn("FILE-03", spoof_rules)

        # 6. PDF active content + EXIF privacy + Unicode RLO filename
        pdf_report = analyze_file_bytes("invoice.pdf", b"%PDF-1.7\n1 0 obj<< /JavaScript /OpenAction >>")
        self.assertIn("FILE-07", {f.rule_id for f in pdf_report.findings})

        exif_jpg = b"\xff\xd8\xff\xe1\x00\x16Exif\x00\x00GPS\x00\x00\xff\xd9"
        exif_report = analyze_file_bytes("vacation.jpg", exif_jpg)
        self.assertIn("FILE-09", {f.rule_id for f in exif_report.findings})

        rlo_report = analyze_file_bytes("cod\u202egnp.exe", b"MZ\x90\x00")
        self.assertIn("FILE-11", {f.rule_id for f in rlo_report.findings})

        # 7. ZIP archive with Zip Slip & Office macro
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/vbaProject.bin", b"macro")
            zf.writestr("../escape.txt", b"bad")
        zip_report = analyze_file_bytes("report.docx", buf.getvalue())
        zip_rules = {f.rule_id for f in zip_report.findings}
        self.assertIn("FILE-08", zip_rules)
        self.assertIn("FILE-08M", zip_rules)


class FlaskApiTests(unittest.TestCase):
    """Integration tests against the Flask web API and UI routes."""

    def setUp(self) -> None:
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_home_page_and_presets_render(self) -> None:
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        body = res.get_data(as_text=True)
        self.assertIn("CyberShield Defensive Security Analyzer", body)
        self.assertIn('lang="en" dir="ltr"', body)

        presets_res = self.client.get("/api/presets")
        self.assertEqual(presets_res.status_code, 200)
        presets = presets_res.get_json()["presets"]
        self.assertIn("safe_url", presets)
        self.assertIn("safe_png", presets)

    def test_url_payload_email_and_batch_endpoints(self) -> None:
        url_res = self.client.post(
            "/api/scan/url", json={"url": "https://github.com/advisories"}
        )
        self.assertEqual(url_res.status_code, 200)
        self.assertEqual(url_res.get_json()["risk_level"], "safe")

        payload_res = self.client.post(
            "/api/scan/payload", json={"payload": "<script>alert(1)</script>"}
        )
        self.assertEqual(payload_res.status_code, 200)
        self.assertEqual(payload_res.get_json()["risk_level"], "critical")

        email_res = self.client.post(
            "/api/scan/email",
            json={"raw_email": SAFE_TEST_PRESETS["spoofed_email"]["value"]},
        )
        self.assertEqual(email_res.status_code, 200)
        self.assertGreaterEqual(email_res.get_json()["risk_score"], 75)

        batch_res = self.client.post(
            "/api/scan/batch",
            json={"urls": ["https://github.com", "http://paypa1.example/login"]},
        )
        self.assertEqual(batch_res.status_code, 200)
        self.assertEqual(batch_res.get_json()["total_scanned"], 2)

    def test_file_upload_and_preset_endpoints(self) -> None:
        png_name, png_bytes = build_synthetic_file_preset("safe_png")
        upload_res = self.client.post(
            "/api/scan/file",
            data={"file": (BytesIO(png_bytes), png_name)},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload_res.status_code, 200)
        self.assertEqual(upload_res.get_json()["risk_level"], "safe")
        self.assertEqual(upload_res.get_json()["scan_type"], "file")

        preset_res = self.client.post("/api/scan/file-preset/xss_svg")
        self.assertEqual(preset_res.status_code, 200)
        self.assertEqual(preset_res.get_json()["risk_level"], "critical")

        missing_preset = self.client.post("/api/scan/file-preset/unknown")
        self.assertEqual(missing_preset.status_code, 404)

        empty_file = self.client.post(
            "/api/scan/file",
            data={"file": (BytesIO(b""), "empty.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(empty_file.status_code, 400)

        oversized = self.client.post(
            "/api/scan/file",
            data={"file": (BytesIO(b"A" * (MAX_FILE_BYTES + 1)), "huge.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(oversized.status_code, 400)

    def test_history_and_export_flow(self) -> None:
        scan_res = self.client.post(
            "/api/scan/url", json={"url": "http://login.paypa1.example/verify"}
        )
        report = scan_res.get_json()
        scan_id = report["scan_id"]

        history_res = self.client.get("/api/history")
        self.assertEqual(history_res.status_code, 200)
        self.assertTrue(
            any(item["scan_id"] == scan_id for item in history_res.get_json()["items"])
        )

        md_res = self.client.get(f"/api/history/{scan_id}/export/markdown")
        self.assertEqual(md_res.status_code, 200)
        self.assertIn("Defensive Security Analysis Report", md_res.get_data(as_text=True))

        md_ar_res = self.client.get(f"/api/history/{scan_id}/export/markdown?lang=ar")
        self.assertEqual(md_ar_res.status_code, 200)
        self.assertIn("تقرير الفحص الأمني الدفاعي", md_ar_res.get_data(as_text=True))

        post_html = self.client.post("/api/export/html", json={"report": report, "lang": "en"})
        self.assertEqual(post_html.status_code, 200)
        self.assertIn("<!DOCTYPE html>", post_html.get_data(as_text=True))

        del_res = self.client.delete("/api/history")
        self.assertEqual(del_res.status_code, 200)
        self.assertEqual(self.client.get("/api/history").get_json()["items"], [])

    def test_empty_input_returns_400(self) -> None:
        res = self.client.post("/api/scan/url", json={"url": "   "})
        self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
