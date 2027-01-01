"""Check the offline engines against packaged samples and malformed inputs."""

from contextlib import redirect_stderr, redirect_stdout
from email.message import EmailMessage
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

import pymupdf

from cyberpro import phishing, privacy, scanner
from cyberpro.errors import InputError


SAMPLES = Path(__file__).resolve().parents[1] / "samples"
OCR_AVAILABLE = bool(phishing.find_tesseract())


class PhishingTests(unittest.TestCase):
    def test_demo_and_benign_messages_have_different_results(self):
        demo = (SAMPLES / "message.txt").read_text(encoding="utf-8")
        report = phishing.assess(phishing.Message(demo))
        self.assertEqual(report.level, "High concern")
        self.assertIn("Request for sign-in details", [item.name for item in report.indicators])
        benign = (SAMPLES / "benign.txt").read_text(encoding="utf-8")
        self.assertEqual(phishing.assess(phishing.Message(benign)).level, "No indicators found")
        reminder = phishing.Message("For your safety, do not share your password.")
        self.assertEqual(phishing.assess(reminder).level, "No indicators found")

    def test_html_email_uses_actual_link_destination(self):
        result = phishing.assess(phishing.read_email(SAMPLES / "message.eml"))
        indicator = next(item for item in result.indicators if item.name == "Misleading link label")
        self.assertIn("club.example", indicator.explanation)
        self.assertIn("notice.invalid", indicator.explanation)

    def test_attachment_and_inactive_html_are_not_message_content(self):
        with TemporaryDirectory() as directory:
            message = EmailMessage()
            message["From"] = "alerts@club.example"
            message["Subject"] = "Meeting notes"
            message.set_content(
                '<p>Meeting starts at 3.</p><script>Enter your password immediately</script>'
                '<img src="https://remote.invalid/pixel.png">', subtype="html",
            )
            message.add_attachment(
                "Enter your password immediately.", subtype="plain", filename="demo.txt",
            )
            path = Path(directory) / "message.eml"
            path.write_bytes(message.as_bytes())
            with patch("subprocess.Popen", side_effect=AssertionError("Unexpected process launch")), \
                    patch("webbrowser.open", side_effect=AssertionError("Unexpected browser launch")):
                result = phishing.assess(phishing.read_email(path))
            self.assertEqual(result.message.text, "Meeting starts at 3.")
            self.assertEqual(result.level, "No indicators found")

    def test_common_invalid_inputs(self):
        with self.assertRaisesRegex(InputError, "Enter message text"):
            phishing.assess(phishing.Message("   "))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "broken.eml"
            path.write_text("This is not an email export.", encoding="utf-8")
            with self.assertRaisesRegex(InputError, "email headers"):
                phishing.read_email(path)
            path = Path(directory) / "broken.png"
            path.write_bytes(b"invalid image")
            with self.assertRaisesRegex(InputError, "image format"):
                phishing.read_image(path)

    def test_missing_ocr_has_setup_guidance(self):
        with patch("cyberpro.phishing.find_tesseract", return_value=None):
            with self.assertRaisesRegex(InputError, "Tesseract was not found.*README"):
                phishing.read_image(SAMPLES / "message.png")

    @unittest.skipUnless(OCR_AVAILABLE, "Tesseract executable not configured")
    def test_real_screenshot_ocr(self):
        result = phishing.assess(phishing.read_image(SAMPLES / "message.png"))
        self.assertIn("Enter your password", result.message.text)
        self.assertEqual(result.level, "Suspicious")


class PrivacyTests(unittest.TestCase):
    def test_redaction_removes_selected_text_and_leaves_original(self):
        source = SAMPLES / "contact-sheet.pdf"
        original_bytes = source.read_bytes()
        report = privacy.inspect_pdf(source)
        self.assertEqual({item.kind for item in report.findings}, {"Email address", "Phone number", "Student ID"})
        selection = tuple(i for i, item in enumerate(report.findings) if item.kind == "Email address")
        with TemporaryDirectory() as directory:
            output = Path(directory) / "redacted.pdf"
            self.assertEqual(privacy.redact_pdf(report, selection, output), 1)
            with pymupdf.open(output) as doc:
                text = doc[0].get_text()
            self.assertNotIn("alex@example.org", text)
            self.assertIn("+1 (202) 555-0141", text)
            self.assertIn("CP-420042", text)
            self.assertEqual(source.read_bytes(), original_bytes)

    def test_same_value_on_one_page_can_be_redacted_selectively(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "repeated.pdf"
            with pymupdf.open() as doc:
                page = doc.new_page()
                page.insert_text((72, 80), "First: alex@example.org", fontsize=12)
                page.insert_text((72, 90), "Second: alex@example.org", fontsize=12)
                doc.save(source)
            report = privacy.inspect_pdf(source)
            self.assertEqual(len(report.findings), 2)
            path = root / "copy.pdf"
            privacy.redact_pdf(report, (0,), path)
            with pymupdf.open(path) as doc:
                text = doc[0].get_text()
            self.assertEqual(text.count("alex@example.org"), 1)
            self.assertIn("Second: alex@example.org", text)

    def test_export_refuses_existing_and_original_paths(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "source.pdf"
            source.write_bytes((SAMPLES / "contact-sheet.pdf").read_bytes())
            report = privacy.inspect_pdf(source)
            existing = Path(directory) / "existing.pdf"
            existing.write_bytes(b"existing document")
            with self.assertRaisesRegex(InputError, "new filename"):
                privacy.redact_pdf(report, (0,), existing)
            self.assertEqual(existing.read_bytes(), b"existing document")
            with self.assertRaisesRegex(InputError, "new filename"):
                privacy.redact_pdf(report, (0,), source)
            self.assertEqual(source.read_bytes(), (SAMPLES / "contact-sheet.pdf").read_bytes())

    def test_invalid_and_image_only_documents(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            empty = root / "empty.pdf"
            empty.touch()
            with self.assertRaisesRegex(InputError, "empty"):
                privacy.inspect_pdf(empty)
            with self.assertRaisesRegex(InputError, "Could not read"):
                privacy.inspect_pdf(root / "missing.pdf")
            with self.assertRaisesRegex(InputError, "text-based"):
                privacy.inspect_pdf(SAMPLES / "message.png")
            invalid = root / "invalid.pdf"
            invalid.write_bytes(b"Not a PDF")
            with self.assertRaisesRegex(InputError, "PDF header"):
                privacy.inspect_pdf(invalid)
            image_only = root / "image-only.pdf"
            with pymupdf.open() as doc:
                page = doc.new_page()
                page.insert_image(page.rect, filename=str(SAMPLES / "message.png"))
                doc.save(image_only)
            with self.assertRaisesRegex(InputError, "no extractable page text"):
                privacy.inspect_pdf(image_only)


class ScannerTests(unittest.TestCase):
    @staticmethod
    def snapshot(root):
        return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}

    def test_demo_findings_are_masked_and_files_are_unchanged(self):
        root = SAMPLES / "demo_project"
        before = self.snapshot(root)
        captured = StringIO()
        with redirect_stdout(captured), redirect_stderr(captured):
            report = scanner.scan_folder(root)
        self.assertEqual(self.snapshot(root), before)
        credential_locations = {(item.path, item.line) for item in report.findings if item.masked}
        self.assertEqual(credential_locations, {(".env.example", 2), ("settings.py", 3), ("settings.py", 4)})
        self.assertTrue(any(item.kind == "TLS verification setting" for item in report.findings))
        self.assertEqual(captured.getvalue(), "")
        self.assertNotIn("CyberPro-demo-phrase-721", repr(report))

    def test_clean_sample_and_excluded_oversized_and_binary_files(self):
        self.assertEqual(scanner.scan_folder(SAMPLES / "clean_project").findings, [])
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for excluded in (".git", ".venv", "node_modules"):
                path = root / excluded
                path.mkdir()
                (path / "demo.py").write_text('password = "synthetic-sample"', encoding="utf-8")
            (root / "binary.py").write_bytes(b"\x00\x02\x00")
            (root / "data.zip").write_bytes(b"unsupported")
            (root / "huge.py").write_bytes(b"x" * (1024 * 1024 + 1))
            report = scanner.scan_folder(root)
            self.assertEqual(report.findings, [])
            self.assertEqual(report.excluded, 3)
            self.assertEqual(report.oversized, 1)
            self.assertEqual(report.binary_or_encoding, 1)
            self.assertEqual(report.unsupported, 1)

    def test_long_minified_line_with_hyphens_does_not_stall(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = 'label = f"' + 'demo-' * 10_000 + 'end"\n' + 'api_key = "sample-literal"\n'
            (root / "settings.py").write_text(fixture, encoding="utf-8")
            outcome = subprocess.run(
                [sys.executable, "-c", "from pathlib import Path; import sys; "
                 "from cyberpro.scanner import scan_folder; "
                 "print([item.line for item in scan_folder(Path(sys.argv[1])).findings])",
                 str(root)],
                cwd=SAMPLES.parent, capture_output=True, text=True, check=True, timeout=5,
            )
            self.assertEqual(outcome.stdout.strip(), "[2]")

    @unittest.skipUnless(os.name == "posix", "POSIX permission test")
    def test_inaccessible_file_does_not_stop_other_findings(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            inaccessible = root / "private.py"
            inaccessible.write_text('password = "synthetic-private"', encoding="utf-8")
            inaccessible.chmod(0)
            try:
                if os.access(inaccessible, os.R_OK):
                    self.skipTest("Current process can bypass file permissions")
                (root / "settings.py").write_text('api_key: str = "synthetic-key"', encoding="utf-8")
                report = scanner.scan_folder(root)
                self.assertEqual(report.unreadable, 1)
                self.assertEqual([(finding.path, finding.line) for finding in report.findings], [("settings.py", 1)])
            finally:
                inaccessible.chmod(0o600)
