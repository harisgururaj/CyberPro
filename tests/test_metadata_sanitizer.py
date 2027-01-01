"""Unit and PySide6 UI contract tests for Module 05: Image & File Metadata Sanitizer."""

import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch
import zipfile
import zlib

from PySide6.QtCore import Qt
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog

from cyberpro import metadata_sanitizer as ms
from cyberpro.errors import InputError
from cyberpro.ui import MainWindow, create_application


def _make_sample_docx(path: Path) -> None:
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/">'
        '<dc:title>Confidential Q4 Roadmap</dc:title>'
        '<dc:creator>Jordan Patel</dc:creator>'
        '<cp:lastModifiedBy>Jordan Patel</cp:lastModifiedBy>'
        '<cp:revision>7</cp:revision>'
        '<dcterms:created>2026-10-01T08:15:00Z</dcterms:created>'
        '<dcterms:modified>2026-11-12T16:40:00Z</dcterms:modified>'
        '</cp:coreProperties>'
    )
    app_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
        '<Application>Microsoft Office Word</Application>'
        '<Company>Acme Security Research</Company>'
        '<Template>C:\\Users\\jpatel\\Templates\\Internal.dotx</Template>'
        '</Properties>'
    )
    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:body><w:p><w:r><w:t>Preserved project narrative text.</w:t></w:r></w:p></w:body>'
        '</w:document>'
    )
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("docProps/app.xml", app_xml)
        zf.writestr("word/document.xml", document_xml)


def _inject_png_text_chunk(png_bytes: bytes, keyword: str, text: str) -> bytes:
    chunk_data = keyword.encode("latin-1") + b"\x00" + text.encode("latin-1")
    chunk_type = b"tEXt"
    crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
    chunk = struct.pack(">I", len(chunk_data)) + chunk_type + chunk_data + struct.pack(">I", crc)
    # Insert right before IEND (last 12 bytes)
    return png_bytes[:-12] + chunk + png_bytes[-12:]


class MetadataSanitizerEngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        os.environ.setdefault("QT_QPA_PLATFORMTHEME", "")
        cls.app = QApplication.instance() or create_application()

    def test_demo_image_contains_gps_author_camera_and_scores_high_or_critical(self):
        with TemporaryDirectory() as tmp:
            demo_path = ms.create_demo_image(Path(tmp) / "demo.jpg")
            report = ms.inspect_file(demo_path)

            self.assertTrue(report.has_gps)
            self.assertIn(report.level, ("HIGH", "CRITICAL"))
            self.assertGreaterEqual(report.score, 85)

            fields = {e.field: e.value for e in report.entries}
            self.assertIn("GPSCoordinates", fields)
            self.assertIn("Artist", fields)
            self.assertIn("Make", fields)
            self.assertIn("Model", fields)
            self.assertIn("BodySerialNumber", fields)
            self.assertIn("N", fields["GPSCoordinates"])
            self.assertIn("W", fields["GPSCoordinates"])

    def test_strip_image_removes_exif_and_gps_while_preserving_dimensions(self):
        with TemporaryDirectory() as tmp:
            src = ms.create_demo_image(Path(tmp) / "photo.jpg")
            dst = ms.default_clean_path(src)
            self.assertEqual(dst.name, "photo_clean.jpg")

            orig_img = QImage(str(src))
            self.assertFalse(orig_img.isNull())

            # Refuses overwriting original
            with self.assertRaises(InputError):
                ms.strip_metadata(src, src)

            san = ms.strip_metadata(src, dst)
            self.assertTrue(dst.is_file())
            self.assertGreater(san.tags_before, 0)
            self.assertEqual(san.tags_after, 0)
            self.assertEqual(san.tags_removed, san.tags_before)

            clean_report = ms.inspect_file(dst)
            self.assertEqual(clean_report.score, 0)
            self.assertEqual(clean_report.level, "CLEAN")
            self.assertFalse(clean_report.has_gps)

            clean_img = QImage(str(dst))
            self.assertFalse(clean_img.isNull())
            self.assertEqual(clean_img.size(), orig_img.size())

    def test_png_text_chunk_detection_and_stripping(self):
        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "diagram.png"
            img = QImage(64, 48, QImage.Format.Format_RGB32)
            img.fill(Qt.GlobalColor.darkBlue)
            self.assertTrue(img.save(str(src), "PNG"))
            src.write_bytes(_inject_png_text_chunk(src.read_bytes(), "Author", "Casey Lin"))

            before = ms.inspect_file(src)
            self.assertTrue(any("Author" in e.field and "Casey Lin" in e.value for e in before.entries))

            dst = ms.default_clean_path(src)
            san = ms.strip_metadata(src, dst)
            self.assertEqual(san.tags_after, 0)
            self.assertEqual(QImage(str(dst)).size(), img.size())

    def test_office_docx_extract_and_strip_preserves_document_xml(self):
        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "report.docx"
            dst = ms.default_clean_path(src)
            _make_sample_docx(src)

            before = ms.inspect_file(src)
            self.assertGreaterEqual(before.score, 65)
            values = " ".join(e.value for e in before.entries)
            self.assertIn("Jordan Patel", values)
            self.assertIn("Acme Security Research", values)

            san = ms.strip_metadata(src, dst)
            self.assertEqual(san.tags_after, 0)
            self.assertGreater(san.tags_removed, 0)

            # Confirm document body XML is completely intact
            with zipfile.ZipFile(dst, "r") as zf:
                doc_xml = zf.read("word/document.xml").decode("utf-8")
                self.assertIn("Preserved project narrative text.", doc_xml)

    def test_pdf_metadata_inspection_and_stripping(self):
        import fitz

        with TemporaryDirectory() as tmp:
            src = Path(tmp) / "brief.pdf"
            dst = ms.default_clean_path(src)
            doc = fitz.open()
            page = doc.new_page()
            page.insert_text((72, 72), "CyberPro PDF metadata test body.")
            doc.set_metadata({"author": "Morgan Vance", "creator": "CustomTool 2.0", "title": "Brief"})
            doc.save(src)
            doc.close()

            before = ms.inspect_file(src)
            self.assertTrue(any("Morgan Vance" in e.value for e in before.entries))

            san = ms.strip_metadata(src, dst)
            self.assertLess(san.tags_after, san.tags_before)
            after = ms.inspect_file(dst)
            self.assertFalse(any("Morgan Vance" in e.value for e in after.entries))


class MetadataSanitizerUITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        os.environ.setdefault("QT_QPA_PLATFORMTHEME", "")
        cls.app = QApplication.instance() or create_application()

    def setUp(self):
        self.window = MainWindow()
        self.window.show()
        self.addCleanup(self.close_window)

    def close_window(self):
        self.window.pool.waitForDone(35_000)
        self.app.processEvents()
        self.window.close()

    @staticmethod
    def click(widget):
        QTest.mouseClick(widget, Qt.MouseButton.LeftButton)

    def wait_for_job(self, page):
        deadline = monotonic() + 35
        while page.task and monotonic() < deadline:
            QTest.qWait(10)
        self.assertIsNone(page.task)

    def test_module_05_demo_inspect_and_strip_save_flow(self):
        # Switch to Module 05 (index 4)
        nav_btn = self.window.navigation.button(4)
        self.assertIsNotNone(nav_btn)
        self.assertIn("05", nav_btn.text())
        self.click(nav_btn)
        self.assertEqual(self.window.pages.currentIndex(), 4)
        page = self.window.pages.currentWidget()

        self.assertEqual(page.hero_readout.text(), "READY")
        self.assertFalse(page.strip_btn.isEnabled())

        # Click Load demo -> generates synthetic EXIF photo & inspects automatically
        self.click(page.demo)
        self.wait_for_job(page)

        self.assertIn(page.hero_readout.text(), ("HIGH RISK", "CRITICAL"))
        self.assertIn("TAGS FOUND", page.tags_pill.text())
        self.assertGreaterEqual(page.results.rowCount(), 6)
        self.assertTrue(page.strip_btn.isEnabled())

        # Switch to Risk Breakdown tab
        self.click(page.mode_group.button(1))
        self.assertIn("GPS Location Embedded: YES", page.breakdown_view.toPlainText())

        # Strip & Save to a temp clean file
        with TemporaryDirectory() as tmp:
            clean_out = Path(tmp) / "demo_clean.jpg"
            with patch.object(QFileDialog, "getSaveFileName", return_value=(str(clean_out), "Same format (*.jpg)")):
                self.click(page.strip_btn)
                self.wait_for_job(page)
            self.assertTrue(clean_out.is_file())
            self.assertIn("removed", page.status.text())
            self.click(page.mode_group.button(2))
            self.assertIn("CLEAN EXPORT COMPLETED", page.export_view.toPlainText())
