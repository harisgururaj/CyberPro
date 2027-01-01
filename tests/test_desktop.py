"""Exercise the desktop workflows with Qt's offscreen platform and synthetic files."""

from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import os
import unittest
from unittest.mock import patch

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QFileDialog

from cyberpro.ui import MainWindow, SAMPLES, create_application


class DesktopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        os.environ.setdefault("QT_QPA_PLATFORMTHEME", "")
        cls.app = create_application()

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

    def open_page(self, index):
        self.click(self.window.navigation.button(index))
        self.assertEqual(self.window.pages.currentIndex(), index)
        return self.window.pages.currentWidget()

    def test_phishing_navigation_and_demo(self):
        page = self.open_page(0)
        self.click(page.analyze)
        self.wait_for_job(page)
        self.assertIn("Enter message text", page.status.text())
        self.click(page.demo)
        self.click(page.analyze)
        self.wait_for_job(page)
        self.assertEqual(page.verdict.text(), "High concern")
        self.click(page.mode_group.button(1))
        self.click(page.demo)
        self.click(page.analyze)
        self.wait_for_job(page)
        self.assertIn("alerts@club.example", page.extracted.toPlainText())
        self.assertEqual(page.verdict.text(), "High concern")

    def test_image_input_shows_missing_ocr_help(self):
        page = self.open_page(0)
        self.click(page.mode_group.button(2))
        self.click(page.demo)
        with patch("cyberpro.phishing.find_tesseract", return_value=None):
            self.click(page.analyze)
            self.wait_for_job(page)
        self.assertIn("Install Tesseract", page.status.text())
        self.assertFalse(page.extracted.isVisible())

    def test_pdf_check_select_and_save(self):
        page = self.open_page(1)
        page.use_file(SAMPLES / "contact-sheet.pdf")
        page.scan_file()
        self.wait_for_job(page)
        self.assertEqual(page.results.rowCount(), 3)
        self.assertFalse(page.save.isEnabled())
        self.click(page.select_all)
        self.assertTrue(page.save.isEnabled())
        self.click(page.clear)
        self.assertFalse(page.save.isEnabled())
        page.results.item(0, 0).setCheckState(Qt.CheckState.Checked)
        self.assertEqual(page.selection_label.text(), "1 selected")
        with TemporaryDirectory() as directory:
            output = Path(directory) / "selected.pdf"
            with patch.object(QFileDialog, "getSaveFileName", return_value=(str(output), "PDF files (*.pdf)")):
                self.click(page.save)
                self.wait_for_job(page)
            self.assertTrue(output.is_file())
            self.assertIn("Saved selected.pdf", page.status.text())

    def test_source_findings_show_locations_and_no_complete_values(self):
        page = self.open_page(2)
        page.use_folder(SAMPLES / "demo_project")
        page.scan_project()
        self.wait_for_job(page)
        self.assertGreaterEqual(page.results.rowCount(), 4)
        displayed = [
            page.results.item(row, col).text()
            for row in range(page.results.rowCount())
            for col in range(page.results.columnCount())
        ]
        self.assertIn("settings.py", displayed)
        self.assertTrue(any("masked" in value for value in displayed))
        self.assertTrue(page.detail.text())
        self.assertNotIn("CyberPro-demo-phrase-721", " ".join(displayed) + page.detail.text())
