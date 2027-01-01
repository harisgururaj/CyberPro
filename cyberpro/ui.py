"""Hybrid Liquid Glass desktop UI keeping file work off the UI thread."""

from datetime import datetime
from html import escape
from pathlib import Path
import sys

from PySide6.QtCore import QObject, QPointF, QRectF, QRunnable, QSize, Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import QColor, QFont, QKeySequence, QPainter, QPainterPath, QPalette, QPen, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QButtonGroup, QFileDialog, QFrame, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QPlainTextEdit, QProgressBar, QPushButton,
    QSizePolicy, QStackedWidget, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from . import clipboard_guard, metadata_sanitizer, phishing, privacy, prompt_firewall, scanner
from .errors import InputError
from .theme import (
    MODULE_THEMES, SANS_FONT, STYLE, icon, paint_hero_graphic, paint_mesh_backdrop,
)


SAMPLES = Path(__file__).resolve().parent.parent / "samples"
CHECKED = Qt.CheckState.Checked
UNCHECKED = Qt.CheckState.Unchecked


def label(value="", style="", wrap=False):
    widget = QLabel(value)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setObjectName(style)
    widget.setWordWrap(wrap)
    return widget


def button(value, action, style=""):
    widget = QPushButton(value)
    widget.setObjectName(style)
    widget.clicked.connect(action)
    return widget


def path_field(description):
    field = QLineEdit()
    field.setReadOnly(True)
    field.setPlaceholderText(description)
    field.setAccessibleName(description)
    return field


def table(headers, stretch_column):
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.verticalHeader().hide()
    widget.verticalHeader().setDefaultSectionSize(30)
    widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    widget.horizontalHeader().setSectionResizeMode(stretch_column, QHeaderView.ResizeMode.Stretch)
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    widget.setAlternatingRowColors(True)
    widget.setTextElideMode(Qt.TextElideMode.ElideMiddle)
    return widget


def table_row(widget, row, values):
    for column, value in enumerate(values):
        item = QTableWidgetItem(str(value))
        item.setToolTip(f"<qt>{escape(str(value))}</qt>")
        widget.setItem(row, column, item)


class GreenDot(QWidget):
    """Small glowing emerald indicator dot for the OFFLINE READY pill."""

    def __init__(self):
        super().__init__()
        self.setFixedSize(10, 10)

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(22, 199, 154, 90))
        painter.drawEllipse(QRectF(0, 0, 10, 10))
        painter.setBrush(QColor("#2CE69B"))
        painter.drawEllipse(QRectF(2, 2, 6, 6))


class GlassShell(QWidget):
    """Central shell widget that paints the per-module mesh gradient backdrop."""

    def __init__(self):
        super().__init__()
        self.setObjectName("Shell")
        self.module_index = 0

    def set_module(self, index: int):
        self.module_index = index
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        paint_mesh_backdrop(painter, QRectF(self.rect()), self.module_index)


class HeroGlassCard(QFrame):
    """Full-height split glass hero card: 56% frosted left / 44% clearer right."""

    def __init__(self, module_index: int):
        super().__init__()
        self.module_index = module_index
        self.setObjectName("HeroGlassCard")

    def paintEvent(self, _event):
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        radius = 26.0
        seam_x = rect.left() + rect.width() * 0.56
        theme = MODULE_THEMES[self.module_index]

        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        clip = QPainterPath()
        clip.addRoundedRect(rect, radius, radius)
        painter.setClipPath(clip, Qt.ClipOperation.ReplaceClip)

        # Clearer tinted right glass pane letting mesh backdrop glow through.
        painter.fillRect(rect, theme["right_tint"])

        # Task-specific vector graphic rendered right behind the pane seam.
        paint_hero_graphic(painter, rect, self.module_index)

        # Slightly darker, richer frosted left pane (56% width) for crisp white text.
        left_rect = QRectF(rect.left(), rect.top(), seam_x - rect.left(), rect.height())
        painter.fillRect(left_rect, theme["left_frosted"])
        painter.fillRect(left_rect, theme["left_sheen"])

        # Subtle specular hairline at the vertical seam (clipped inside 26px rounded mask).
        painter.setPen(QPen(QColor(255, 255, 255, 110), 1.0))
        painter.drawLine(QPointF(seam_x, rect.top()), QPointF(seam_x, rect.bottom()))

        # Subtle bottom wash inside clip path so bottom-right action cluster stays crisp.
        painter.setPen(Qt.PenStyle.NoPen)
        painter.fillRect(
            QRectF(seam_x, rect.bottom() - 88, rect.right() - seam_x, 88),
            QColor(12, 14, 18, 44),
        )

        # Outer 1px translucent specular hairline border using the exact same 26px radius.
        painter.setClipping(False)
        painter.setPen(QPen(QColor(255, 255, 255, 110), 1.0))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(clip)


class CapsuleRow(QFrame):
    """Horizontal capsule row displaying a dark-bordered pill badge, title, and detail."""

    def __init__(self, badge_text="", title_text="", detail_text="", alert=False):
        super().__init__()
        self.setObjectName("CapsuleRow")
        self.setFixedHeight(60)

        row = QHBoxLayout(self)
        row.setContentsMargins(14, 7, 16, 7)
        row.setSpacing(12)

        self.badge = label(badge_text, "CapsuleBadgeAlert" if alert else "CapsuleBadge")
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.badge.setFixedWidth(106)
        row.addWidget(self.badge)

        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(1)
        self.title = label(title_text, "CapsuleTitle")
        self.detail = label(detail_text, "CapsuleDetail")
        text_col.addWidget(self.title)
        text_col.addWidget(self.detail)
        row.addLayout(text_col, 1)

    def set_content(self, badge_text, title_text, detail_text, alert=False):
        self.badge.setText(badge_text)
        target = "CapsuleBadgeAlert" if alert else "CapsuleBadge"
        if self.badge.objectName() != target:
            self.badge.setObjectName(target)
            self.badge.style().unpolish(self.badge)
            self.badge.style().polish(self.badge)
        self.title.setText(title_text)
        self.detail.setText(detail_text)


class FolderSubPanel(QWidget):
    """Raised folder-tab cutout sub-panel sitting inside the top squircle glass card."""

    def __init__(self, tab_text):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        tab_row = QHBoxLayout()
        tab_row.setContentsMargins(0, 0, 0, 0)
        tab_row.setSpacing(8)
        self.tab_frame = QFrame()
        self.tab_frame.setObjectName("FolderTab")
        tab_layout = QHBoxLayout(self.tab_frame)
        tab_layout.setContentsMargins(20, 8, 20, 8)
        self.tab_label = label(tab_text, "FolderTabText")
        tab_layout.addWidget(self.tab_label)
        tab_row.addWidget(self.tab_frame)
        tab_row.addStretch(1)
        self.tab_extras = QHBoxLayout()
        self.tab_extras.setContentsMargins(0, 0, 0, 3)
        self.tab_extras.setSpacing(6)
        tab_row.addLayout(self.tab_extras)
        outer.addLayout(tab_row)

        self.body_frame = QFrame()
        self.body_frame.setObjectName("FolderBody")
        self.body = QVBoxLayout(self.body_frame)
        self.body.setContentsMargins(12, 10, 12, 10)
        self.body.setSpacing(8)
        outer.addWidget(self.body_frame, 1)

    def set_tab_text(self, text):
        self.tab_label.setText(text)


def make_primary_cluster(text, action):
    """Build the dark obsidian pill button paired with a detached circular '›' button."""
    cluster = QHBoxLayout()
    cluster.setContentsMargins(0, 0, 0, 0)
    cluster.setSpacing(8)
    cluster.addStretch(1)

    primary = button(text, action, "Primary")
    primary.setMinimumHeight(46)
    primary.setMaximumHeight(46)
    primary.setCursor(Qt.CursorShape.PointingHandCursor)

    circle = button("›", action, "PrimaryCircle")
    circle.setFixedSize(46, 46)
    circle.setAccessibleName(text)
    circle.setCursor(Qt.CursorShape.PointingHandCursor)

    cluster.addWidget(primary)
    cluster.addWidget(circle)
    return cluster, primary, circle


class TaskSignals(QObject):
    completed = Signal(object, str)


class Task(QRunnable):
    def __init__(self, operation):
        super().__init__()
        self.operation = operation
        self.signals = TaskSignals()

    def run(self):
        try:
            result = self.operation()
        except InputError as error:
            self.signals.completed.emit(None, str(error))
        except Exception:
            # Parser errors can echo scanned content. Do not expose a traceback or input data.
            self.signals.completed.emit(None, "CyberPro could not finish this action. Try a different input.")
        else:
            self.signals.completed.emit(result, "")


class Page(QWidget):
    """Two-column asymmetric split page (56% Left / 44% Right), zero outer scroll."""

    def __init__(self, module_index, eyebrow, pool):
        super().__init__()
        self.module_index = module_index
        self.pool = pool
        self.task = None
        self.on_success = None
        self.job_controls = []

        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(14)

        # Left column (56%): top squircle glass card + bottom 3 capsule rows.
        left_col = QVBoxLayout()
        left_col.setContentsMargins(0, 0, 0, 0)
        left_col.setSpacing(8)

        self.card = QFrame()
        self.card.setObjectName("GlassCard")
        self.card_layout = QVBoxLayout(self.card)
        self.card_layout.setContentsMargins(16, 12, 16, 12)
        self.card_layout.setSpacing(8)

        self.card_layout.addWidget(label(eyebrow, "CardEyebrow"))
        self.card_header_right = QHBoxLayout()
        self.card_header_right.setSpacing(8)
        self.card_header_right.addStretch(1)
        self.card_layout.addLayout(self.card_header_right)

        left_col.addWidget(self.card, 1)

        self.capsules = []
        capsules_box = QVBoxLayout()
        capsules_box.setContentsMargins(0, 0, 0, 0)
        capsules_box.setSpacing(7)
        for _ in range(3):
            cap = CapsuleRow()
            self.capsules.append(cap)
            capsules_box.addWidget(cap)
        left_col.addLayout(capsules_box)

        # Right column (44%): full-height split glass hero card.
        self.hero = HeroGlassCard(module_index)
        hero_root = QVBoxLayout(self.hero)
        hero_root.setContentsMargins(24, 24, 20, 20)
        hero_root.setSpacing(10)

        # Top split: content stays in the frosted 56% left pane while right pane reveals vector graphic.
        hero_top = QHBoxLayout()
        hero_top.setContentsMargins(0, 0, 0, 0)
        hero_top.setSpacing(0)
        self.hero_left = QVBoxLayout()
        self.hero_left.setContentsMargins(0, 0, 14, 0)
        self.hero_left.setSpacing(8)
        hero_top.addLayout(self.hero_left, 56)
        hero_top.addStretch(44)
        hero_root.addLayout(hero_top, 1)

        self.status = label("", "Status", wrap=True)
        self.status.hide()
        hero_root.addWidget(self.status)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(3)
        self.progress.setAccessibleName("Working")
        self.progress.hide()
        hero_root.addWidget(self.progress)

        self.hero_footer = QHBoxLayout()
        self.hero_footer.setContentsMargins(0, 0, 0, 0)
        self.hero_footer.setSpacing(10)
        hero_root.addLayout(self.hero_footer)

        root.addLayout(left_col, 56)
        root.addWidget(self.hero, 44)

    def set_capsule_defaults(self, items):
        for cap, (badge_text, title_text, detail_text, alert) in zip(self.capsules, items):
            cap.set_content(badge_text, title_text, detail_text, alert=alert)

    def show_status(self, message="", error=False):
        self.status.setProperty("error", error)
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)
        self.status.setText(message)
        self.status.setVisible(bool(message))

    def start_job(self, caption, operation, on_success):
        if self.task is not None:
            return
        self.on_success = on_success
        self.task = Task(operation)
        self.task.signals.completed.connect(self.task_done)
        for control in self.job_controls:
            control.setEnabled(False)
        self.show_status(caption)
        self.progress.show()
        self.pool.start(self.task)

    @Slot(object, str)
    def task_done(self, result, error):
        callback = self.on_success
        self.task = self.on_success = None
        self.progress.hide()
        for control in self.job_controls:
            control.setEnabled(True)
        self.show_status(error, error=bool(error))
        if not error:
            callback(result)
        self.refresh_actions()

    def refresh_actions(self):
        pass


class PhishingPage(Page):
    TITLES = ("Paste text", "Email file", "Screenshot")
    MODES = ("text", "eml", "image")
    DEFAULT_CAPSULES = (
        ("RULE 01", "Urgency & pressure checks", "Scans for threats, deadlines, and coercion", False),
        ("RULE 02", "Sender & link inspection", "Flags deceptive domains and spoofed paths", False),
        ("RULE 03", "Offline Tesseract OCR", "Reads screenshots locally without uploading", False),
    )

    def __init__(self, pool):
        super().__init__(0, "01 · PHISHING DETECTOR", pool)
        self.mode = "text"
        self.paths = {}

        # Mode segmented controls in card header right
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        for index, title in enumerate(self.TITLES):
            toggle = QPushButton(title)
            toggle.setCheckable(True)
            toggle.setObjectName("Mode")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_group.addButton(toggle, index)
            self.card_header_right.addWidget(toggle)
            self.job_controls.append(toggle)
        self.mode_group.idClicked.connect(self.select_mode)
        self.mode_group.button(0).setChecked(True)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("Message Buffer")
        self.demo = button("Load demo", self.load_demo)
        self.folder.tab_extras.addWidget(self.demo)

        self.inputs = QStackedWidget()
        self.message = QPlainTextEdit()
        self.message.setPlaceholderText("Paste the subject and message text here…")
        self.message.setAccessibleName("Message text")
        self.message.textChanged.connect(self.reset_assessment)
        self.inputs.addWidget(self.message)

        self.file_fields = {}
        for mode, heading, note in (
            ("eml", "Saved email path", "Choose an .eml export. CyberPro reads subject, sender, body, and link addresses locally."),
            ("image", "Screenshot path", "Choose a PNG, JPEG, BMP or TIFF with English text for offline Tesseract OCR."),
        ):
            pane = QWidget()
            column = QVBoxLayout(pane)
            column.setContentsMargins(2, 6, 2, 2)
            column.setSpacing(10)
            column.addWidget(label(note, "Muted", wrap=True))
            field = path_field(heading)
            self.file_fields[mode] = field
            column.addWidget(field)
            choose = button("Choose file…", self.choose_file)
            column.addWidget(choose, 0, Qt.AlignmentFlag.AlignLeft)
            column.addStretch(1)
            self.inputs.addWidget(pane)
            self.job_controls.append(choose)

        self.folder.body.addWidget(self.inputs, 1)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("THREAT ASSESSMENT", "HeroEyebrow"))
        self.hero_readout = label("READY", "HeroReadout", wrap=True)
        self.hero_left.addWidget(self.hero_readout)

        self.verdict = label("Awaiting a message", "VerdictPill")
        self.verdict.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.hero_left.addWidget(self.verdict)

        self.caption = label(
            "Add a message to see which indicators CyberPro finds and why they matter.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.caption)

        self.extracted_title = label("EXTRACTED TEXT", "CardEyebrow")
        self.extracted = QPlainTextEdit()
        self.extracted.setObjectName("ExtractedBox")
        self.extracted.setReadOnly(True)
        self.extracted.setAccessibleName("Extracted message text")
        self.extracted.setMinimumHeight(80)
        self.extracted.setMaximumHeight(130)
        self.hero_left.addWidget(self.extracted_title)
        self.hero_left.addWidget(self.extracted)
        self.set_extracted("")

        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("Links and attachments stay unopened.", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster
        cluster, self.analyze, self.analyze_circle = make_primary_cluster("Run Scan", self.analyze_message)
        self.hero_footer.addLayout(cluster, 1)
        self.job_controls.extend((self.demo, self.analyze, self.analyze_circle, self.message))

    def select_mode(self, index):
        self.mode = self.MODES[index]
        self.inputs.setCurrentIndex(index)
        tab_names = ("Message Buffer", "Email Buffer (.eml)", "Screenshot OCR")
        self.folder.set_tab_text(tab_names[index])
        self.reset_assessment()

    def choose_file(self):
        if self.mode == "eml":
            title, file_filter = "Choose an email", "Email files (*.eml);;All files (*)"
        else:
            title, file_filter = "Choose a screenshot", "Images (*.png *.jpg *.jpeg *.bmp *.tif *.tiff);;All files (*)"
        name, _ = QFileDialog.getOpenFileName(self, title, "", file_filter)
        if name:
            self.use_file(Path(name))

    def use_file(self, path):
        self.paths[self.mode] = path
        self.file_fields[self.mode].setText(str(path))
        self.folder.set_tab_text(path.name)
        self.reset_assessment()

    def load_demo(self):
        if self.mode == "text":
            try:
                self.message.setPlainText((SAMPLES / "message.txt").read_text(encoding="utf-8"))
                self.folder.set_tab_text("message.txt — Buffer")
            except OSError:
                self.show_status("Could not read the sample message. Check the samples folder.", error=True)
        else:
            self.use_file(SAMPLES / ("message.eml" if self.mode == "eml" else "message.png"))

    def reset_assessment(self):
        self.show_status()
        self.hero_readout.setText("READY")
        self.hero_readout.setStyleSheet("")
        self.verdict.setText("Awaiting a message")
        self.verdict.setStyleSheet("")
        self.caption.setText("Add a message to see which indicators CyberPro finds and why they matter.")
        self.set_capsule_defaults(self.DEFAULT_CAPSULES)
        self.set_extracted("")

    def set_extracted(self, text):
        self.extracted.setPlainText(text)
        self.extracted_title.setVisible(bool(text))
        self.extracted.setVisible(bool(text))

    def analyze_message(self):
        self.reset_assessment()
        mode = self.mode
        if mode == "text":
            message = phishing.Message(self.message.toPlainText())
            self.start_job("Analyzing message…", lambda: phishing.assess(message), self.show_assessment)
            return
        path = self.paths.get(mode)
        if path is None:
            self.show_status("Choose an email or screenshot to analyze.", error=True)
            return
        reader = phishing.read_email if mode == "eml" else phishing.read_image
        caption = "Reading screenshot with offline OCR…" if mode == "image" else "Analyzing email…"
        self.start_job(caption, lambda: phishing.assess(reader(path)), self.show_assessment)

    def show_assessment(self, assessment):
        count = len(assessment.indicators)
        hero_map = {
            "High concern": ("HIGH RISK", "#FF8C82"),
            "Suspicious": ("SUSPICIOUS", "#FFD08A"),
            "No indicators found": ("CLEAR", "#6CF0C2"),
        }
        headline, color = hero_map[assessment.level]
        self.hero_readout.setText(headline)
        self.hero_readout.setStyleSheet(f"color: {color};")
        self.verdict.setText(assessment.level)
        self.verdict.setStyleSheet(
            f"color: {color}; border-color: {color}; background: rgba(16, 18, 22, 168);"
        )
        self.caption.setText(
            f"{count} potential indicator{'s' if count != 1 else ''} found." if count
            else "The supported rules found no indicators in this message."
        )

        # Populate bottom 3 capsules with top findings.
        rows = []
        for idx in range(3):
            if idx < count:
                finding = assessment.indicators[idx]
                rows.append((f"SIGNAL 0{idx + 1}", finding.name, finding.explanation, assessment.level == "High concern"))
            elif count == 0 and idx == 0:
                rows.append(("CLEAR", "No phishing rules triggered", "Stay cautious with unexpected links or requests.", False))
            else:
                rows.append(("CHECK", "No additional signal", "Supported rules found no further indicator here.", False))
        self.set_capsule_defaults(rows)

        if self.mode == "image":
            self.set_extracted(assessment.message.text)
        elif self.mode == "eml":
            message = assessment.message
            parts = [
                f"From: {message.sender}" if message.sender else "",
                f"Subject: {message.subject}" if message.subject else "",
                message.text,
            ]
            self.set_extracted("\n".join(part for part in parts if part))


class PrivacyPage(Page):
    DEFAULT_CAPSULES = (
        ("EMAIL", "Email addresses", "Detects contact addresses across text pages", False),
        ("PHONE", "Phone numbers", "Flags common local & international formats", False),
        ("ID", "Student & account IDs", "Finds structured identifiers for redaction", False),
    )

    def __init__(self, pool):
        super().__init__(1, "02 · DOCUMENT PRIVACY", pool)
        self.path = None
        self.report = None

        # Top control bar in card header right
        choose = button("Choose PDF…", self.choose_file)
        demo = button("Load demo", lambda: self.use_file(SAMPLES / "contact-sheet.pdf"))
        self.scan_btn = button("Check PDF", self.scan_file)
        for control in (choose, demo, self.scan_btn):
            self.card_header_right.addWidget(control)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("No PDF Loaded")
        self.file = path_field("Choose a text-based PDF file")
        self.folder.body.addWidget(self.file)

        self.results = table(("Redact", "Page", "Type", "Matched text"), 3)
        for column, width in enumerate((58, 52, 130)):
            self.results.setColumnWidth(column, width)
        self.results.setAccessibleName("Selectable PDF privacy findings")
        self.results.itemChanged.connect(self.refresh_actions)
        self.folder.body.addWidget(self.results, 1)

        table_actions = QHBoxLayout()
        table_actions.setSpacing(6)
        self.select_all = button("Select all", lambda: self.select_findings(CHECKED))
        self.clear = button("Clear selection", lambda: self.select_findings(UNCHECKED))
        self.selection_label = label("0 selected", "MonoNote")
        table_actions.addWidget(self.select_all)
        table_actions.addWidget(self.clear)
        table_actions.addStretch(1)
        table_actions.addWidget(self.selection_label)
        self.folder.body.addLayout(table_actions)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("REDACTION STATUS", "HeroEyebrow"))
        self.hero_readout = label("0 / 0\nMARKED", "HeroReadout")
        self.hero_left.addWidget(self.hero_readout)

        self.summary = label(
            "Check a PDF to list email addresses, phone numbers, and student IDs.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.summary)
        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("Exports a separate redacted copy. Review before sharing.", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster (Save redacted copy)
        cluster, self.save, self.save_circle = make_primary_cluster("Export Redacted", self.save_copy)
        self.hero_footer.addLayout(cluster, 1)

        self.job_controls.extend(
            (choose, demo, self.scan_btn, self.results, self.select_all, self.clear, self.save, self.save_circle)
        )
        self.refresh_actions()

    def choose_file(self):
        name, _ = QFileDialog.getOpenFileName(self, "Choose a text-based PDF", "", "PDF files (*.pdf);;All files (*)")
        if name:
            self.use_file(Path(name))

    def use_file(self, path):
        self.path = path
        self.file.setText(str(path))
        self.folder.set_tab_text(f"{path.name} — Page 1")
        self.show_status()
        self.clear_report()

    def clear_report(self):
        self.report = None
        self.results.setRowCount(0)
        self.summary.setText("Check a PDF to list email addresses, phone numbers, and student IDs.")
        self.set_capsule_defaults(self.DEFAULT_CAPSULES)
        self.refresh_actions()

    def scan_file(self):
        self.clear_report()
        path = self.path
        if path is None:
            self.show_status("Choose a PDF to check.", error=True)
            return
        self.start_job("Checking PDF page text…", lambda: privacy.inspect_pdf(path), self.show_report)

    def show_report(self, report):
        self.report = report
        count = len(report.findings)
        summary = f"{count} potential finding{'s' if count != 1 else ''} across {report.pages} page{'s' if report.pages != 1 else ''}."
        if report.textless_pages:
            summary += f" {report.textless_pages} page(s) had no extractable text."
        if report.skipped_lines:
            summary += f" {report.skipped_lines} rotated or vertical line(s) skipped."
        if count:
            summary += " Select the occurrences you want to redact."
        self.summary.setText(summary)

        self.results.blockSignals(True)
        self.results.setRowCount(count)
        for row, finding in enumerate(report.findings):
            table_row(self.results, row, ("", finding.page + 1, finding.kind, finding.value))
            check = self.results.item(row, 0)
            check.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsUserCheckable)
            check.setCheckState(UNCHECKED)
        self.results.blockSignals(False)
        if count:
            self.folder.set_tab_text(f"{report.source.name} — Page {report.findings[0].page + 1}")
        self.update_capsules()
        self.refresh_actions()

    def update_capsules(self):
        if not self.report:
            self.set_capsule_defaults(self.DEFAULT_CAPSULES)
            return
        findings = self.report.findings
        rows = []
        for idx in range(3):
            if idx < len(findings):
                item = findings[idx]
                checked = self.results.item(idx, 0).checkState() == CHECKED
                badge = f"P{item.page + 1} {'MARK' if checked else 'FIND'}"
                rows.append((badge, item.kind, item.value, checked))
            elif not findings and idx == 0:
                rows.append(("CLEAN", "No matching PII found", "No emails, phones, or IDs matched.", False))
            else:
                rows.append(("READY", "No additional finding", "Inspect table for complete page list.", False))
        self.set_capsule_defaults(rows)

    def select_findings(self, state):
        self.results.blockSignals(True)
        for row in range(self.results.rowCount()):
            self.results.item(row, 0).setCheckState(state)
        self.results.blockSignals(False)
        self.refresh_actions()

    def selected_rows(self):
        return tuple(row for row in range(self.results.rowCount()) if self.results.item(row, 0).checkState() == CHECKED)

    def refresh_actions(self):
        count = len(self.selected_rows())
        total = self.results.rowCount()
        self.selection_label.setText(f"{count} selected")
        self.hero_readout.setText(f"{count} / {total}\nMARKED")
        ready = self.task is None and self.report is not None
        self.select_all.setEnabled(ready and count < total)
        self.clear.setEnabled(ready and bool(count))
        self.save.setEnabled(ready and bool(count))
        self.save_circle.setEnabled(ready and bool(count))
        self.update_capsules()

    def save_copy(self):
        selected = self.selected_rows()
        report = self.report
        if not report or not selected:
            return
        proposed = report.source.with_name(report.source.stem + "-redacted.pdf")
        name, _ = QFileDialog.getSaveFileName(
            self, "Save a separate redacted PDF", str(proposed), "PDF files (*.pdf)",
            options=QFileDialog.Option.DontConfirmOverwrite,
        )
        if not name:
            return
        destination = Path(name)
        if not destination.suffix:
            destination = destination.with_suffix(".pdf")
        self.start_job(
            "Removing selected page text and saving a separate copy…",
            lambda: privacy.redact_pdf(report, selected, destination),
            lambda count: self.show_status(
                f"Saved {destination.name} with {count} selected occurrence{'s' if count != 1 else ''} removed. "
                f"Folder: {destination.parent}"
            ),
        )


class ScannerPage(Page):
    DEFAULT_CAPSULES = (
        ("SECRETS", "API keys & credentials", "Detected values are always masked in output", False),
        ("TLS / SSL", "Unsafe certificate checks", "Flags verify=False and insecure contexts", False),
        ("READ-ONLY", "Zero file modifications", "Scans supported source files locally", False),
    )

    def __init__(self, pool):
        super().__init__(2, "03 · SOURCE CODE SCANNER", pool)
        self.path = None
        self.findings = []

        choose = button("Choose folder…", self.choose_folder)
        demo = button("Load demo", lambda: self.use_folder(SAMPLES / "demo_project"))
        self.card_header_right.addWidget(choose)
        self.card_header_right.addWidget(demo)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("No Project Loaded")
        self.folder_field = path_field("Choose a project folder")
        self.folder.body.addWidget(self.folder_field)

        self.results = table(("File path", "Line", "Finding"), 0)
        self.results.setColumnWidth(1, 56)
        self.results.setColumnWidth(2, 230)
        self.results.setAccessibleName("Source code findings")
        self.results.currentCellChanged.connect(self.show_detail)
        self.folder.body.addWidget(self.results, 1)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("SCAN REPORT", "HeroEyebrow"))
        self.hero_readout = label("0 /\nSECRETS", "HeroReadout")
        self.hero_left.addWidget(self.hero_readout)

        self.summary = label(
            "Scan a folder to review findings by file and line number.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.summary)

        self.hero_left.addWidget(label("REMEDIATION NOTE", "HeroEyebrow"))
        self.detail = label("Select a finding to see what to review.", "HeroNote", wrap=True)
        self.detail.setMinimumHeight(40)
        self.hero_left.addWidget(self.detail)

        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("Matched secret values are masked. Read-only scan.", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster
        cluster, self.scan_btn, self.scan_circle = make_primary_cluster("Scan Project", self.scan_project)
        self.hero_footer.addLayout(cluster, 1)

        self.job_controls.extend((choose, demo, self.scan_btn, self.scan_circle))

    def choose_folder(self):
        name = QFileDialog.getExistingDirectory(self, "Choose a project folder")
        if name:
            self.use_folder(Path(name))

    def use_folder(self, path):
        self.path = path
        self.folder_field.setText(str(path))
        self.folder.set_tab_text(f"{path.name} — Ready")
        self.show_status()
        self.clear_results()

    def clear_results(self):
        self.findings = []
        self.results.setRowCount(0)
        self.hero_readout.setText("0 /\nSECRETS")
        self.detail.setText("Select a finding to see what to review.")
        self.summary.setText("Scan a folder to review findings by file and line number.")
        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

    def scan_project(self):
        self.clear_results()
        path = self.path
        if path is None:
            self.show_status("Choose a project folder to scan.", error=True)
            return
        self.start_job("Scanning supported files locally…", lambda: scanner.scan_folder(path), self.show_report)

    def show_report(self, report):
        self.findings = report.findings
        count = len(self.findings)
        self.hero_readout.setText(f"{count} /\nSECRETS")
        parts = [
            f"{count} potential finding{'s' if count != 1 else ''}",
            f"{report.files} file{'s' if report.files != 1 else ''} checked",
        ]
        skipped = (
            (report.excluded, "excluded"),
            (report.unsupported, "unsupported"),
            (report.binary_or_encoding, "binary or encoding"),
            (report.oversized, "over size limit"),
            (report.unreadable, "unreadable"),
        )
        parts.extend(f"{number} {reason}" for number, reason in skipped if number)
        self.summary.setText("  ·  ".join(parts))

        if report.limit_reached:
            self.show_status("A scan limit was reached. These are partial results. Choose a smaller folder to check more files.", error=True)
        elif not report.files:
            self.show_status("No readable supported source files were found in this folder.", error=True)

        self.results.setRowCount(count)
        for row, finding in enumerate(self.findings):
            verdict = finding.kind + (" · masked" if finding.masked else "")
            table_row(self.results, row, (finding.path, finding.line, verdict))

        # Populate bottom 3 capsules with top findings (never revealing unmasked values).
        rows = []
        for idx in range(3):
            if idx < count:
                finding = self.findings[idx]
                badge = f"LINE {finding.line}"
                title_text = finding.kind + (" · masked" if finding.masked else "")
                rows.append((badge, title_text, finding.path, finding.masked))
            elif count == 0 and idx == 0:
                rows.append(("CLEAN", "No findings detected", "A clean scan cannot guarantee secure code.", False))
            else:
                rows.append(("SAFE", "No additional finding", "Inspect table for full file summary.", False))
        self.set_capsule_defaults(rows)

        if count:
            self.results.selectRow(0)

    def show_detail(self, row, _column, _previous_row, _previous_column):
        if 0 <= row < len(self.findings):
            finding = self.findings[row]
            self.folder.set_tab_text(f"{finding.path} — Line {finding.line}")
            self.detail.setText(finding.detail + (" Value hidden." if finding.masked else ""))
        else:
            self.detail.setText("Select a finding to see what to review.")


class PromptFirewallPage(Page):
    TITLES = ("Paste text", "Load file", "X-Ray View", "Sanitized")
    MODES = ("paste", "file", "xray", "sanitized")
    DEFAULT_CAPSULES = (
        ("UNICODE", "Invisible character & BiDi X-Ray", "Detects zero-width, BiDi & Unicode Tag smuggling", False),
        ("HIJACK", "Override & role-hijack rules", "Flags instruction overrides & fake system turns", False),
        ("DECODE", "Base64, Hex & Tags-block inspector", "Safely decodes obfuscated payloads offline", False),
    )

    def __init__(self, pool):
        super().__init__(3, "04 · AI GUARDRAIL", pool)
        self.view_mode = "paste"
        self.source_mode = "paste"
        self.file_path = None
        self.last_result = None
        self.last_raw_text = ""

        # Mode pill tabs in card header right
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        for index, title in enumerate(self.TITLES):
            toggle = QPushButton(title)
            toggle.setCheckable(True)
            toggle.setObjectName("Mode")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_group.addButton(toggle, index)
            self.card_header_right.addWidget(toggle)
            self.job_controls.append(toggle)
        self.mode_group.idClicked.connect(self.select_mode)
        self.mode_group.button(0).setChecked(True)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("Prompt Buffer")
        self.demo = button("Load demo", self.load_demo)
        self.folder.tab_extras.addWidget(self.demo)

        self.inputs = QStackedWidget()

        # Pane 0: Paste text
        self.prompt_input = QPlainTextEdit()
        self.prompt_input.setPlaceholderText(
            "Paste a prompt, resume, email, or HTML snippet to inspect for hidden smuggling and overrides…"
        )
        self.prompt_input.setAccessibleName("Prompt text to scan")
        self.prompt_input.textChanged.connect(self._on_text_edited)
        self.inputs.addWidget(self.prompt_input)

        # Pane 1: Load file
        file_pane = QWidget()
        file_col = QVBoxLayout(file_pane)
        file_col.setContentsMargins(2, 6, 2, 2)
        file_col.setSpacing(10)
        file_col.addWidget(
            label(
                "Choose a .txt, .md, .html, or .eml file. CyberPro inspects hidden Unicode, markup, and encoded payloads locally.",
                "Muted", wrap=True,
            )
        )
        self.file_field = path_field("Supported files: .txt, .md, .html, .eml")
        file_col.addWidget(self.file_field)
        self.choose_btn = button("Choose file…", self.choose_file)
        file_col.addWidget(self.choose_btn, 0, Qt.AlignmentFlag.AlignLeft)
        file_col.addStretch(1)
        self.inputs.addWidget(file_pane)

        # Pane 2: X-Ray View
        xray_pane = QWidget()
        xray_col = QVBoxLayout(xray_pane)
        xray_col.setContentsMargins(0, 0, 0, 0)
        xray_col.setSpacing(6)
        self.xray_banner = label(
            "Invisible characters (ZWSP, BiDi, Unicode Tags) appear inline as [U+200B:ZWSP] / [TAG:...] tokens.",
            "MonoNote", wrap=True,
        )
        xray_col.addWidget(self.xray_banner)
        self.xray_view = QPlainTextEdit()
        self.xray_view.setReadOnly(True)
        self.xray_view.setAccessibleName("X-Ray Unicode inspector output")
        self.xray_view.setPlaceholderText("Run Scan Prompt to inspect invisible Unicode characters inline…")
        xray_col.addWidget(self.xray_view, 1)
        self.inputs.addWidget(xray_pane)

        # Pane 3: Sanitized output
        san_pane = QWidget()
        san_col = QVBoxLayout(san_pane)
        san_col.setContentsMargins(0, 0, 0, 0)
        san_col.setSpacing(6)
        self.sanitized_view = QPlainTextEdit()
        self.sanitized_view.setReadOnly(True)
        self.sanitized_view.setAccessibleName("Sanitized safe text output")
        self.sanitized_view.setPlaceholderText("Run Scan Prompt to generate sanitized, boundary-wrapped safe text…")
        san_col.addWidget(self.sanitized_view, 1)

        san_actions = QHBoxLayout()
        san_actions.setSpacing(8)
        self.copy_safe_btn = button("Copy Safe Text", self.copy_safe_text)
        self.save_safe_btn = button("Save Safe Copy…", self.save_safe_copy)
        san_actions.addWidget(self.copy_safe_btn)
        san_actions.addWidget(self.save_safe_btn)
        san_actions.addStretch(1)
        san_col.addLayout(san_actions)
        self.inputs.addWidget(san_pane)

        self.folder.body.addWidget(self.inputs, 1)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("GUARDRAIL VERDICT", "HeroEyebrow"))
        self.hero_readout = label("READY", "HeroReadout", wrap=True)
        self.hero_left.addWidget(self.hero_readout)

        self.score_pill = label("Score: 0 / 100", "VerdictPill")
        self.score_pill.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.hero_left.addWidget(self.score_pill)

        self.summary = label(
            "Paste a prompt or load a file to inspect for invisible smuggling, overrides, and encoded payloads.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.summary)

        self.decoded_title = label("DECODED PAYLOAD PREVIEW", "HeroEyebrow")
        self.decoded_preview = QPlainTextEdit()
        self.decoded_preview.setObjectName("ExtractedBox")
        self.decoded_preview.setReadOnly(True)
        self.decoded_preview.setAccessibleName("Decoded payload preview")
        self.decoded_preview.setMinimumHeight(72)
        self.decoded_preview.setMaximumHeight(118)
        self.hero_left.addWidget(self.decoded_title)
        self.hero_left.addWidget(self.decoded_preview)
        self.set_decoded_preview("")

        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("100% offline. Decoded payloads are inspected only, never executed.", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster
        cluster, self.scan_btn, self.scan_circle = make_primary_cluster("Scan Prompt", self.scan_prompt)
        self.hero_footer.addLayout(cluster, 1)

        self.job_controls.extend((
            self.demo, self.choose_btn, self.scan_btn, self.scan_circle,
            self.prompt_input, self.copy_safe_btn, self.save_safe_btn,
        ))
        self.refresh_actions()

    def select_mode(self, index):
        self.view_mode = self.MODES[index]
        self.inputs.setCurrentIndex(index)
        if self.view_mode in ("paste", "file"):
            self.source_mode = self.view_mode
        tab_names = (
            "Prompt Buffer",
            self.file_path.name if self.file_path else "File Input (.txt / .md / .html / .eml)",
            "X-Ray Unicode View",
            "Sanitized Safe Output",
        )
        self.folder.set_tab_text(tab_names[index])
        if self.view_mode == "xray" and not self.xray_view.toPlainText():
            live_text = self.prompt_input.toPlainText()
            if live_text:
                self.xray_view.setPlainText(prompt_firewall.build_xray_text(live_text))

    def _on_text_edited(self):
        self.source_mode = "paste"
        if self.last_result is not None:
            self.reset_assessment()

    def choose_file(self):
        name, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a text, markdown, HTML, or email file",
            "",
            "Supported files (*.txt *.md *.html *.htm *.eml);;All files (*)",
        )
        if name:
            self.use_file(Path(name))

    def use_file(self, path: Path):
        self.file_path = path
        self.source_mode = "file"
        self.file_field.setText(str(path))
        self.folder.set_tab_text(path.name)
        self.reset_assessment()

    def load_demo(self):
        self.mode_group.button(0).setChecked(True)
        self.select_mode(0)
        self.source_mode = "paste"
        self.prompt_input.setPlainText(prompt_firewall.get_demo_payload())
        self.folder.set_tab_text("demo-application.txt — Buffer")
        self.reset_assessment()

    def set_decoded_preview(self, text: str):
        self.decoded_preview.setPlainText(text)
        self.decoded_title.setVisible(bool(text))
        self.decoded_preview.setVisible(bool(text))

    def reset_assessment(self):
        self.last_result = None
        self.last_raw_text = ""
        self.show_status()
        self.hero_readout.setText("READY")
        self.hero_readout.setStyleSheet("")
        self.score_pill.setText("Score: 0 / 100")
        self.score_pill.setStyleSheet("")
        self.summary.setText(
            "Paste a prompt or load a file to inspect for invisible smuggling, overrides, and encoded payloads."
        )
        self.set_decoded_preview("")
        self.xray_view.clear()
        self.xray_banner.setText(
            "Invisible characters (ZWSP, BiDi, Unicode Tags) appear inline as [U+200B:ZWSP] / [TAG:...] tokens."
        )
        self.sanitized_view.clear()
        self.set_capsule_defaults(self.DEFAULT_CAPSULES)
        self.refresh_actions()

    def scan_prompt(self):
        self.show_status()
        if self.source_mode == "file":
            path = self.file_path
            if path is None:
                self.show_status("Choose a .txt, .md, .html, or .eml file to scan.", error=True)
                return

            def run_file_scan():
                raw = prompt_firewall.read_file_text(path)
                return raw, prompt_firewall.scan_text(raw)

            self.start_job("Inspecting file across 6 guardrail layers…", run_file_scan, self.show_scan_result)
            return

        raw_text = self.prompt_input.toPlainText()
        if not raw_text.strip():
            self.show_status("Paste text or choose a file to scan.", error=True)
            return
        self.start_job(
            "Inspecting prompt across 6 guardrail layers…",
            lambda: (raw_text, prompt_firewall.scan_text(raw_text)),
            self.show_scan_result,
        )

    def show_scan_result(self, payload):
        raw_text, result = payload
        self.last_raw_text = raw_text
        self.last_result = result

        verdict_map = {
            "CLEAN": ("CLEAN", "#6CF0C2"),
            "LOW": ("LOW RISK", "#93C5FD"),
            "MEDIUM": ("MEDIUM", "#FFD08A"),
            "HIGH": ("HIGH RISK", "#FF9A8B"),
            "CRITICAL": ("CRITICAL", "#FF6B9D"),
        }
        headline, color = verdict_map.get(result.level, (result.level, "#FFFFFF"))
        self.hero_readout.setText(headline)
        self.hero_readout.setStyleSheet(f"color: {color};")
        self.score_pill.setText(f"Score: {result.score} / 100")
        self.score_pill.setStyleSheet(
            f"color: {color}; border-color: {color}; background: rgba(16, 12, 32, 178);"
        )
        self.summary.setText(result.summary)

        # Populate X-Ray & Sanitized views
        xray_text = prompt_firewall.build_xray_text(raw_text)
        inv_count = len(result.invisible_chars)
        if inv_count:
            unique_cps = ", ".join(dict.fromkeys(c.codepoint for c in result.invisible_chars[:12]))
            self.xray_banner.setText(
                f"{inv_count} invisible character{'s' if inv_count != 1 else ''} revealed inline ({unique_cps})."
            )
        else:
            self.xray_banner.setText("0 invisible Unicode smuggling characters detected.")
        self.xray_view.setPlainText(xray_text)
        self.sanitized_view.setPlainText(result.sanitized_text)

        # Decoded payloads preview inside frosted left pane
        decoded_lines = []
        for finding in result.findings:
            if finding.decoded_payload:
                safe_preview = finding.decoded_payload.replace("\r", " ").replace("\n", " ")[:180]
                decoded_lines.append(f"[{finding.layer}] {safe_preview}")
        self.set_decoded_preview("\n".join(decoded_lines[:3]))

        # Populate bottom 3 capsules with top detected findings
        rows = []
        for idx in range(3):
            if idx < len(result.findings):
                finding = result.findings[idx]
                badge = finding.severity
                detail_text = f"L{finding.line} · {finding.detail}"
                is_alert = finding.severity in ("HIGH", "CRITICAL")
                rows.append((badge, finding.title, detail_text, is_alert))
            elif not result.findings and idx == 0:
                rows.append(("CLEAN", "No prompt-injection signals", "All 6 offline guardrail layers passed cleanly.", False))
            else:
                rows.append(("GUARD", "No additional finding", "Switch to X-Ray or Sanitized tabs to inspect output.", False))
        self.set_capsule_defaults(rows)
        self.refresh_actions()

    def copy_safe_text(self):
        text = self.sanitized_view.toPlainText()
        if not text:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
        self.show_status("Copied sanitized safe text to clipboard.")

    def save_safe_copy(self):
        text = self.sanitized_view.toPlainText()
        if not text:
            return
        default_name = (
            self.file_path.with_name(f"{self.file_path.stem}-sanitized.txt")
            if self.file_path is not None
            else Path("sanitized-prompt.txt")
        )
        name, _ = QFileDialog.getSaveFileName(
            self, "Save sanitized safe copy", str(default_name), "Text files (*.txt);;All files (*)"
        )
        if not name:
            return
        try:
            Path(name).write_text(text, encoding="utf-8")
        except OSError:
            self.show_status("Could not save the sanitized file. Check folder permissions.", error=True)
        else:
            self.show_status(f"Saved sanitized copy to {Path(name).name}.")

    def refresh_actions(self):
        has_safe = self.task is None and bool(self.sanitized_view.toPlainText())
        self.copy_safe_btn.setEnabled(has_safe)
        self.save_safe_btn.setEnabled(has_safe)


class MetadataSanitizerPage(Page):
    TITLES = ("Inspect File", "Risk Breakdown", "Clean Export")
    MODES = ("inspect", "breakdown", "export")
    DEFAULT_CAPSULES = (
        ("GPS", "Location coordinates check", "Detects latitude, longitude & altitude leaks", False),
        ("IDENTITY", "Author, device & serial tags", "Flags owner names, camera serials & company info", False),
        ("HISTORY", "Timestamps & software traces", "Reveals edit history, tools & capture dates", False),
    )

    def __init__(self, pool):
        super().__init__(4, "05 · METADATA SANITIZER", pool)
        self.path = None
        self.report = None
        self.last_sanitize = None

        # Mode pill tabs in card header right
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        for index, title in enumerate(self.TITLES):
            toggle = QPushButton(title)
            toggle.setCheckable(True)
            toggle.setObjectName("Mode")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_group.addButton(toggle, index)
            self.card_header_right.addWidget(toggle)
            self.job_controls.append(toggle)
        self.mode_group.idClicked.connect(self.select_mode)
        self.mode_group.button(0).setChecked(True)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("No File Loaded")
        self.demo = button("Load demo", self.load_demo)
        self.folder.tab_extras.addWidget(self.demo)

        self.views = QStackedWidget()

        # Pane 0: Inspect File (file picker row + metadata table)
        inspect_pane = QWidget()
        inspect_col = QVBoxLayout(inspect_pane)
        inspect_col.setContentsMargins(0, 0, 0, 0)
        inspect_col.setSpacing(8)

        picker_row = QHBoxLayout()
        picker_row.setSpacing(8)
        self.file_field = path_field("Choose an image (.jpg/.png/.webp), PDF, or Office file (.docx/.xlsx/.pptx)")
        self.choose_btn = button("Choose file…", self.choose_file)
        picker_row.addWidget(self.file_field, 1)
        picker_row.addWidget(self.choose_btn)
        inspect_col.addLayout(picker_row)

        self.results = table(("Tag / Field", "Category", "Detected Value", "Risk"), 2)
        for col, width in ((0, 145), (1, 88), (3, 78)):
            self.results.setColumnWidth(col, width)
        self.results.setAccessibleName("Detected file metadata tags")
        inspect_col.addWidget(self.results, 1)
        self.views.addWidget(inspect_pane)

        # Pane 1: Risk Breakdown
        breakdown_pane = QWidget()
        breakdown_col = QVBoxLayout(breakdown_pane)
        breakdown_col.setContentsMargins(0, 0, 0, 0)
        breakdown_col.setSpacing(6)
        self.breakdown_view = QPlainTextEdit()
        self.breakdown_view.setReadOnly(True)
        self.breakdown_view.setAccessibleName("Metadata privacy risk breakdown")
        self.breakdown_view.setPlaceholderText(
            "Load a file or click Load demo to see category weights and privacy exposure breakdown…"
        )
        breakdown_col.addWidget(self.breakdown_view, 1)
        self.views.addWidget(breakdown_pane)

        # Pane 2: Clean Export
        export_pane = QWidget()
        export_col = QVBoxLayout(export_pane)
        export_col.setContentsMargins(0, 0, 0, 0)
        export_col.setSpacing(6)
        self.export_view = QPlainTextEdit()
        self.export_view.setReadOnly(True)
        self.export_view.setAccessibleName("Clean export summary")
        self.export_view.setPlaceholderText(
            "Click Strip & Save to export a clean copy (<name>_clean.<ext>) without overwriting the original…"
        )
        export_col.addWidget(self.export_view, 1)
        self.views.addWidget(export_pane)

        self.folder.body.addWidget(self.views, 1)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("METADATA EXPOSURE", "HeroEyebrow"))
        self.hero_readout = label("READY", "HeroReadout", wrap=True)
        self.hero_left.addWidget(self.hero_readout)

        self.tags_pill = label("0 TAGS FOUND", "VerdictPill")
        self.tags_pill.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.hero_left.addWidget(self.tags_pill)

        self.summary = label(
            "Choose an image, PDF, or Office file to inspect hidden GPS, device, and author metadata.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.summary)

        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("Original files are never overwritten. Defaults to *_clean.<ext>.", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster
        cluster, self.strip_btn, self.strip_circle = make_primary_cluster("Strip & Save", self.strip_and_save)
        self.hero_footer.addLayout(cluster, 1)

        self.job_controls.extend((self.demo, self.choose_btn, self.results, self.strip_btn, self.strip_circle))
        self.refresh_actions()

    def select_mode(self, index):
        self.views.setCurrentIndex(index)
        if self.path is not None:
            suffix = ("Metadata Table", "Risk Breakdown", "Clean Export")[index]
            self.folder.set_tab_text(f"{self.path.name} — {suffix}")
        else:
            self.folder.set_tab_text(("No File Loaded", "Risk Breakdown", "Clean Export")[index])

    def choose_file(self):
        name, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a file to inspect",
            "",
            "Supported files (*.jpg *.jpeg *.png *.webp *.pdf *.docx *.xlsx *.pptx);;All files (*)",
        )
        if name:
            self.use_file(Path(name))

    def use_file(self, path: Path):
        self.path = Path(path)
        self.file_field.setText(str(self.path))
        self.mode_group.button(0).setChecked(True)
        self.select_mode(0)
        self.inspect_current()

    def load_demo(self):
        def build_and_inspect():
            demo_path = metadata_sanitizer.create_demo_image()
            return demo_path, metadata_sanitizer.inspect_file(demo_path)

        self.start_job("Generating demo photo & inspecting EXIF…", build_and_inspect, self._on_demo_ready)

    def _on_demo_ready(self, payload):
        demo_path, report = payload
        self.path = demo_path
        self.file_field.setText(str(demo_path))
        self.mode_group.button(0).setChecked(True)
        self.select_mode(0)
        self.show_report(report)

    def inspect_current(self):
        if self.path is None:
            self.show_status("Choose an image, PDF, or Office file first.", error=True)
            return
        path = self.path
        self.start_job("Inspecting embedded metadata locally…", lambda: metadata_sanitizer.inspect_file(path), self.show_report)

    def show_report(self, report):
        self.report = report
        self.last_sanitize = None

        verdict_map = {
            "CLEAN": ("CLEAN", "#6CF0C2"),
            "LOW": ("LOW RISK", "#93C5FD"),
            "MEDIUM": ("MEDIUM", "#FCD34D"),
            "HIGH": ("HIGH RISK", "#FB923C"),
            "CRITICAL": ("CRITICAL", "#F87171"),
        }
        headline, color = verdict_map.get(report.level, (report.level, "#FFFFFF"))
        self.hero_readout.setText(headline)
        self.hero_readout.setStyleSheet(f"color: {color};")

        tag_count = len(report.entries)
        self.tags_pill.setText(f"{tag_count} TAG{'S' if tag_count != 1 else ''} FOUND")
        self.tags_pill.setStyleSheet(
            f"color: {color}; border-color: {color}; background: rgba(15, 23, 42, 185);"
        )
        self.summary.setText(f"{report.summary} (Score: {report.score} / 100)")

        self.results.setRowCount(tag_count)
        for row, entry in enumerate(report.entries):
            table_row(self.results, row, (entry.field, entry.category, entry.value, entry.risk))

        # Risk breakdown text
        lines = [
            f"File: {report.source.name} ({report.file_type}, {report.size_bytes:,} bytes)",
            f"Privacy Risk Score: {report.score} / 100 ({report.level})",
            f"GPS Location Embedded: {'YES — HIGH EXPOSURE' if report.has_gps else 'No'}",
            "",
            "Category Breakdown:",
        ]
        if report.category_counts:
            for cat, count in sorted(report.category_counts.items()):
                lines.append(f"  - {cat}: {count} tag{'s' if count != 1 else ''}")
            lines.append("")
            lines.append("Top Weighted Leaks:")
            for entry in report.entries[:8]:
                lines.append(f"  [{entry.risk:<8}] +{entry.weight:<2}  {entry.field}: {entry.value}")
        else:
            lines.append("  No sensitive metadata fields detected.")
        self.breakdown_view.setPlainText("\n".join(lines))

        # Clean export preview text
        proposed = metadata_sanitizer.default_clean_path(report.source)
        export_lines = [
            f"Source File:  {report.source}",
            f"Default Copy: {proposed.name}  (original is preserved untouched)",
            f"Tags Queued:  {tag_count} field{'s' if tag_count != 1 else ''} will be stripped",
            "",
            "Click 'Strip & Save' to export a clean, orientation-preserved copy.",
        ]
        self.export_view.setPlainText("\n".join(export_lines))

        # Populate bottom 3 capsules with top leaks
        rows = []
        for idx in range(3):
            if idx < tag_count:
                entry = report.entries[idx]
                badge = entry.category.upper()[:9]
                is_alert = entry.risk in ("HIGH", "CRITICAL")
                rows.append((badge, f"{entry.field} ({entry.risk})", entry.value, is_alert))
            elif tag_count == 0 and idx == 0:
                rows.append(("CLEAN", "No sensitive metadata", "This file contains no detectable EXIF, GPS, or author tags.", False))
            else:
                rows.append(("SAFE", "No additional leak", "Inspect Risk Breakdown tab for full audit.", False))
        self.set_capsule_defaults(rows)
        self.refresh_actions()

    def strip_and_save(self):
        if self.path is None or self.report is None:
            self.show_status("Load a file or click Load demo before stripping metadata.", error=True)
            return
        proposed = metadata_sanitizer.default_clean_path(self.path)
        ext = self.path.suffix.lower()
        name, _ = QFileDialog.getSaveFileName(
            self,
            "Save sanitized copy",
            str(proposed),
            f"Same format (*{ext});;All files (*)",
        )
        if not name:
            return
        destination = Path(name)
        if not destination.suffix:
            destination = destination.with_suffix(ext)
        source = self.path
        self.start_job(
            "Stripping metadata and saving clean copy…",
            lambda: metadata_sanitizer.strip_metadata(source, destination),
            self._on_sanitize_done,
        )

    def _on_sanitize_done(self, san_report):
        self.last_sanitize = san_report
        saved_label = (
            f"{san_report.bytes_saved:,} bytes saved"
            if san_report.bytes_saved >= 0
            else f"{abs(san_report.bytes_saved):,} bytes delta"
        )
        self.show_status(
            f"Saved {san_report.destination.name} — {san_report.tags_removed} tag"
            f"{'s' if san_report.tags_removed != 1 else ''} removed ({saved_label})."
        )
        export_lines = [
            "CLEAN EXPORT COMPLETED",
            f"Saved File:    {san_report.destination}",
            f"Original File: {san_report.source} (unchanged)",
            f"Tags Removed:  {san_report.tags_removed}  (Before: {san_report.tags_before} -> After: {san_report.tags_after})",
            f"File Size:     {san_report.bytes_before:,} B -> {san_report.bytes_after:,} B ({saved_label})",
        ]
        self.export_view.setPlainText("\n".join(export_lines))
        self.refresh_actions()

    def refresh_actions(self):
        ready = self.task is None and self.report is not None
        self.strip_btn.setEnabled(ready)
        self.strip_circle.setEnabled(ready)


class ClipboardGuardPage(Page):
    TITLES = ("Safe Paste", "Masked Copy", "History (Session)")
    MODES = ("paste", "masked", "history")
    DEFAULT_CAPSULES = (
        ("SECRETS", "API keys, tokens & passwords", "Flags cloud keys, JWTs, private keys & DB URLs", False),
        ("PII", "Emails, cards & personal IDs", "Detects emails, Luhn-valid cards, PAN & Aadhaar", False),
        ("HIJACK", "Wallet swap & shell injection", "Catches crypto-clippers & curl | bash commands", False),
    )

    def __init__(self, pool):
        super().__init__(5, "06 · PASTE GUARD", pool)
        self.previous_text = None
        self.last_report = None
        self.session_history = []  # Strictly in-memory; never written to disk
        self._demo_index = 0
        self._watching = False
        self._ignore_clipboard_signal = False

        # Mode pill tabs in card header right
        self.mode_group = QButtonGroup(self)
        self.mode_group.setExclusive(True)
        for index, title in enumerate(self.TITLES):
            toggle = QPushButton(title)
            toggle.setCheckable(True)
            toggle.setObjectName("Mode")
            toggle.setCursor(Qt.CursorShape.PointingHandCursor)
            self.mode_group.addButton(toggle, index)
            self.card_header_right.addWidget(toggle)
            self.job_controls.append(toggle)
        self.mode_group.idClicked.connect(self.select_mode)
        self.mode_group.button(0).setChecked(True)

        # Raised folder-tab cutout sub-panel
        self.folder = FolderSubPanel("Clipboard Buffer")
        self.watch_toggle = QPushButton("Watch Clipboard")
        self.watch_toggle.setCheckable(True)
        self.watch_toggle.setObjectName("Mode")
        self.watch_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.watch_toggle.toggled.connect(self.toggle_watch)
        self.demo = button("Load demo", self.load_demo)
        self.folder.tab_extras.addWidget(self.watch_toggle)
        self.folder.tab_extras.addWidget(self.demo)

        self.views = QStackedWidget()

        # Pane 0: Safe Paste (Read Clipboard + staged text editor)
        paste_pane = QWidget()
        paste_col = QVBoxLayout(paste_pane)
        paste_col.setContentsMargins(0, 0, 0, 0)
        paste_col.setSpacing(6)

        paste_bar = QHBoxLayout()
        paste_bar.setSpacing(8)
        self.read_cb_btn = button("Read Clipboard", self.read_clipboard)
        self.watch_note = label("Watch: OFF (opt-in Qt signal)", "MonoNote")
        paste_bar.addWidget(self.read_cb_btn)
        paste_bar.addWidget(self.watch_note)
        paste_bar.addStretch(1)
        paste_col.addLayout(paste_bar)

        self.clipboard_input = QPlainTextEdit()
        self.clipboard_input.setPlaceholderText(
            "Click 'Read Clipboard' or paste text here to inspect before pasting into chat, AI tools, or a terminal…"
        )
        self.clipboard_input.setAccessibleName("Clipboard text to inspect")
        paste_col.addWidget(self.clipboard_input, 1)
        self.views.addWidget(paste_pane)

        # Pane 1: Masked Copy
        masked_pane = QWidget()
        masked_col = QVBoxLayout(masked_pane)
        masked_col.setContentsMargins(0, 0, 0, 0)
        masked_col.setSpacing(6)

        self.masked_view = QPlainTextEdit()
        self.masked_view.setReadOnly(True)
        self.masked_view.setAccessibleName("Masked safe clipboard output")
        self.masked_view.setPlaceholderText(
            "Run 'Inspect Now' to generate a redacted safe version with secrets, PII, and hidden chars masked…"
        )
        masked_col.addWidget(self.masked_view, 1)

        mask_actions = QHBoxLayout()
        mask_actions.setSpacing(8)
        self.copy_masked_btn = button("Copy Masked", self.copy_masked)
        mask_actions.addWidget(self.copy_masked_btn)
        mask_actions.addStretch(1)
        masked_col.addLayout(mask_actions)
        self.views.addWidget(masked_pane)

        # Pane 2: Session History (in-memory only)
        history_pane = QWidget()
        history_col = QVBoxLayout(history_pane)
        history_col.setContentsMargins(0, 0, 0, 0)
        history_col.setSpacing(6)

        self.history_table = table(("Time", "Content Type", "Risk Score", "Findings"), 1)
        for col, width in ((0, 84), (2, 92), (3, 76)):
            self.history_table.setColumnWidth(col, width)
        self.history_table.setAccessibleName("Session-only clipboard inspection history")
        history_col.addWidget(self.history_table, 1)
        self.views.addWidget(history_pane)

        self.folder.body.addWidget(self.views, 1)
        self.card_layout.addWidget(self.folder, 1)

        self.set_capsule_defaults(self.DEFAULT_CAPSULES)

        # Hero left frosted pane
        self.hero_left.addWidget(label("PASTE SAFETY", "HeroEyebrow"))
        self.hero_readout = label("READY", "HeroReadout", wrap=True)
        self.hero_left.addWidget(self.hero_readout)

        self.score_pill = label("Score: 0 / 100", "VerdictPill")
        self.score_pill.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self.hero_left.addWidget(self.score_pill)

        self.summary = label(
            "Stage or read your clipboard to catch leaked API keys, PII, wallet swaps, and unsafe shell commands.",
            "HeroMeta", wrap=True,
        )
        self.hero_left.addWidget(self.summary)

        self.hero_left.addStretch(1)
        self.hero_left.addWidget(
            label("Session-only history. Opt-in Qt signal watch (zero polling).", "FinePrint", wrap=True)
        )

        # Bottom-right primary action cluster
        cluster, self.inspect_btn, self.inspect_circle = make_primary_cluster("Inspect Now", self.inspect_now)
        self.hero_footer.addLayout(cluster, 1)

        self.job_controls.extend((
            self.demo, self.read_cb_btn, self.inspect_btn, self.inspect_circle,
            self.clipboard_input, self.copy_masked_btn,
        ))
        self.refresh_actions()

    def select_mode(self, index):
        self.views.setCurrentIndex(index)
        tab_names = ("Clipboard Buffer", "Masked Safe Copy", "Session History (RAM only)")
        self.folder.set_tab_text(tab_names[index])

    def toggle_watch(self, enabled: bool):
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        if enabled and not self._watching:
            clipboard.dataChanged.connect(self._on_clipboard_changed)
            self._watching = True
            self.watch_note.setText("Watch: ON (listening via Qt signal)")
            self.show_status("Opt-in clipboard watch active (event-driven, zero polling).")
        elif not enabled and self._watching:
            try:
                clipboard.dataChanged.disconnect(self._on_clipboard_changed)
            except (TypeError, RuntimeError):
                pass
            self._watching = False
            self.watch_note.setText("Watch: OFF (opt-in Qt signal)")
            self.show_status("Clipboard watch paused.")

    def _on_clipboard_changed(self):
        if self._ignore_clipboard_signal:
            self._ignore_clipboard_signal = False
            return
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        text = clipboard.text()
        if not text or not text.strip():
            return
        self.clipboard_input.setPlainText(text)
        self.inspect_now()

    def read_clipboard(self):
        clipboard = QApplication.clipboard()
        if clipboard is None:
            self.show_status("Clipboard is unavailable on this session.", error=True)
            return
        text = clipboard.text()
        if not text or not text.strip():
            self.show_status("Clipboard currently has no text.", error=True)
            return
        self.mode_group.button(0).setChecked(True)
        self.select_mode(0)
        self.clipboard_input.setPlainText(text)
        self.inspect_now()

    def load_demo(self):
        demos = list(clipboard_guard.get_demo_clipboards().items())
        name, spec = demos[self._demo_index % len(demos)]
        self._demo_index += 1
        self.previous_text = spec["previous"]
        self.mode_group.button(0).setChecked(True)
        self.select_mode(0)
        self.clipboard_input.setPlainText(spec["current"] or "")
        self.folder.set_tab_text(f"Demo — {name}")
        self.show_status(f"Loaded demo: {name}. Click 'Inspect Now' to evaluate.")

    def inspect_now(self):
        raw_text = self.clipboard_input.toPlainText()
        if not raw_text or not raw_text.strip():
            self.show_status("Clipboard is empty. Click Read Clipboard, Load demo, or paste text.", error=True)
            return
        prev = self.previous_text
        self.start_job(
            "Inspecting clipboard text locally…",
            lambda: (raw_text, clipboard_guard.inspect_clipboard(raw_text, previous_text=prev)),
            self.show_report,
        )

    def show_report(self, payload):
        raw_text, report = payload
        self.last_report = report
        self.previous_text = raw_text

        verdict_map = {
            "SAFE": ("SAFE", "#6CF0C2"),
            "CAUTION": ("CAUTION", "#FCD34D"),
            "HIGH RISK": ("HIGH RISK", "#FB923C"),
            "CRITICAL": ("CRITICAL", "#F87171"),
        }
        headline, color = verdict_map.get(report.level, (report.level, "#FFFFFF"))
        self.hero_readout.setText(headline)
        self.hero_readout.setStyleSheet(f"color: {color};")
        self.score_pill.setText(f"Score: {report.score} / 100")
        self.score_pill.setStyleSheet(
            f"color: {color}; border-color: {color}; background: rgba(11, 17, 32, 185);"
        )
        self.summary.setText(report.summary)
        self.masked_view.setPlainText(report.masked_text)

        # Record in session-only RAM history (newest first, capped at 50 rows)
        stamp = datetime.now().strftime("%H:%M:%S")
        self.session_history.insert(0, (stamp, report.content_type, f"{report.score} / 100", str(len(report.findings))))
        del self.session_history[50:]
        self.history_table.setRowCount(len(self.session_history))
        for row_idx, entry in enumerate(self.session_history):
            table_row(self.history_table, row_idx, entry)

        # Populate bottom 3 capsules with top active risks
        rows = []
        for idx in range(3):
            if idx < len(report.findings):
                finding = report.findings[idx]
                is_alert = finding.severity in ("HIGH", "CRITICAL")
                rows.append((finding.category, finding.title, finding.detail, is_alert))
            elif not report.findings and idx == 0:
                rows.append(("SAFE", "No paste hazards found", "Safe to paste — no secrets, PII, or shell risks.", False))
            else:
                rows.append(("GUARD", "No additional risk", "Switch to Masked Copy or History to review.", False))
        self.set_capsule_defaults(rows)
        self.refresh_actions()

    def copy_masked(self):
        text = self.masked_view.toPlainText()
        if not text:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            self._ignore_clipboard_signal = True
            clipboard.setText(text)
        self.show_status("Copied masked safe text to clipboard.")

    def refresh_actions(self):
        has_masked = self.task is None and bool(self.masked_view.toPlainText())
        self.copy_masked_btn.setEnabled(has_masked)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CyberPro")
        self.setWindowIcon(icon("shield", 32))
        self.setMinimumSize(1060, 620)
        self.resize(1280, 720)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)

        self.shell = GlassShell()
        self.setCentralWidget(self.shell)
        layout = QHBoxLayout(self.shell)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(12)

        # Vertical translucent glass left sidebar (~264px).
        sidebar_frame = QFrame()
        sidebar_frame.setObjectName("Sidebar")
        sidebar_frame.setFixedWidth(264)
        sidebar = QVBoxLayout(sidebar_frame)
        sidebar.setContentsMargins(14, 16, 14, 14)
        sidebar.setSpacing(6)

        # Top: CyberPro shield icon + bold wordmark.
        brand = QHBoxLayout()
        brand.setContentsMargins(4, 0, 0, 0)
        brand.setSpacing(10)
        emblem = label()
        emblem.setPixmap(icon("shield", 24).pixmap(24, 24))
        brand.addWidget(emblem)
        brand.addWidget(label("CyberPro", "Brand"))
        brand.addStretch(1)
        sidebar.addLayout(brand)
        sidebar.addSpacing(10)

        divider_top = QFrame()
        divider_top.setObjectName("SidebarDivider")
        divider_top.setFixedHeight(1)
        sidebar.addWidget(divider_top)
        sidebar.addSpacing(6)

        # Middle: vertical stack of 6 module buttons.
        self.pages = QStackedWidget()
        self.navigation = QButtonGroup(self)
        self.navigation.setExclusive(True)
        pages = (
            ("01 Phishing Detector", "Phishing Detector", "mail", PhishingPage(self.pool)),
            ("02 Document Privacy", "Document Privacy Checker", "file", PrivacyPage(self.pool)),
            ("03 Source Code Scanner", "Source Code Scanner", "code", ScannerPage(self.pool)),
            ("04 AI Guardrail", "Prompt-Injection & AI Guardrail Firewall", "firewall", PromptFirewallPage(self.pool)),
            ("05 Metadata Lab", "Image & File Metadata Sanitizer", "metadata", MetadataSanitizerPage(self.pool)),
            ("06 Paste Guard", "Offline Clipboard & Paste Guard", "clipboard", ClipboardGuardPage(self.pool)),
        )
        for index, (tab_title, accessible, symbol, page) in enumerate(pages):
            nav = QPushButton(tab_title)
            nav.setAccessibleName(accessible)
            nav.setObjectName("Nav")
            nav.setIcon(icon(symbol, 20, "#FFFFFF"))
            nav.setIconSize(QSize(20, 20))
            nav.setCheckable(True)
            nav.setMinimumHeight(48)
            nav.setCursor(Qt.CursorShape.PointingHandCursor)
            sidebar.addWidget(nav)
            self.navigation.addButton(nav, index)
            self.pages.addWidget(page)
            shortcut = QShortcut(QKeySequence(f"Ctrl+{index + 1}"), self)
            shortcut.activated.connect(nav.click)

        sidebar.addSpacing(8)
        divider_mid = QFrame()
        divider_mid.setObjectName("SidebarDivider")
        divider_mid.setFixedHeight(1)
        sidebar.addWidget(divider_mid)
        sidebar.addSpacing(8)

        engine_block = QVBoxLayout()
        engine_block.setContentsMargins(6, 0, 6, 0)
        engine_block.setSpacing(5)
        engine_block.addWidget(label("LOCAL ENGINE", "SideSection"))
        for row_text in ("Engine: Offline", "OCR: Tesseract 5", "Firewall: Local", "Network: Disabled"):
            engine_block.addWidget(label(row_text, "SideMeta"))
        sidebar.addLayout(engine_block)

        sidebar.addStretch(1)

        # Bottom: OFFLINE READY pill badge + privacy caption.
        offline_badge = QFrame()
        offline_badge.setObjectName("OfflineBadge")
        offline_layout = QHBoxLayout(offline_badge)
        offline_layout.setContentsMargins(12, 6, 12, 6)
        offline_layout.setSpacing(7)
        offline_layout.addWidget(GreenDot())
        offline_layout.addWidget(label("OFFLINE READY", "OfflineText"))
        offline_layout.addStretch(1)
        sidebar.addWidget(offline_badge)
        sidebar.addSpacing(2)
        side_note = label("Files stay on this device.", "SideNote", wrap=True)
        side_note.setContentsMargins(4, 0, 0, 0)
        sidebar.addWidget(side_note)

        layout.addWidget(sidebar_frame)
        layout.addWidget(self.pages, 1)

        self.navigation.button(0).setChecked(True)
        self.navigation.idClicked.connect(self._switch_page)

    def _switch_page(self, index: int):
        self.pages.setCurrentIndex(index)
        self.shell.set_module(index)

    def closeEvent(self, event):
        active = [page for page in (self.pages.widget(i) for i in range(self.pages.count())) if page.task]
        if active:
            page = active[0]
            index = self.pages.indexOf(page)
            self._switch_page(index)
            self.navigation.button(index).setChecked(True)
            page.show_status("Waiting for the current action to finish. You can close CyberPro when it completes.")
            event.ignore()
        else:
            for i in range(self.pages.count()):
                page = self.pages.widget(i)
                if isinstance(page, ClipboardGuardPage) and page._watching:
                    page.toggle_watch(False)
            super().closeEvent(event)


def create_application():
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("CyberPro")
    app.setStyle("Fusion")
    app.setFont(QFont(SANS_FONT, 10))
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, "#F4F5F7"),
        (QPalette.ColorRole.WindowText, "#14161A"),
        (QPalette.ColorRole.Base, "#FFFFFF"),
        (QPalette.ColorRole.AlternateBase, "#F6F7F9"),
        (QPalette.ColorRole.Text, "#14161A"),
        (QPalette.ColorRole.Button, "#FFFFFF"),
        (QPalette.ColorRole.ButtonText, "#14161A"),
        (QPalette.ColorRole.Highlight, "#161618"),
        (QPalette.ColorRole.HighlightedText, "#FFFFFF"),
        (QPalette.ColorRole.PlaceholderText, "#6B7280"),
    ):
        palette.setColor(role, QColor(color))
    app.setPalette(palette)
    app.setStyleSheet(STYLE)
    return app
