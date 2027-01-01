"""Hybrid Liquid Glass theme, mesh gradients, vector backdrops, and icons."""

import math
import sys

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QColor, QConicalGradient, QFont, QIcon, QLinearGradient,
    QPainter, QPainterPath, QPen, QPixmap, QRadialGradient,
)


SANS_FONT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
DISPLAY_FONT = "Bahnschrift" if sys.platform == "win32" else SANS_FONT
MONO_FONT = "Cascadia Mono" if sys.platform == "win32" else "DejaVu Sans Mono"

# Per-module mesh gradient stops and translucent glass tint tokens.
MODULE_THEMES = {
    0: {
        "name": "Phishing Detector",
        "stops": ("#1F0B10", "#7A1F2B", "#D95338", "#F2A65A"),
        "accent": "#FF7A59",
        "left_frosted": QColor(28, 12, 16, 128),
        "left_sheen": QColor(255, 255, 255, 38),
        "right_tint": QColor(122, 31, 43, 62),
    },
    1: {
        "name": "Document Privacy",
        "stops": ("#EFE3C8", "#D9CBA3", "#3B8ED0", "#0C4FA8"),
        "accent": "#6CB8FF",
        "left_frosted": QColor(12, 34, 68, 126),
        "left_sheen": QColor(255, 255, 255, 36),
        "right_tint": QColor(12, 79, 168, 48),
    },
    2: {
        "name": "Source Code Scanner",
        "stops": ("#0B1416", "#0F2E35", "#0D7A7E", "#16C79A", "#00D4FF"),
        "accent": "#16C79A",
        "left_frosted": QColor(9, 26, 30, 128),
        "left_sheen": QColor(255, 255, 255, 38),
        "right_tint": QColor(15, 46, 53, 58),
    },
    3: {
        "name": "AI Guardrail",
        "stops": ("#0F0A1F", "#2E1065", "#A21CAF", "#6366F1"),
        "accent": "#C084FC",
        "left_frosted": QColor(18, 10, 38, 134),
        "left_sheen": QColor(255, 255, 255, 38),
        "right_tint": QColor(46, 16, 101, 58),
    },
    4: {
        "name": "Metadata Sanitizer",
        "stops": ("#0F172A", "#1E293B", "#9A3412", "#D97706"),
        "accent": "#F59E0B",
        "left_frosted": QColor(15, 23, 42, 138),
        "left_sheen": QColor(255, 255, 255, 36),
        "right_tint": QColor(154, 52, 18, 54),
    },
    5: {
        "name": "Paste Guard",
        "stops": ("#0B1120", "#1E1B4B", "#0F766E", "#06B6D4"),
        "accent": "#22D3EE",
        "left_frosted": QColor(11, 17, 32, 138),
        "left_sheen": QColor(255, 255, 255, 36),
        "right_tint": QColor(15, 118, 110, 52),
    },
}


STYLE = f"""
/* ── Global base ─────────────────────────────────────────────── */
QWidget, QToolTip {{
    color: #F4F7FA;
    font-family: "{SANS_FONT}", "Segoe UI", sans-serif;
    font-size: 14px;
}}
QLabel {{
    background: transparent;
}}

/* ── Vertical Frosted-Glass Left Sidebar ─────────────────────── */
QFrame#Sidebar {{
    background: rgba(255, 255, 255, 48);
    border: 1px solid rgba(255, 255, 255, 110);
    border-radius: 26px;
}}
QFrame#SidebarDivider {{
    background: rgba(255, 255, 255, 76);
    border: none;
    max-height: 1px;
}}
QLabel#Brand {{
    color: #FFFFFF;
    font-family: "{DISPLAY_FONT}", "{SANS_FONT}", sans-serif;
    font-size: 21px;
    font-weight: 700;
    letter-spacing: 0.3px;
}}
QLabel#SideNote {{
    color: rgba(244, 247, 250, 210);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 11.5px;
}}
QLabel#SideSection {{
    color: rgba(255, 255, 255, 180);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 1px;
}}
QLabel#SideMeta {{
    color: rgba(255, 255, 255, 200);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
}}
QPushButton#Nav {{
    background: transparent;
    color: rgba(255, 255, 255, 238);
    border: 1px solid transparent;
    border-radius: 14px;
    padding: 12px 16px;
    text-align: left;
    font-family: "{SANS_FONT}", sans-serif;
    font-size: 15px;
    font-weight: 600;
    min-height: 24px;
}}
QPushButton#Nav:hover {{
    background: rgba(255, 255, 255, 44);
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 72);
    border-radius: 14px;
}}
QPushButton#Nav:checked {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 86);
    border-radius: 14px;
    font-weight: 700;
}}
QPushButton#Nav:focus {{
    border: 1px solid rgba(255, 255, 255, 165);
    border-radius: 14px;
}}
QFrame#OfflineBadge {{
    background: rgba(22, 22, 24, 202);
    border: 1px solid rgba(255, 255, 255, 92);
    border-radius: 16px;
}}
QLabel#OfflineText {{
    color: #F4F7FA;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 12.5px;
    font-weight: 700;
    letter-spacing: 0.7px;
}}

/* ── Glass Squircle & Folder Tab Sub-panel ───────────────────── */
QFrame#GlassCard {{
    background: rgba(255, 255, 255, 48);
    border: 1px solid rgba(255, 255, 255, 110);
    border-radius: 26px;
}}
QFrame#FolderTab {{
    background: rgba(255, 255, 255, 222);
    border: 1px solid rgba(255, 255, 255, 185);
    border-bottom: none;
    border-top-left-radius: 13px;
    border-top-right-radius: 13px;
}}
QLabel#FolderTabText {{
    color: #161618;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 14px;
    font-weight: 700;
    letter-spacing: 0.2px;
}}
QFrame#FolderBody {{
    background: rgba(255, 255, 255, 222);
    border: 1px solid rgba(255, 255, 255, 185);
    border-top-right-radius: 14px;
    border-bottom-left-radius: 16px;
    border-bottom-right-radius: 16px;
}}

/* ── Bottom Capsule Rows ─────────────────────────────────────── */
QFrame#CapsuleRow {{
    background: rgba(255, 255, 255, 46);
    border: 1px solid rgba(255, 255, 255, 110);
    border-radius: 20px;
}}
QLabel#CapsuleBadge {{
    background: rgba(22, 22, 24, 128);
    color: #F8FAFC;
    border: 1px solid rgba(255, 255, 255, 115);
    border-radius: 11px;
    padding: 4px 11px;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.4px;
}}
QLabel#CapsuleBadgeAlert {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 155);
    border-radius: 11px;
    padding: 4px 11px;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.4px;
}}
QLabel#CapsuleTitle {{
    color: #FFFFFF;
    font-size: 15px;
    font-weight: 700;
}}
QLabel#CapsuleDetail {{
    color: rgba(244, 247, 250, 224);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
}}

/* ── Typography ──────────────────────────────────────────────── */
QLabel#CardEyebrow {{
    color: rgba(255, 255, 255, 245);
    font-family: "{DISPLAY_FONT}", "{SANS_FONT}", sans-serif;
    font-size: 19px;
    font-weight: 700;
    letter-spacing: 0.8px;
}}
QLabel#HeroEyebrow {{
    color: rgba(244, 247, 250, 222);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 1px;
}}
QLabel#HeroReadout {{
    color: #FFFFFF;
    font-family: "{DISPLAY_FONT}", "{SANS_FONT}", sans-serif;
    font-size: 46px;
    font-weight: 800;
    letter-spacing: -0.5px;
}}
QLabel#VerdictPill {{
    color: #FFFFFF;
    background: rgba(22, 22, 24, 140);
    border: 1px solid rgba(255, 255, 255, 145);
    border-radius: 12px;
    padding: 4px 12px;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
    font-weight: 700;
}}
QLabel#HeroMeta {{
    color: rgba(244, 247, 250, 234);
    font-size: 14px;
    font-weight: 500;
}}
QLabel#HeroNote {{
    color: rgba(244, 247, 250, 225);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13.5px;
}}
QLabel#MonoNote {{
    color: #2B303A;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13.5px;
}}
QLabel#Muted {{
    color: #363C47;
    font-size: 13.5px;
}}
QLabel#FinePrint {{
    color: rgba(244, 247, 250, 205);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
}}
QLabel#Status {{
    color: #E8FFF6;
    background: rgba(13, 84, 66, 186);
    border: 1px solid rgba(114, 240, 196, 155);
    border-radius: 11px;
    padding: 6px 12px;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13px;
    font-weight: 600;
}}
QLabel#Status[error="true"] {{
    color: #FFE9E7;
    background: rgba(132, 24, 34, 192);
    border-color: rgba(255, 162, 152, 165);
}}

/* ── Buttons ─────────────────────────────────────────────────── */
QPushButton {{
    background: rgba(255, 255, 255, 222);
    color: #161618;
    border: 1px solid rgba(255, 255, 255, 185);
    border-radius: 21px;
    padding: 0px 20px;
    font-size: 14.5px;
    font-weight: 700;
    min-height: 40px;
}}
QPushButton:hover {{
    background: #FFFFFF;
    border-color: #161618;
}}
QPushButton:pressed {{
    background: rgba(22, 22, 24, 26);
}}
QPushButton:disabled {{
    background: rgba(255, 255, 255, 96);
    color: rgba(22, 22, 24, 108);
    border-color: rgba(255, 255, 255, 70);
}}
QPushButton#Mode {{
    background: rgba(22, 22, 24, 76);
    color: rgba(255, 255, 255, 236);
    border: 1px solid rgba(255, 255, 255, 68);
    border-radius: 21px;
    padding: 0px 20px;
    min-height: 40px;
    font-size: 14.5px;
    font-weight: 700;
}}
QPushButton#Mode:hover {{
    background: rgba(255, 255, 255, 76);
    color: #FFFFFF;
}}
QPushButton#Mode:checked {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 125);
    font-weight: 700;
}}
QPushButton#Primary {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 95);
    border-radius: 23px;
    padding: 0px 24px;
    font-size: 15px;
    font-weight: 700;
    min-height: 44px;
}}
QPushButton#Primary:hover {{
    background: #2A2B30;
    border-color: rgba(255, 255, 255, 145);
}}
QPushButton#Primary:pressed {{
    background: #0D0D0F;
}}
QPushButton#Primary:disabled {{
    background: rgba(22, 22, 24, 125);
    color: rgba(255, 255, 255, 155);
    border-color: rgba(255, 255, 255, 55);
}}
QPushButton#PrimaryCircle {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 95);
    border-radius: 23px;
    font-size: 22px;
    font-weight: 600;
    padding: 0px 0px 2px 0px;
}}
QPushButton#PrimaryCircle:hover {{
    background: #2A2B30;
    border-color: rgba(255, 255, 255, 145);
}}
QPushButton#PrimaryCircle:disabled {{
    background: rgba(22, 22, 24, 125);
    color: rgba(255, 255, 255, 155);
    border-color: rgba(255, 255, 255, 55);
}}

/* ── Inputs, Tables & Scrollbars ─────────────────────────────── */
QPlainTextEdit, QLineEdit {{
    background: rgba(250, 251, 253, 236);
    color: #14161A;
    border: 1px solid rgba(22, 22, 24, 34);
    border-radius: 10px;
    padding: 6px 10px;
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13.5px;
    selection-background-color: #161618;
    selection-color: #FFFFFF;
}}
QPlainTextEdit:focus, QLineEdit:focus {{
    border-color: #161618;
    background: #FFFFFF;
}}
QPlainTextEdit#ExtractedBox {{
    background: rgba(16, 18, 24, 162);
    color: #F4F7FA;
    border: 1px solid rgba(255, 255, 255, 95);
    border-radius: 12px;
    font-size: 12.5px;
    padding: 6px 9px;
}}
QTableWidget {{
    background: rgba(255, 255, 255, 206);
    color: #14161A;
    border: none;
    border-radius: 10px;
    gridline-color: rgba(22, 22, 24, 22);
    alternate-background-color: rgba(22, 22, 24, 10);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13.5px;
    selection-background-color: #161618;
    selection-color: #FFFFFF;
}}
QTableWidget::item {{
    padding: 4px 6px;
}}
QTableWidget::indicator {{
    width: 16px;
    height: 16px;
    border: 1.5px solid #161618;
    border-radius: 4px;
    background: #FFFFFF;
}}
QTableWidget::indicator:checked {{
    background: #161618;
    border-color: #161618;
}}
QHeaderView::section {{
    background: rgba(22, 22, 24, 20);
    color: #1E222A;
    padding: 6px 6px;
    border: 0;
    border-bottom: 1px solid rgba(22, 22, 24, 34);
    font-family: "{MONO_FONT}", "Consolas", monospace;
    font-size: 13.5px;
    font-weight: 700;
}}
QTableCornerButton::section {{
    background: rgba(22, 22, 24, 20);
    border: 0;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 2px;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 8px;
    margin: 2px;
}}
QScrollBar::handle {{
    background: rgba(22, 22, 24, 72);
    min-width: 24px;
    min-height: 24px;
    border-radius: 4px;
}}
QScrollBar::handle:hover {{
    background: rgba(22, 22, 24, 120);
}}
QScrollBar::add-line, QScrollBar::sub-line,
QScrollBar::add-page, QScrollBar::sub-page {{
    width: 0; height: 0; background: transparent;
}}
QProgressBar {{
    border: none;
    background: rgba(255, 255, 255, 58);
    border-radius: 2px;
}}
QProgressBar::chunk {{
    background: #FFFFFF;
    border-radius: 2px;
}}
QFileDialog, QMessageBox, QMenu {{
    background: #F4F5F7;
    color: #14161A;
}}
QToolTip {{
    background: #161618;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 64);
    border-radius: 6px;
    padding: 4px 7px;
    font-size: 12.5px;
}}
"""


def icon(kind: str, size: int = 24, color: str | None = None) -> QIcon:
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 24, size / 24)
    stroke = QColor(color if color else ("#FFFFFF" if kind == "shield" else "#F4F7FA"))
    pen = QPen(stroke)
    pen.setWidthF(1.85)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    def path(points):
        curve = QPainterPath(QPointF(*points[0]))
        for point in points[1:]:
            curve.lineTo(*point)
        painter.drawPath(curve)

    if kind == "shield":
        shield = QPainterPath(QPointF(12, 2.2))
        shield.lineTo(21, 5.8)
        shield.lineTo(21, 12)
        shield.cubicTo(21, 16.5, 17.5, 20.2, 12, 22.2)
        shield.cubicTo(6.5, 20.2, 3, 16.5, 3, 12)
        shield.lineTo(3, 5.8)
        shield.closeSubpath()
        painter.setBrush(QColor("#161618") if not color else Qt.BrushStyle.NoBrush)
        painter.drawPath(shield)
        check_pen = QPen(QColor("#2CE69B") if not color else stroke)
        check_pen.setWidthF(2.1)
        check_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        check_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(check_pen)
        path([(8.2, 12.2), (11, 15.1), (16, 9.4)])
    elif kind == "mail":
        painter.drawRoundedRect(QRectF(3, 5, 18, 14), 2.5, 2.5)
        path([(4, 7), (12, 13), (20, 7)])
    elif kind == "file":
        path([(6, 3), (14, 3), (19, 8), (19, 21), (6, 21), (6, 3)])
        path([(14, 3), (14, 8), (19, 8)])
        path([(9, 12.5), (16, 12.5)])
        path([(9, 16.5), (14, 16.5)])
    elif kind == "firewall":
        shield = QPainterPath(QPointF(12, 2.6))
        shield.lineTo(19.8, 5.8)
        shield.lineTo(19.8, 11.8)
        shield.cubicTo(19.8, 16.0, 16.8, 19.6, 12, 21.6)
        shield.cubicTo(7.2, 19.6, 4.2, 16.0, 4.2, 11.8)
        shield.lineTo(4.2, 5.8)
        shield.closeSubpath()
        painter.drawPath(shield)
        # Neural spark inside the guardrail shield
        path([(12, 7.6), (13.4, 10.6), (16.2, 12), (13.4, 13.4), (12, 16.4), (10.6, 13.4), (7.8, 12), (10.6, 10.6), (12, 7.6)])
    elif kind == "metadata":
        # Camera aperture lens ring with clean strip slash
        painter.drawEllipse(QPointF(12, 12), 8.2, 8.2)
        painter.drawEllipse(QPointF(12, 12), 3.4, 3.4)
        path([(12, 3.8), (14.4, 9.2)])
        path([(19.6, 12), (14.6, 14.4)])
        path([(12, 20.2), (9.6, 14.8)])
        path([(4.4, 12), (9.4, 9.6)])
    elif kind == "clipboard":
        # Clipboard frame + top clip + horizontal scan/mask lines
        painter.drawRoundedRect(QRectF(5.2, 5.2, 13.6, 15.8), 2.4, 2.4)
        painter.drawRoundedRect(QRectF(8.8, 3.0, 6.4, 3.4), 1.4, 1.4)
        path([(8.4, 11.2), (15.6, 11.2)])
        path([(8.4, 14.8), (13.6, 14.8)])
        path([(8.4, 18.0), (15.6, 18.0)])
    else:
        path([(7.2, 7.2), (2.8, 12), (7.2, 16.8)])
        path([(16.8, 7.2), (21.2, 12), (16.8, 16.8)])
        path([(14, 5), (10, 19)])
    painter.end()
    return QIcon(pixmap)


def paint_mesh_backdrop(painter: QPainter, rect: QRectF, module_index: int) -> None:
    """Paint the full-bleed per-module mesh gradient backdrop."""
    w, h = rect.width(), rect.height()
    if w <= 0 or h <= 0:
        return
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    if module_index == 0:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#1F0B10"))
        base.setColorAt(0.45, QColor("#5B1622"))
        base.setColorAt(1.0, QColor("#7A1F2B"))
        painter.fillRect(rect, base)

        blobs = (
            (0.84, 0.24, 0.56, QColor(242, 166, 90, 225)),
            (0.68, 0.62, 0.62, QColor(217, 83, 56, 215)),
            (0.28, 0.78, 0.58, QColor(122, 31, 43, 220)),
            (0.12, 0.16, 0.48, QColor(31, 11, 16, 235)),
        )
    elif module_index == 1:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#EFE3C8"))
        base.setColorAt(0.48, QColor("#D9CBA3"))
        base.setColorAt(1.0, QColor("#0C4FA8"))
        painter.fillRect(rect, base)

        blobs = (
            (0.16, 0.18, 0.62, QColor(239, 227, 200, 235)),
            (0.32, 0.74, 0.56, QColor(217, 203, 163, 210)),
            (0.68, 0.30, 0.58, QColor(59, 142, 208, 225)),
            (0.88, 0.78, 0.64, QColor(12, 79, 168, 240)),
        )
    elif module_index == 2:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#0B1416"))
        base.setColorAt(0.50, QColor("#0F2E35"))
        base.setColorAt(1.0, QColor("#0D7A7E"))
        painter.fillRect(rect, base)

        blobs = (
            (0.84, 0.22, 0.54, QColor(0, 212, 255, 200)),
            (0.68, 0.66, 0.56, QColor(22, 199, 154, 205)),
            (0.36, 0.44, 0.58, QColor(13, 122, 126, 200)),
            (0.10, 0.16, 0.52, QColor(11, 20, 22, 240)),
        )
    elif module_index == 3:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#0F0A1F"))
        base.setColorAt(0.46, QColor("#2E1065"))
        base.setColorAt(1.0, QColor("#1E1B4B"))
        painter.fillRect(rect, base)

        blobs = (
            (0.84, 0.22, 0.56, QColor(162, 28, 175, 215)),
            (0.66, 0.72, 0.58, QColor(99, 102, 241, 215)),
            (0.34, 0.42, 0.56, QColor(46, 16, 101, 225)),
            (0.10, 0.16, 0.52, QColor(15, 10, 31, 240)),
        )
    elif module_index == 4:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#0F172A"))
        base.setColorAt(0.48, QColor("#1E293B"))
        base.setColorAt(1.0, QColor("#7C2D12"))
        painter.fillRect(rect, base)

        blobs = (
            (0.84, 0.22, 0.56, QColor(217, 119, 6, 215)),
            (0.68, 0.68, 0.58, QColor(154, 52, 18, 225)),
            (0.34, 0.46, 0.56, QColor(30, 41, 59, 230)),
            (0.10, 0.16, 0.52, QColor(15, 23, 42, 242)),
        )
    else:
        base = QLinearGradient(0, 0, w, h)
        base.setColorAt(0.0, QColor("#0B1120"))
        base.setColorAt(0.46, QColor("#1E1B4B"))
        base.setColorAt(1.0, QColor("#0F766E"))
        painter.fillRect(rect, base)

        blobs = (
            (0.84, 0.22, 0.56, QColor(6, 182, 212, 215)),
            (0.68, 0.68, 0.58, QColor(15, 118, 110, 220)),
            (0.34, 0.42, 0.56, QColor(30, 27, 75, 230)),
            (0.10, 0.16, 0.52, QColor(11, 17, 32, 242)),
        )

    radius_scale = max(w, h)
    for cx, cy, r, color in blobs:
        grad = QRadialGradient(QPointF(w * cx, h * cy), radius_scale * r)
        grad.setColorAt(0.0, color)
        fade = QColor(color)
        fade.setAlpha(0)
        grad.setColorAt(1.0, fade)
        painter.fillRect(rect, grad)

    sheen = QLinearGradient(0, 0, w, h)
    sheen.setColorAt(0.0, QColor(255, 255, 255, 18))
    sheen.setColorAt(0.5, QColor(255, 255, 255, 0))
    sheen.setColorAt(1.0, QColor(0, 0, 0, 32))
    painter.fillRect(rect, sheen)
    painter.restore()


def paint_hero_graphic(painter: QPainter, rect: QRectF, module_index: int) -> None:
    """Render the task-specific vector graphic behind the right pane seam."""
    w, h = rect.width(), rect.height()
    if w <= 0 or h <= 0:
        return
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    if module_index == 0:
        center = QPointF(w * 0.72, h * 0.44)
        max_r = min(w * 0.52, h * 0.44)

        sweep = QConicalGradient(center, 35)
        sweep.setColorAt(0.0, QColor(242, 166, 90, 125))
        sweep.setColorAt(0.18, QColor(217, 83, 56, 35))
        sweep.setColorAt(0.24, QColor(217, 83, 56, 0))
        sweep.setColorAt(1.0, QColor(217, 83, 56, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(sweep)
        painter.drawEllipse(center, max_r, max_r)

        for fraction, alpha in ((0.25, 130), (0.50, 115), (0.75, 95), (1.0, 130)):
            painter.setPen(QPen(QColor(255, 232, 210, alpha), 1.4))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            r = max_r * fraction
            painter.drawEllipse(center, r, r)

        cross_pen = QPen(QColor(255, 232, 210, 75), 1.0, Qt.PenStyle.DashLine)
        painter.setPen(cross_pen)
        painter.drawLine(QPointF(center.x() - max_r * 1.08, center.y()),
                         QPointF(center.x() + max_r * 1.08, center.y()))
        painter.drawLine(QPointF(center.x(), center.y() - max_r * 1.08),
                         QPointF(center.x(), center.y() + max_r * 1.08))

        needle_angle = math.radians(-35)
        end = QPointF(center.x() + math.cos(needle_angle) * max_r,
                      center.y() + math.sin(needle_angle) * max_r)
        painter.setPen(QPen(QColor(255, 240, 214, 215), 2.0))
        painter.drawLine(center, end)

        blips = (
            (-0.32, -0.42, 7.0, QColor("#FF5A4E")),
            (0.42, -0.18, 6.0, QColor("#F2A65A")),
            (0.18, 0.56, 5.5, QColor("#FF7A59")),
            (-0.56, 0.24, 5.0, QColor("#FFD08A")),
        )
        for dx, dy, br, bcolor in blips:
            pt = QPointF(center.x() + dx * max_r, center.y() + dy * max_r)
            glow = QColor(bcolor)
            glow.setAlpha(75)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(glow)
            painter.drawEllipse(pt, br * 2.1, br * 2.1)
            painter.setBrush(bcolor)
            painter.drawEllipse(pt, br, br)
            painter.setBrush(QColor("#FFFFFF"))
            painter.drawEllipse(pt, br * 0.36, br * 0.36)

    elif module_index == 1:
        doc_w = min(w * 0.44, 210)
        doc_h = min(h * 0.56, 290)
        doc_x = w * 0.54
        doc_y = h * 0.16

        painter.save()
        painter.translate(doc_x + doc_w * 0.5, doc_y + doc_h * 0.5)
        painter.rotate(-6)
        back_rect = QRectF(-doc_w * 0.5 - 12, -doc_h * 0.5 + 8, doc_w, doc_h)
        painter.setPen(QPen(QColor(255, 255, 255, 160), 1.2))
        painter.setBrush(QColor(255, 255, 255, 150))
        painter.drawRoundedRect(back_rect, 14, 14)
        painter.restore()

        front = QRectF(doc_x, doc_y, doc_w, doc_h)
        painter.setPen(QPen(QColor(255, 255, 255, 230), 1.5))
        painter.setBrush(QColor(255, 255, 255, 238))
        painter.drawRoundedRect(front, 16, 16)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#3B8ED0"))
        painter.drawRoundedRect(QRectF(doc_x + 20, doc_y + 24, doc_w * 0.46, 8), 4, 4)
        painter.setBrush(QColor(20, 22, 26, 40))
        painter.drawRoundedRect(QRectF(doc_x + 20, doc_y + 42, doc_w * 0.72, 6), 3, 3)

        rows = (
            (72, 0.78, True),
            (96, 0.56, False),
            (118, 0.80, True),
            (142, 0.68, False),
            (164, 0.62, True),
            (188, 0.74, False),
            (212, 0.50, True),
        )
        for dy, frac, redacted in rows:
            if dy + 16 > doc_h - 14:
                break
            painter.setBrush(QColor("#111214") if redacted else QColor(20, 22, 26, 46))
            bar_h = 13 if redacted else 6
            painter.drawRoundedRect(QRectF(doc_x + 20, doc_y + dy, (doc_w - 40) * frac, bar_h), 3, 3)

        badge_r = 34
        bc = QPointF(doc_x + doc_w - 22, doc_y + doc_h - 26)
        painter.setBrush(QColor(12, 79, 168, 70))
        painter.drawEllipse(bc, badge_r + 8, badge_r + 8)
        painter.setPen(QPen(QColor("#FFFFFF"), 2.0))
        painter.setBrush(QColor("#0C4FA8"))
        painter.drawEllipse(bc, badge_r, badge_r)

        painter.setPen(QPen(QColor("#FFFFFF"), 2.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        shackle = QRectF(bc.x() - 8, bc.y() - 14, 16, 16)
        painter.drawArc(shackle, 0 * 16, 180 * 16)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#FFFFFF"))
        painter.drawRoundedRect(QRectF(bc.x() - 11, bc.y() - 4, 22, 16), 4, 4)
        painter.setBrush(QColor("#0C4FA8"))
        painter.drawEllipse(QPointF(bc.x(), bc.y() + 4), 2.8, 2.8)

    elif module_index == 2:
        term_w = min(w * 0.50, 250)
        term_h = min(h * 0.54, 265)
        term_x = w * 0.49
        term_y = h * 0.19
        term = QRectF(term_x, term_y, term_w, term_h)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(0, 212, 255, 34))
        painter.drawRoundedRect(term.adjusted(-8, -8, 8, 8), 22, 22)

        painter.setPen(QPen(QColor(22, 199, 154, 195), 1.5))
        painter.setBrush(QColor(11, 20, 22, 218))
        painter.drawRoundedRect(term, 16, 16)

        painter.setPen(QPen(QColor(255, 255, 255, 36), 1.0))
        painter.drawLine(QPointF(term_x, term_y + 32), QPointF(term_x + term_w, term_y + 32))
        painter.setPen(Qt.PenStyle.NoPen)
        for i, dc in enumerate(("#FF5F56", "#F2A65A", "#16C79A")):
            painter.setBrush(QColor(dc))
            painter.drawEllipse(QPointF(term_x + 18 + i * 16, term_y + 16), 4.5, 4.5)

        code_rows = (
            (54, 0.58, QColor(0, 212, 255, 110)),
            (74, 0.78, QColor(242, 166, 90, 215)),
            (94, 0.44, QColor(255, 255, 255, 65)),
            (114, 0.72, QColor(242, 166, 90, 215)),
            (134, 0.64, QColor(22, 199, 154, 120)),
            (154, 0.80, QColor(242, 166, 90, 205)),
            (174, 0.52, QColor(255, 255, 255, 55)),
        )
        for dy, frac, color in code_rows:
            if dy + 12 > term_h - 14:
                break
            painter.setBrush(color)
            painter.drawRoundedRect(QRectF(term_x + 20, term_y + dy, (term_w - 40) * frac, 9), 3, 3)

        font = QFont(MONO_FONT, 30, QFont.Weight.Bold)
        painter.setFont(font)
        badge_rect = QRectF(term_x + term_w - 110, term_y + term_h - 54, 102, 48)
        painter.setPen(QPen(QColor(0, 212, 255, 200), 1.4))
        painter.setBrush(QColor(15, 46, 53, 232))
        painter.drawRoundedRect(badge_rect, 12, 12)
        painter.setPen(QColor("#16C79A"))
        painter.drawText(badge_rect, Qt.AlignmentFlag.AlignCenter, "</>")

    elif module_index == 3:
        # Layered AI Guardrail Neural Shield: hexagonal firewall barrier + intercepted prompt streams
        cx = w * 0.73
        cy = h * 0.43
        shield_r = min(w * 0.34, h * 0.27)

        # Subtle horizontal scan lines across the right pane
        scan_pen = QPen(QColor(192, 132, 252, 28), 1.0)
        painter.setPen(scan_pen)
        y_pos = h * 0.12
        while y_pos < h * 0.78:
            painter.drawLine(QPointF(w * 0.46, y_pos), QPointF(w * 0.96, y_pos))
            y_pos += 14.0

        # Incoming dashed prompt packet streams intercepted at the shield perimeter
        stream_specs = (
            (0.42, 0.24, -0.78, -0.45, QColor(244, 114, 182, 195)),
            (0.40, 0.43, -0.92, 0.0, QColor(192, 132, 252, 215)),
            (0.44, 0.62, -0.74, 0.48, QColor(129, 140, 248, 205)),
        )
        for sx, sy, ix, iy, scolor in stream_specs:
            start_pt = QPointF(w * sx, h * sy)
            hit_pt = QPointF(cx + ix * shield_r, cy + iy * shield_r)
            stream_pen = QPen(scolor, 1.8, Qt.PenStyle.DashLine)
            stream_pen.setDashPattern([5, 4])
            painter.setPen(stream_pen)
            painter.drawLine(start_pt, hit_pt)

            # Intercepted packet spark at impact point
            glow = QColor(scolor)
            glow.setAlpha(72)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(glow)
            painter.drawEllipse(hit_pt, 10.5, 10.5)
            painter.setBrush(scolor)
            painter.drawEllipse(hit_pt, 4.6, 4.6)
            painter.setBrush(QColor("#FFFFFF"))
            painter.drawEllipse(hit_pt, 1.8, 1.8)

        # Ambient ultraviolet radial aura behind the hexagonal shield
        aura = QRadialGradient(QPointF(cx, cy), shield_r * 1.45)
        aura.setColorAt(0.0, QColor(162, 28, 175, 110))
        aura.setColorAt(0.55, QColor(99, 102, 241, 64))
        aura.setColorAt(1.0, QColor(15, 10, 31, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(aura)
        painter.drawEllipse(QPointF(cx, cy), shield_r * 1.45, shield_r * 1.45)

        def hex_path(radius_scale: float) -> QPainterPath:
            r = shield_r * radius_scale
            hp = QPainterPath()
            for i in range(6):
                angle = math.radians(60 * i - 90)
                pt = QPointF(cx + math.cos(angle) * r, cy + math.sin(angle) * r * 1.08)
                if i == 0:
                    hp.moveTo(pt)
                else:
                    hp.lineTo(pt)
            hp.closeSubpath()
            return hp

        # Outer & middle layered hexagonal firewall rings
        painter.setPen(QPen(QColor(192, 132, 252, 95), 1.3, Qt.PenStyle.DashLine))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(hex_path(1.18))

        painter.setPen(QPen(QColor(232, 121, 249, 210), 2.0))
        painter.setBrush(QColor(22, 12, 46, 195))
        painter.drawPath(hex_path(0.92))

        painter.setPen(QPen(QColor(129, 140, 248, 195), 1.4))
        painter.setBrush(QColor(46, 16, 101, 145))
        painter.drawPath(hex_path(0.64))

        # Inner neural guardrail nodes & lattice lines
        nodes = (
            QPointF(cx, cy - shield_r * 0.34),
            QPointF(cx - shield_r * 0.30, cy + shield_r * 0.14),
            QPointF(cx + shield_r * 0.30, cy + shield_r * 0.14),
            QPointF(cx, cy),
        )
        painter.setPen(QPen(QColor(240, 171, 252, 175), 1.5))
        for a, b in ((0, 1), (1, 2), (2, 0), (0, 3), (1, 3), (2, 3)):
            painter.drawLine(nodes[a], nodes[b])
        for idx_n, pt in enumerate(nodes):
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#F0ABFC") if idx_n == 3 else QColor("#818CF8"))
            r_n = 5.5 if idx_n == 3 else 4.0
            painter.drawEllipse(pt, r_n, r_n)
            painter.setBrush(QColor("#FFFFFF"))
            painter.drawEllipse(pt, r_n * 0.42, r_n * 0.42)

        # Small monospace Unicode accent tags: 0x200B & U+E000
        tag_font = QFont(MONO_FONT, 9, QFont.Weight.Bold)
        painter.setFont(tag_font)
        for label_text, rx, ry, border_col in (
            ("0x200B", cx - shield_r * 1.15, cy - shield_r * 1.12, QColor(244, 114, 182, 200)),
            ("U+E000", cx + shield_r * 0.32, cy + shield_r * 1.05, QColor(129, 140, 248, 210)),
        ):
            tag_rect = QRectF(rx, ry, 72, 24)
            painter.setPen(QPen(border_col, 1.2))
            painter.setBrush(QColor(15, 10, 31, 222))
            painter.drawRoundedRect(tag_rect, 8, 8)
            painter.setPen(QColor("#F5D0FE"))
            painter.drawText(tag_rect, Qt.AlignmentFlag.AlignCenter, label_text)

    elif module_index == 4:
        # Stylized Camera Aperture / Lens Rings with concentric ticks, crosshairs & stripped GPS/tag pills
        cx = w * 0.73
        cy = h * 0.44
        max_r = min(w * 0.36, h * 0.30)

        # Warm copper-amber lens glow
        glow = QRadialGradient(QPointF(cx, cy), max_r * 1.45)
        glow.setColorAt(0.0, QColor(217, 119, 6, 112))
        glow.setColorAt(0.55, QColor(154, 52, 18, 66))
        glow.setColorAt(1.0, QColor(15, 23, 42, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(glow)
        painter.drawEllipse(QPointF(cx, cy), max_r * 1.45, max_r * 1.45)

        # Subtle crosshair guides
        guide_pen = QPen(QColor(253, 230, 138, 68), 1.0, Qt.PenStyle.DashLine)
        painter.setPen(guide_pen)
        painter.drawLine(QPointF(cx - max_r * 1.25, cy), QPointF(cx + max_r * 1.25, cy))
        painter.drawLine(QPointF(cx, cy - max_r * 1.25), QPointF(cx, cy + max_r * 1.25))

        # Concentric lens barrel rings
        for frac, width_px, col in (
            (1.08, 1.2, QColor(251, 191, 36, 110)),
            (0.92, 2.0, QColor(254, 215, 170, 200)),
            (0.68, 1.5, QColor(245, 158, 11, 175)),
            (0.36, 1.8, QColor(255, 247, 237, 210)),
        ):
            painter.setPen(QPen(col, width_px))
            painter.setBrush(QColor(15, 23, 42, 130) if frac == 0.92 else Qt.BrushStyle.NoBrush)
            r = max_r * frac
            painter.drawEllipse(QPointF(cx, cy), r, r)

        # Fine concentric calibration ticks around outer barrel
        for deg in range(0, 360, 15):
            rad = math.radians(deg)
            major = (deg % 45 == 0)
            r_in = max_r * (0.95 if major else 0.99)
            r_out = max_r * 1.06
            painter.setPen(QPen(QColor(253, 230, 138, 185 if major else 95), 1.5 if major else 1.0))
            painter.drawLine(
                QPointF(cx + math.cos(rad) * r_in, cy + math.sin(rad) * r_in),
                QPointF(cx + math.cos(rad) * r_out, cy + math.sin(rad) * r_out),
            )

        # 6 aperture iris blades inside the lens
        painter.setPen(QPen(QColor(251, 191, 36, 165), 1.5))
        for i in range(6):
            a1 = math.radians(i * 60 + 12)
            a2 = math.radians(i * 60 + 78)
            p1 = QPointF(cx + math.cos(a1) * max_r * 0.36, cy + math.sin(a1) * max_r * 0.36)
            p2 = QPointF(cx + math.cos(a2) * max_r * 0.68, cy + math.sin(a2) * max_r * 0.68)
            painter.drawLine(p1, p2)

        # Stripped GPS / EXIF / SERIAL tag pill outlines floating outward
        tag_font = QFont(MONO_FONT, 8.5, QFont.Weight.Bold)
        painter.setFont(tag_font)
        pills = (
            ("GPS ✕", cx - max_r * 1.28, cy - max_r * 1.08, QColor(251, 146, 60, 210)),
            ("EXIF ✕", cx + max_r * 0.42, cy - max_r * 1.18, QColor(253, 186, 116, 195)),
            ("SERIAL ✕", cx + max_r * 0.28, cy + max_r * 1.04, QColor(217, 119, 6, 210)),
        )
        for text_lbl, px, py, pcol in pills:
            pill_rect = QRectF(px, py, 74, 24)
            painter.setPen(QPen(pcol, 1.2, Qt.PenStyle.DashLine))
            painter.setBrush(QColor(15, 23, 42, 208))
            painter.drawRoundedRect(pill_rect, 10, 10)
            painter.setPen(QColor("#FEF3C7"))
            painter.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, text_lbl)

    else:
        # Stylized Clipboard Shield / Interception Frame with laser-scan lines & rounded data-mask bars
        board_w = min(w * 0.46, 220)
        board_h = min(h * 0.56, 286)
        board_x = w * 0.52
        board_y = h * 0.17
        board = QRectF(board_x, board_y, board_w, board_h)

        # Soft cyan-indigo ambient aura
        aura = QRadialGradient(QPointF(board_x + board_w * 0.5, board_y + board_h * 0.5), board_h * 0.85)
        aura.setColorAt(0.0, QColor(6, 182, 212, 96))
        aura.setColorAt(0.6, QColor(30, 27, 75, 58))
        aura.setColorAt(1.0, QColor(11, 17, 32, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(aura)
        painter.drawEllipse(QPointF(board_x + board_w * 0.5, board_y + board_h * 0.5), board_h * 0.85, board_h * 0.85)

        # Outer interception frame
        painter.setPen(QPen(QColor(34, 211, 238, 195), 1.6))
        painter.setBrush(QColor(11, 17, 32, 212))
        painter.drawRoundedRect(board, 18, 18)

        # Top clipboard metallic clip
        clip_w = board_w * 0.40
        clip_rect = QRectF(board_x + (board_w - clip_w) * 0.5, board_y - 12, clip_w, 26)
        painter.setPen(QPen(QColor(103, 232, 249, 220), 1.5))
        painter.setBrush(QColor(15, 118, 110, 230))
        painter.drawRoundedRect(clip_rect, 9, 9)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#E0F2FE"))
        painter.drawEllipse(QPointF(clip_rect.center().x(), clip_rect.center().y()), 3.2, 3.2)

        # Rounded data-mask bars inside the clipboard frame
        mask_rows = (
            (38, 0.72, False),
            (62, 0.82, True),
            (88, 0.56, False),
            (112, 0.78, True),
            (140, 0.64, False),
            (164, 0.84, True),
            (190, 0.48, False),
        )
        for dy, frac, is_masked in mask_rows:
            if dy + 16 > board_h - 18:
                break
            bar_w = (board_w - 40) * frac
            bar_h = 13 if is_masked else 7
            bar_rect = QRectF(board_x + 20, board_y + dy, bar_w, bar_h)
            if is_masked:
                painter.setPen(QPen(QColor(34, 211, 238, 175), 1.1))
                painter.setBrush(QColor(15, 118, 110, 175))
            else:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(224, 242, 254, 58))
            painter.drawRoundedRect(bar_rect, 4, 4)

        # Horizontal glowing laser-scan beam sweeping across the clipboard
        laser_y = board_y + board_h * 0.48
        laser_glow = QLinearGradient(board_x - 16, laser_y - 14, board_x - 16, laser_y + 14)
        laser_glow.setColorAt(0.0, QColor(6, 182, 212, 0))
        laser_glow.setColorAt(0.5, QColor(34, 211, 238, 105))
        laser_glow.setColorAt(1.0, QColor(6, 182, 212, 0))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(laser_glow)
        painter.drawRect(QRectF(board_x - 14, laser_y - 14, board_w + 28, 28))
        painter.setPen(QPen(QColor("#67E8F9"), 2.0))
        painter.drawLine(QPointF(board_x - 16, laser_y), QPointF(board_x + board_w + 16, laser_y))

        # Corner interception shield badge
        sx = board_x + board_w - 22
        sy = board_y + board_h - 24
        shield = QPainterPath(QPointF(sx, sy - 24))
        shield.lineTo(sx + 20, sy - 16)
        shield.lineTo(sx + 20, sy - 2)
        shield.cubicTo(sx + 20, sy + 11, sx + 11, sy + 20, sx, sy + 25)
        shield.cubicTo(sx - 11, sy + 20, sx - 20, sy + 11, sx - 20, sy - 2)
        shield.lineTo(sx - 20, sy - 16)
        shield.closeSubpath()
        painter.setPen(QPen(QColor("#67E8F9"), 1.8))
        painter.setBrush(QColor(11, 17, 32, 236))
        painter.drawPath(shield)
        chk = QPainterPath(QPointF(sx - 7, sy + 1))
        chk.lineTo(sx - 2, sy + 7)
        chk.lineTo(sx + 8, sy - 6)
        painter.setPen(QPen(QColor("#22D3EE"), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(chk)

    painter.restore()
