from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPen
from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton

from ..constants import *
from ..styles import shadow
from .common import Divider, Sparkline


class StatCard(QFrame):
    """
    Stat card بـ:
    - floating shadow
    - bottom glow accent line
    - embedded Sparkline
    - click → drill-down overlay
    """
    clicked = pyqtSignal()

    def __init__(self, title: str, value: str,
                 accent: str = ACCENT, icon_svg: str = ""):
        super().__init__()
        self._accent = accent
        self._hovered = False
        self.setMinimumHeight(120)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._base_style()

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 14)
        lay.setSpacing(4)

        # top row: title + icon
        top = QHBoxLayout()
        self._title_lbl = QLabel(title.upper())
        self._title_lbl.setStyleSheet(
            f"color:{TEXT2}; font-size:9px; letter-spacing:2px; "
            f"font-weight:700; background:transparent; border:none;")
        top.addWidget(self._title_lbl)
        top.addStretch()
        if icon_svg:
            ico = QLabel(icon_svg)
            ico.setStyleSheet(f"color:{accent}; font-size:16px; background:transparent; border:none;")
            top.addWidget(ico)
        lay.addLayout(top)

        # value
        self._val_lbl = QLabel(value)
        self._val_lbl.setStyleSheet(
            f"color:{TEXT}; font-size:28px; font-weight:700; "
            f"font-family:{FONT_MONO}; background:transparent; border:none;")
        lay.addWidget(self._val_lbl)

        # sparkline
        self.spark = Sparkline(accent)
        self.spark.setFixedHeight(28)
        lay.addWidget(self.spark)

    def _base_style(self):
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border: 1px solid {self._accent}33;
                border-radius: 14px;
            }}
        """)

    def _hover_style(self):
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE2};
                border: 1px solid {self._accent}88;
                border-radius: 14px;
            }}
        """)

    def set_value(self, v: str):
        try: self._val_lbl.setText(v)
        except RuntimeError: pass

    def enterEvent(self, e):
        self._hovered = True
        self._hover_style()
        super().enterEvent(e)

    def leaveEvent(self, e):
        self._hovered = False
        self._base_style()
        super().leaveEvent(e)

    def mousePressEvent(self, e):
        self.clicked.emit()
        super().mousePressEvent(e)

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor(self._accent))
        pen.setWidth(2)
        p.setPen(pen)
        p.setOpacity(0.7 if self._hovered else 0.4)
        r = self.rect()
        p.drawLine(r.left() + 20, r.bottom() - 1, r.left() + 70, r.bottom() - 1)
        p.end()


# ══════════════════════════════════════════════════════════════════════════════
# DRILL-DOWN OVERLAY  (shown when a StatCard is clicked)
# ══════════════════════════════════════════════════════════════════════════════
class DrillDownOverlay(QFrame):
    """
    Glass overlay بيظهر فوق الـ content area لما المستخدم يضغط على stat card.
    بيعرض: sparkline كبير + breakdown تفصيلي.
    """
    closed = pyqtSignal()

    def __init__(self, title: str, color: str, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background: rgba(6,8,13,0.96);
                border: 1px solid {color}55;
                border-radius: 16px;
            }}
        """)
        shadow(self, color, radius=30)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 24, 28, 24)
        lay.setSpacing(16)

        hdr = QHBoxLayout()
        t = QLabel(title.upper())
        t.setStyleSheet(f"color:{color}; font-size:14px; font-weight:700; "
                        f"letter-spacing:2px; background:transparent; border:none;")
        close_btn = QPushButton("✕")
        close_btn.setFixedSize(28, 28)
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.setStyleSheet(f"""
            QPushButton {{
                color:{TEXT2}; background:{SURFACE2};
                border:1px solid {BORDER}; border-radius:6px; font-size:12px;
            }}
            QPushButton:hover {{ color:{DANGER}; border-color:{DANGER}; }}
        """)
        close_btn.clicked.connect(self._close_anim)
        hdr.addWidget(t)
        hdr.addStretch()
        hdr.addWidget(close_btn)
        lay.addLayout(hdr)

        lay.addWidget(Divider())

        # big sparkline
        self.big_spark = Sparkline(color)
        self.big_spark.setMinimumHeight(100)
        lay.addWidget(self.big_spark)

        # stats grid
        self.grid = QHBoxLayout()
        self.grid.setSpacing(20)
        lay.addLayout(self.grid)

        self._color = color
        self._anim_show()

    def add_stat(self, label: str, value: str):
        col = QVBoxLayout()
        col.setSpacing(4)
        v = QLabel(value)
        v.setStyleSheet(f"color:{self._color}; font-size:20px; font-weight:700; "
                        f"font-family:{FONT_MONO}; background:transparent; border:none;")
        l = QLabel(label)
        l.setStyleSheet(f"color:{TEXT2}; font-size:10px; letter-spacing:1px; "
                        f"background:transparent; border:none;")
        col.addWidget(v)
        col.addWidget(l)
        self.grid.addLayout(col)

    def _anim_show(self):
        pass  # opacity animation removed

    def _close_anim(self):
        self.closed.emit()
        self.deleteLater()


# ══════════════════════════════════════════════════════════════════════════════
# PACKET ROW  (with highlight, context menu, inspector)
# ══════════════════════════════════════════════════════════════════════════════
