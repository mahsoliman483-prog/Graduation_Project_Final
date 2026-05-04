from __future__ import annotations

from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel

from ..constants import *


class HealthBar(QWidget):
    """Progress bar مع label وقيمة."""
    def __init__(self, label: str, color: str = ACCENT, parent=None):
        super().__init__(parent)
        self._color = QColor(color)
        self._val   = 0.0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)

        top = QHBoxLayout()
        self._lbl = QLabel(label)
        self._lbl.setStyleSheet(f"color:{TEXT2}; font-size:10px; background:transparent; border:none;")
        self._val_lbl = QLabel("0%")
        self._val_lbl.setStyleSheet(f"color:{color}; font-size:10px; "
                                    f"font-family:{FONT_MONO}; background:transparent; border:none;")
        top.addWidget(self._lbl)
        top.addStretch()
        top.addWidget(self._val_lbl)
        lay.addLayout(top)

        self._bar = QWidget()
        self._bar.setFixedHeight(4)
        self._bar.setStyleSheet(f"background:{BORDER}; border-radius:2px;")
        self._fill = QWidget(self._bar)
        self._fill.setFixedHeight(4)
        self._fill.setStyleSheet(f"background:{color}; border-radius:2px;")
        self._fill.setFixedWidth(0)
        lay.addWidget(self._bar)

    def set_value(self, pct: float):
        self._val = pct
        self._val_lbl.setText(f"{pct:.0f}%")
        w = int(self._bar.width() * pct / 100)
        self._fill.setFixedWidth(max(0, w))
        # color shift at high usage
        if pct > 80:
            c = DANGER
        elif pct > 60:
            c = WARNING
        else:
            c = self._color.name()
        self._fill.setStyleSheet(f"background:{c}; border-radius:2px;")
        self._val_lbl.setStyleSheet(f"color:{c}; font-size:10px; "
                                    f"font-family:{FONT_MONO}; background:transparent; border:none;")

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.set_value(self._val)


# ══════════════════════════════════════════════════════════════════════════════
# AI SIDEKICK PANEL
# ══════════════════════════════════════════════════════════════════════════════
