from __future__ import annotations

import math
from collections import deque

from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QPropertyAnimation, QEasingCurve, pyqtProperty, QPointF, QSize
from PyQt6.QtGui import QColor, QPainter, QPen, QBrush, QLinearGradient, QPainterPath
from PyQt6.QtWidgets import QWidget, QLabel, QPushButton, QFrame, QVBoxLayout, QHBoxLayout

from ..constants import *


class ModernToggle(QWidget):
    """Animated toggle switch."""
    toggled = pyqtSignal(bool)

    def __init__(self, parent=None, checked=False):
        super().__init__(parent)
        self.setFixedSize(52, 28)
        self._checked = checked
        self._pos = 4.0 if not checked else 26.0
        self._anim = QPropertyAnimation(self, b"_circle_pos", self)
        self._anim.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self._anim.setDuration(220)

    @pyqtProperty(float)
    def _circle_pos(self): return self._pos

    @_circle_pos.setter
    def _circle_pos(self, v):
        self._pos = v
        self.update()

    def mouseReleaseEvent(self, e):
        self._checked = not self._checked
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(26.0 if self._checked else 4.0)
        self._anim.start()
        self.toggled.emit(self._checked)
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._checked:
            grad = QLinearGradient(0, 0, 52, 0)
            grad.setColorAt(0, QColor(ACCENT2))
            grad.setColorAt(1, QColor(ACCENT))
            p.setBrush(QBrush(grad))
        else:
            p.setBrush(QBrush(QColor(BORDER2)))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawRoundedRect(0, 0, 52, 28, 14, 14)
        # knob
        p.setBrush(QBrush(QColor("#FFFFFF")))
        p.drawEllipse(int(self._pos), 4, 20, 20)
        p.end()


class PulsingDot(QWidget):
    """Animated status indicator."""
    def __init__(self, color=SUCCESS, size=10, parent=None):
        super().__init__(parent)
        self._color = color
        self._phase = 0.0
        self.setFixedSize(size + 12, size + 12)
        self._t = QTimer()
        self._t.timeout.connect(self._tick)
        self._t.start(40)

    def set_color(self, c): self._color = c; self.update()

    def _tick(self):
        self._phase = (self._phase + 0.07) % (2 * math.pi)
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy = self.width() // 2, self.height() // 2
        r = (self.width() - 12) // 2
        pulse = abs(math.sin(self._phase))
        # outer ring
        ring = QColor(self._color)
        ring.setAlpha(int(70 * pulse))
        p.setBrush(QBrush(ring))
        p.setPen(Qt.PenStyle.NoPen)
        pr = r + int(4 * pulse)
        p.drawEllipse(cx - pr, cy - pr, pr * 2, pr * 2)
        # core
        p.setBrush(QBrush(QColor(self._color)))
        p.drawEllipse(cx - r, cy - r, r * 2, r * 2)
        p.end()


class Sparkline(QWidget):
    """
    Mini line-chart للـ real-time metrics.
    استخدام: sparkline.push(value) — بيضيف نقطة جديدة.
    """
    def __init__(self, color=ACCENT, history=SPARKLINE_HIST, parent=None):
        super().__init__(parent)
        self._color   = QColor(color)
        self._data    = deque([0.0] * history, maxlen=history)
        self.setMinimumHeight(32)

    def push(self, value: float):
        self._data.append(float(value))
        self.update()

    def paintEvent(self, e):
        if not self._data:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        data = list(self._data)
        mn, mx = min(data), max(data)
        rng = mx - mn if mx != mn else 1.0

        def pt(i, v):
            x = i / (len(data) - 1) * (w - 2) + 1
            y = (1 - (v - mn) / rng) * (h - 6) + 3
            return QPointF(x, y)

        # fill area under line
        path = QPainterPath()
        path.moveTo(1, h)
        for i, v in enumerate(data):
            path.lineTo(pt(i, v))
        path.lineTo(w - 1, h)
        path.closeSubpath()
        fill = QColor(self._color)
        fill.setAlpha(25)
        p.fillPath(path, QBrush(fill))

        # line
        pen = QPen(self._color, 1.5)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        for i in range(1, len(data)):
            p.drawLine(pt(i - 1, data[i - 1]), pt(i, data[i]))

        # last-point dot
        lp = pt(len(data) - 1, data[-1])
        p.setBrush(QBrush(self._color))
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(int(lp.x()) - 3, int(lp.y()) - 3, 6, 6)
        p.end()


class SectionHeader(QLabel):
    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setStyleSheet(f"""
            color: {TEXT3}; font-size: 9px; font-weight: 700;
            letter-spacing: 2.5px; font-family: {FONT_UI};
            background: transparent; border: none; padding: 4px 0;
        """)


class Divider(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(1)
        self.setStyleSheet(f"background: {BORDER}; border: none;")


class GlowButton(QPushButton):
    """
    Reusable glowing action button.
    color: accent color for the glow.
    """
    def __init__(self, text, color=ACCENT, parent=None):
        super().__init__(text, parent)
        self._color = color
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(36)
        self._refresh_style(False)

    def _refresh_style(self, hovered: bool):
        alpha = "55" if hovered else "22"
        border = "FF" if hovered else "77"
        self.setStyleSheet(f"""
            QPushButton {{
                background: {self._color}{alpha};
                color: {self._color};
                border: 1px solid {self._color}{border};
                border-radius: 8px;
                font-size: 12px;
                font-weight: 700;
                padding: 0 16px;
                font-family: {FONT_UI};
            }}
        """)

    def enterEvent(self, e):
        self._refresh_style(True)
        super().enterEvent(e)

    def leaveEvent(self, e):
        self._refresh_style(False)
        super().leaveEvent(e)


class SidebarButton(QPushButton):
    """Nav button in the sidebar."""
    def __init__(self, svg_icon: str, label: str, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setFixedHeight(44)
        self._svg = svg_icon
        # ── عشان نعمل icon من SVG نستخدم QPixmap + painter
        self.setText(f"  {svg_icon}   {label}")
        self.setStyleSheet(self._style(False))

    def _style(self, checked: bool) -> str:
        if checked:
            return f"""
                QPushButton {{
                    text-align: left; padding-left: 14px;
                    color: {ACCENT}; background: {SURFACE2};
                    border: none; border-left: 2px solid {ACCENT};
                    border-radius: 10px; font-size: 13px; font-weight: 600;
                    font-family: {FONT_UI};
                }}
            """
        return f"""
            QPushButton {{
                text-align: left; padding-left: 16px;
                color: {TEXT2}; background: transparent;
                border: none; border-radius: 10px;
                font-size: 13px; font-weight: 500;
                font-family: {FONT_UI};
            }}
            QPushButton:hover {{ background: {SURFACE}; color: {TEXT}; }}
        """

    def setChecked(self, v: bool):
        super().setChecked(v)
        self.setStyleSheet(self._style(v))


# ══════════════════════════════════════════════════════════════════════════════
# STAT CARD  (clickable, with sparkline drill-down)
# ══════════════════════════════════════════════════════════════════════════════
