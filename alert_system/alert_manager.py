"""
src/alert_system/alert_manager.py
AMTE SecAI — Threat Alert Dialog
مبني بـ PyQt6 متوافق تماماً مع تصميم dashboard.py
نفس الألوان، نفس الـ fonts، نفس الـ aesthetic
"""

import sys
import os
from datetime import datetime

from PyQt6.QtWidgets import (
    QApplication, QDialog, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QFrame, QTextEdit, QSizePolicy,
    QGraphicsDropShadowEffect, QGraphicsOpacityEffect,
)
from PyQt6.QtCore import (
    Qt, QPropertyAnimation, QEasingCurve, QTimer,
    QRect, pyqtSignal,
)
from PyQt6.QtGui import (
    QColor, QPainter, QPen, QBrush, QFont,
    QLinearGradient, QPainterPath, QKeyEvent,
)

# ── نفس Design Tokens بتاعت dashboard.py ──────────────────────────────────────
BG       = "#080C10"
SURFACE  = "#0D1117"
SURFACE2 = "#161B22"
BORDER   = "#21262D"
ACCENT   = "#00D4FF"
SUCCESS  = "#00E676"
WARNING  = "#FFB300"
DANGER   = "#FF3D71"
PURPLE   = "#B44FFF"
TEXT     = "#E6EDF3"
TEXT2    = "#8B949E"
TEXT3    = "#484F58"
FONT_MONO = "JetBrains Mono, Consolas, monospace"
FONT_UI   = "Segoe UI, SF Pro Display, sans-serif"

# ── Attack type → accent color ──────────────────────────────────────────────
ATTACK_COLORS = {
    "DoS_Hulk":                DANGER,
    "DoS_GoldenEye":           DANGER,
    "DoS_Slowloris":           DANGER,
    "DoS_SlowHTTPTest":        DANGER,
    "DDoS":                    DANGER,
    "PortScan":                WARNING,
    "FTP-Patator":             WARNING,
    "SSH-Patator":             WARNING,
    "Bot":                     PURPLE,
    "Web_Attack_Brute_Force":  PURPLE,
    "Web_Attack_XSS":          PURPLE,
    "Web_Attack_SQL_Injection": PURPLE,
    "Infiltration":             PURPLE,
    "Heartbleed":              DANGER,
}

ATTACK_ICONS = {
    "DoS_Hulk":                "⚡",
    "DoS_GoldenEye":           "⚡",
    "DoS_Slowloris":           "⚡",
    "DoS_SlowHTTPTest":        "⚡",
    "DDoS":                    "⚡",
    "PortScan":                "🔍",
    "FTP-Patator":             "🔑",
    "SSH-Patator":             "🔑",
    "Bot":                     "🤖",
    "Web_Attack_Brute_Force":  "💀",
    "Web_Attack_XSS":          "💀",
    "Web_Attack_SQL_Injection": "💀",
    "Infiltration":             "👁",
    "Heartbleed":              "💔",
}


# ══════════════════════════════════════════════════════════════════════════════
# Custom Widgets
# ══════════════════════════════════════════════════════════════════════════════

class ScanLine(QWidget):
    """خط scan متحرك فوق الـ dialog — cyber effect"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self._y = 0
        self._timer = QTimer()
        self._timer.timeout.connect(self._tick)
        self._timer.start(16)

    def _tick(self):
        self._y = (self._y + 2) % max(self.height(), 1)
        self.update()

    def paintEvent(self, e):
        if not self.height():
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        grad = QLinearGradient(0, self._y - 20, 0, self._y + 20)
        grad.setColorAt(0.0, QColor(0, 212, 255, 0))
        grad.setColorAt(0.5, QColor(0, 212, 255, 18))
        grad.setColorAt(1.0, QColor(0, 212, 255, 0))
        p.fillRect(0, self._y - 20, self.width(), 40, grad)
        p.end()


class GlowFrame(QFrame):
    """Frame بـ glow border ملوّن حسب الـ attack"""

    def __init__(self, color: str = DANGER, parent=None):
        super().__init__(parent)
        self._color = color
        self._alpha = 0
        self._growing = True
        self._timer = QTimer()
        self._timer.timeout.connect(self._pulse)
        self._timer.start(30)

    def set_color(self, c: str):
        self._color = c

    def _pulse(self):
        if self._growing:
            self._alpha = min(self._alpha + 3, 80)
            if self._alpha >= 80:
                self._growing = False
        else:
            self._alpha = max(self._alpha - 2, 20)
            if self._alpha <= 20:
                self._growing = True
        self.update()

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        color = QColor(self._color)
        color.setAlpha(self._alpha)
        pen = QPen(color, 1.5)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 14, 14)
        p.end()


class ActionButton(QPushButton):
    def __init__(self, text: str, primary: bool = False,
                 color: str = DANGER, parent=None):
        super().__init__(text, parent)
        self.setFixedHeight(46)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFont(QFont("Segoe UI", 12, QFont.Weight.Bold))

        if primary:
            self.setStyleSheet(f"""
                QPushButton {{
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 {color}DD, stop:1 {color}99);
                    color: {BG};
                    border: none;
                    border-radius: 8px;
                    font-size: 13px;
                    font-weight: 700;
                    letter-spacing: 0.5px;
                }}
                QPushButton:hover {{
                    background: {color};
                }}
                QPushButton:pressed {{
                    background: {color}BB;
                }}
            """)
        else:
            self.setStyleSheet(f"""
                QPushButton {{
                    background: transparent;
                    color: {TEXT2};
                    border: 1px solid {BORDER};
                    border-radius: 8px;
                    font-size: 12px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background: {SURFACE2};
                    color: {TEXT};
                    border-color: {TEXT3};
                }}
                QPushButton:pressed {{
                    background: {BORDER};
                }}
            """)


class InfoRow(QWidget):
    """صف label + value في بطاقة المعلومات"""

    def __init__(self, label: str, value: str,
                 value_color: str = TEXT, mono: bool = False):
        super().__init__()
        self.setStyleSheet("background: transparent;")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 4, 0, 4)
        lay.setSpacing(16)

        lbl = QLabel(label.upper())
        lbl.setFixedWidth(130)
        lbl.setStyleSheet(f"""
            color: {TEXT3};
            font-size: 9px;
            font-weight: 700;
            letter-spacing: 1.5px;
            background: transparent;
        """)

        val = QLabel(value)
        ff  = FONT_MONO if mono else FONT_UI
        val.setStyleSheet(f"""
            color: {value_color};
            font-size: 12px;
            font-family: {ff};
            background: transparent;
        """)
        val.setWordWrap(True)

        lay.addWidget(lbl)
        lay.addWidget(val, 1)


# ══════════════════════════════════════════════════════════════════════════════
# Main Alert Dialog
# ══════════════════════════════════════════════════════════════════════════════

class ThreatAlertDialog(QDialog):
    """
    نافذة التنبيه الرئيسية — تظهر لما الـ AI يكتشف هجوم.
    Returns: "BLOCK" أو "ALLOW"
    """

    def __init__(self, threat_type: str, severity: str,
                 description: str, technical_data: dict, parent=None):
        super().__init__(parent)

        self._threat      = threat_type
        self._severity    = severity
        self._desc        = description
        self._tech        = technical_data
        self._decision    = "ALLOW"
        self._accent      = ATTACK_COLORS.get(threat_type, DANGER)
        self._icon        = ATTACK_ICONS.get(threat_type, "⚠")

        self._setup_window()
        self._build_ui()
        self._animate_in()

    # ── window setup ──────────────────────────────────────────────────────────
    def _setup_window(self):
        self.setWindowTitle("AMTE SecAI — Threat Detected")
        self.setWindowFlags(
            Qt.WindowType.Dialog |
            Qt.WindowType.WindowStaysOnTopHint |
            Qt.WindowType.FramelessWindowHint
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setFixedSize(780, 560)

        # center on screen
        screen = QApplication.primaryScreen().geometry()
        self.move(
            (screen.width()  - self.width())  // 2,
            (screen.height() - self.height()) // 2,
        )

    # ── UI construction ────────────────────────────────────────────────────────
    def _build_ui(self):
        # root layer — transparent background for shadow
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)

        # main frame — الـ card الرئيسي
        self._frame = GlowFrame(self._accent, self)
        self._frame.setStyleSheet(f"""
            QFrame {{
                background-color: {BG};
                border: 1px solid {self._accent}55;
                border-radius: 14px;
            }}
        """)
        self._frame.set_color(self._accent)

        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(30)
        shadow.setColor(QColor(self._accent))
        shadow.setOffset(0, 0)
        self._frame.setGraphicsEffect(shadow)

        frame_lay = QVBoxLayout(self._frame)
        frame_lay.setContentsMargins(0, 0, 0, 0)
        frame_lay.setSpacing(0)

        # scan line overlay
        self._scan = ScanLine(self._frame)
        self._scan.setGeometry(0, 0, 780 - 32, 560 - 32)

        # ── top bar ───────────────────────────────────────────────────────────
        top_bar = QFrame()
        top_bar.setFixedHeight(48)
        top_bar.setStyleSheet(f"""
            QFrame {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 {self._accent}22, stop:1 transparent);
                border-bottom: 1px solid {self._accent}33;
                border-radius: 0px;
            }}
        """)
        tb_lay = QHBoxLayout(top_bar)
        tb_lay.setContentsMargins(20, 0, 20, 0)

        tb_icon = QLabel("⬡")
        tb_icon.setStyleSheet(f"color:{self._accent}; font-size:14px; background:transparent;")
        tb_title = QLabel("AMTE SecAI  ·  Threat Detection Alert")
        tb_title.setStyleSheet(f"color:{TEXT2}; font-size:11px; letter-spacing:1px; font-weight:600; background:transparent;")
        tb_time = QLabel(datetime.now().strftime("%H:%M:%S"))
        tb_time.setStyleSheet(f"color:{TEXT3}; font-size:10px; font-family:{FONT_MONO}; background:transparent;")

        tb_lay.addWidget(tb_icon)
        tb_lay.addSpacing(8)
        tb_lay.addWidget(tb_title)
        tb_lay.addStretch()
        tb_lay.addWidget(tb_time)
        frame_lay.addWidget(top_bar)

        # ── content area ──────────────────────────────────────────────────────
        content = QWidget()
        content.setStyleSheet("background: transparent;")
        c_lay = QVBoxLayout(content)
        c_lay.setContentsMargins(28, 20, 28, 20)
        c_lay.setSpacing(16)

        # header: icon + threat name + severity
        hdr = QHBoxLayout()
        hdr.setSpacing(20)

        icon_frame = QFrame()
        icon_frame.setFixedSize(72, 72)
        icon_frame.setStyleSheet(f"""
            QFrame {{
                background: {self._accent}15;
                border: 1px solid {self._accent}44;
                border-radius: 12px;
            }}
        """)
        icon_lay = QVBoxLayout(icon_frame)
        icon_lay.setContentsMargins(0, 0, 0, 0)
        icon_lbl = QLabel(self._icon)
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setStyleSheet("font-size:32px; background:transparent;")
        icon_lay.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)

        threat_lbl = QLabel(self._threat.replace("_", " "))
        threat_lbl.setStyleSheet(f"""
            color: {self._accent};
            font-size: 22px;
            font-weight: 800;
            letter-spacing: 0.5px;
            font-family: {FONT_UI};
            background: transparent;
        """)

        sev_row = QHBoxLayout()
        sev_badge = QLabel(f"  {self._severity}  ")
        sev_badge.setStyleSheet(f"""
            color: {self._accent};
            background: {self._accent}22;
            border: 1px solid {self._accent}66;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 1.5px;
            padding: 3px 6px;
        """)
        conf_lbl = QLabel(f"confidence ≥ 80%  ·  XGBoost (CIC-IDS)")
        conf_lbl.setStyleSheet(f"color:{TEXT3}; font-size:10px; background:transparent;")
        sev_row.addWidget(sev_badge)
        sev_row.addSpacing(8)
        sev_row.addWidget(conf_lbl)
        sev_row.addStretch()

        title_col.addWidget(threat_lbl)
        title_col.addLayout(sev_row)

        hdr.addWidget(icon_frame)
        hdr.addLayout(title_col, 1)
        c_lay.addLayout(hdr)

        # divider
        div = QFrame()
        div.setFixedHeight(1)
        div.setStyleSheet(f"background: {BORDER}; border:none;")
        c_lay.addWidget(div)

        # info card
        info_card = QFrame()
        info_card.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border: 1px solid {BORDER};
                border-radius: 10px;
            }}
        """)
        ic_lay = QVBoxLayout(info_card)
        ic_lay.setContentsMargins(18, 14, 18, 14)
        ic_lay.setSpacing(2)

        ic_lay.addWidget(InfoRow("Source",      self._tech.get("proc_id",  "N/A"), self._accent, mono=True))
        ic_lay.addWidget(InfoRow("Target",       self._tech.get("path",     "N/A"), TEXT2,        mono=True))
        ic_lay.addWidget(InfoRow("Behavior",     self._tech.get("behavior", "N/A"), WARNING))
        ic_lay.addWidget(InfoRow("Engine",       self._tech.get("engine",   "XGBoost"), TEXT2))
        ic_lay.addWidget(InfoRow("Status",       self._tech.get("status",   "ACTION REQUIRED"), DANGER))
        c_lay.addWidget(info_card)

        # terminal description box
        term = QTextEdit()
        term.setReadOnly(True)
        term.setFixedHeight(80)
        term.setStyleSheet(f"""
            QTextEdit {{
                background: {SURFACE};
                color: {SUCCESS};
                border: 1px solid {BORDER};
                border-left: 2px solid {self._accent};
                border-radius: 6px;
                font-family: {FONT_MONO};
                font-size: 11px;
                padding: 10px;
            }}
            QScrollBar:vertical {{
                background: {SURFACE};
                width: 4px;
                border: none;
            }}
            QScrollBar::handle:vertical {{
                background: {BORDER};
                border-radius: 2px;
            }}
        """)
        term.setPlainText(
            f"[{datetime.now().strftime('%H:%M:%S')}] THREAT DETECTED\n"
            f"> {self._desc}\n"
            f"> Awaiting response: BLOCK or ALLOW"
        )
        c_lay.addWidget(term)

        # question label
        q_lbl = QLabel("ACTION REQUIRED  —  Do you want to neutralize this threat?")
        q_lbl.setStyleSheet(f"""
            color: {TEXT};
            font-size: 12px;
            font-weight: 600;
            letter-spacing: 0.5px;
            background: transparent;
        """)
        c_lay.addWidget(q_lbl)

        # buttons
        btn_lay = QHBoxLayout()
        btn_lay.setSpacing(12)

        self._ignore_btn = ActionButton("Ignore Risk",         primary=False)
        self._block_btn  = ActionButton("⛔  Neutralize Threat", primary=True, color=self._accent)

        self._ignore_btn.clicked.connect(self._on_ignore_click)
        self._block_btn.clicked.connect(self._on_block)

        btn_lay.addWidget(self._ignore_btn, 1)
        btn_lay.addWidget(self._block_btn,  2)
        c_lay.addLayout(btn_lay)

        frame_lay.addWidget(content, 1)

        # ── footer bar ────────────────────────────────────────────────────────
        footer = QFrame()
        footer.setFixedHeight(32)
        footer.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border-top: 1px solid {BORDER};
                border-radius: 0px;
            }}
        """)
        f_lay = QHBoxLayout(footer)
        f_lay.setContentsMargins(20, 0, 20, 0)

        f_status = QLabel(f"● {self._tech.get('status', 'ACTION REQUIRED')}")
        f_status.setStyleSheet(f"color:{DANGER}; font-size:10px; font-weight:700; letter-spacing:1px; background:transparent;")
        f_engine = QLabel(f"Engine: {self._tech.get('engine','XGBoost')}  ·  Ring 0 WFP Active")
        f_engine.setStyleSheet(f"color:{TEXT3}; font-size:10px; font-family:{FONT_MONO}; background:transparent;")

        f_lay.addWidget(f_status)
        f_lay.addStretch()
        f_lay.addWidget(f_engine)
        frame_lay.addWidget(footer)

        root.addWidget(self._frame)

    # ── confirmation screen ───────────────────────────────────────────────────
    def _show_confirm(self):
        """شاشة تأكيد الـ Ignore"""
        # امسح الـ content وارسم شاشة التأكيد
        # بنستخدم QDialog جديد عشان يكون أنظف
        confirm = QDialog(self)
        confirm.setWindowFlags(
            Qt.WindowType.Dialog |
            Qt.WindowType.WindowStaysOnTopHint |
            Qt.WindowType.FramelessWindowHint
        )
        confirm.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        confirm.setFixedSize(460, 280)

        # center over parent
        pg = self.geometry()
        confirm.move(
            pg.x() + (pg.width()  - confirm.width())  // 2,
            pg.y() + (pg.height() - confirm.height()) // 2,
        )

        root = QVBoxLayout(confirm)
        root.setContentsMargins(12, 12, 12, 12)

        frame = QFrame()
        frame.setStyleSheet(f"""
            QFrame {{
                background: {BG};
                border: 1px solid {WARNING}55;
                border-radius: 12px;
            }}
        """)
        f_lay = QVBoxLayout(frame)
        f_lay.setContentsMargins(30, 28, 30, 28)
        f_lay.setSpacing(12)

        icon = QLabel("⚠")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setStyleSheet(f"font-size:40px; color:{WARNING}; background:transparent;")

        title = QLabel("Are you sure?")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"color:{TEXT}; font-size:18px; font-weight:800; background:transparent;")

        sub = QLabel("Ignoring this threat leaves your system exposed.")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub.setStyleSheet(f"color:{TEXT2}; font-size:11px; background:transparent;")

        btns = QHBoxLayout()
        back_btn   = ActionButton("← Go Back",    primary=False)
        ignore_btn = ActionButton("Yes, Ignore",  primary=True, color=DANGER)

        back_btn.clicked.connect(confirm.reject)
        ignore_btn.clicked.connect(lambda: (confirm.accept(), self._on_ignore()))

        btns.addWidget(back_btn,   1)
        btns.addWidget(ignore_btn, 1)

        f_lay.addWidget(icon)
        f_lay.addWidget(title)
        f_lay.addWidget(sub)
        f_lay.addSpacing(8)
        f_lay.addLayout(btns)

        root.addWidget(frame)
        confirm.exec()

    # ── button handlers ───────────────────────────────────────────────────────
    def _on_ignore_click(self):
        self._show_confirm()

    def _on_ignore(self):
        self._decision = "ALLOW"
        self.accept()

    def _on_block(self):
        self._decision = "BLOCK"
        self.accept()

    # ── prevent accidental close with Escape ──────────────────────────────────
    def keyPressEvent(self, e: QKeyEvent):
        if e.key() == Qt.Key.Key_Escape:
            return
        super().keyPressEvent(e)

    def closeEvent(self, e):
        e.ignore()

    # ── fade-in animation ─────────────────────────────────────────────────────
    def _animate_in(self):
        # نستخدم windowOpacity عشان ما يتعارضش مع
        # الـ QGraphicsDropShadowEffect اللي على self._frame
        self.setWindowOpacity(0.0)
        self._anim = QPropertyAnimation(self, b"windowOpacity", self)
        self._anim.setDuration(220)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.start()


# ══════════════════════════════════════════════════════════════════════════════
# AlertManager — نفس الـ interface القديم
# ══════════════════════════════════════════════════════════════════════════════

class AlertManager:
    """
    نفس الـ API القديم — الـ dashboard والـ HIM pipeline بيستدعوا
    trigger_alert() بنفس الطريقة.

    Returns: "BLOCK" أو "ALLOW"
    """

    def __init__(self):
        self._app = QApplication.instance()
        if self._app is None:
            self._app = QApplication(sys.argv)
            self._app.setFont(QFont("Segoe UI", 10))

    def trigger_alert(self,
                      threat_type:    str,
                      severity:       str,
                      description:    str,
                      technical_data: dict = None) -> str:
        """
        بيعرض الـ alert dialog ويوقف حتى المستخدم يقرر.

        Parameters
        ----------
        threat_type    : اسم الهجوم (e.g. "DoS_Hulk")
        severity       : "CRITICAL" | "HIGH" | "MEDIUM"
        description    : وصف مختصر للهجوم
        technical_data : dict بـ keys: proc_id, path, behavior, engine, status

        Returns
        -------
        "BLOCK"  ← المستخدم ضغط Neutralize
        "ALLOW"  ← المستخدم ضغط Ignore وأكّد
        """
        defaults = {
            "proc_id":  "N/A",
            "path":     "Unknown",
            "behavior": "Anomaly Detected",
            "engine":   "XGBoost (CIC-IDS)",
            "status":   "ACTION REQUIRED",
        }
        tech = {**defaults, **(technical_data or {})}

        dialog = ThreatAlertDialog(
            threat_type    = threat_type,
            severity       = severity,
            description    = description,
            technical_data = tech,
        )
        dialog.exec()
        return dialog._decision


# ══════════════════════════════════════════════════════════════════════════════
# Standalone test
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    import sys
    app = QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))

    alert = AlertManager()

    decision = alert.trigger_alert(
        threat_type    = "Port Scanning",
        severity       = "CRITICAL",
        description    = "High-frequency SYN flood detected from 10.0.0.5:54821.",
        technical_data = {
            "proc_id":  "10.0.0.5:54821",
            "path":     "→ 192.168.1.1:80",
            "behavior": "SYN Flood — 14,200 pkts/s",
            "engine":   "XGBoost v2.1  ·  conf=94%",
            "status":   "ACTION REQUIRED",
        }
    )
    print(f"Decision: {decision}")
    sys.exit(0)