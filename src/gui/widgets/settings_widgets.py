from __future__ import annotations

from PyQt6.QtCore import QPoint, Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton

from ..constants import *
from ..styles import shadow
from .common import Divider, ModernToggle


class SettingRow(QFrame):
    """
    Protection toggle row بـ:
    - animated toggle
    - ⓘ info button بيفتح tooltip تفصيلي
    """
    # dict: name → (if_enabled, if_disabled, perf_impact, security_benefit)
    _INFO = {
        "Deep Packet Inspection": (
            "Analyzes every flow — catches anomalies in packet structure.",
            "Flow analysis disabled — only IP/port blocking.",
            "Low — runs in Python thread, ~2% CPU.",
            "High — detects protocol-level evasion.",
        ),
        "XGBoost AI Engine": (
            "15-class ML classifier runs every 2 seconds on finished flows.",
            "No AI detection — only manual rules active.",
            "Medium — XGBoost inference ~10ms per 100 flows.",
            "Critical — core detection capability.",
        ),
        "Kernel-Level Hooks (WFP)": (
            "Blocks packets in Ring 0 before they reach any user-space process.",
            "Blocking disabled — detection only, no enforcement.",
            "Negligible — kernel callback overhead < 1µs per packet.",
            "Critical — only layer that actually stops traffic.",
        ),
        "Flow Table Tracking": (
            "Reconstructs bidirectional flows for feature extraction.",
            "AI engine will have no data to analyze.",
            "Low — ~50MB RAM for 100K concurrent flows.",
            "Essential — required by XGBoost AI Engine.",
        ),
        "Auto-Block on Detection": (
            "Rules sent to kernel immediately without any user prompt.",
            "Alert dialog shown — human confirms each block.",
            "None.",
            "High automation — no human latency.",
        ),
        "Alert Popups": (
            "Dialog shown for each threat requiring Block / Ignore decision.",
            "Threats silently logged with no popup.",
            "None.",
            "Gives operator full control per-threat.",
        ),
        "Session Logging": (
            "All events written to logs/secai_DATE.log.",
            "No persistent log file created.",
            "Negligible — async file I/O.",
            "Audit trail for incident response.",
        ),
    }

    def __init__(self, title: str, desc: str, checked: bool = True):
        super().__init__()
        self._title = title
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border: 1px solid {BORDER};
                border-radius: 12px;
            }}
            QFrame:hover {{ border-color: {ACCENT}44; background: {SURFACE2}; }}
        """)
        self.setFixedHeight(74)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(20, 12, 20, 12)
        lay.setSpacing(12)

        txt = QVBoxLayout()
        txt.setSpacing(3)
        t = QLabel(title)
        t.setStyleSheet(f"color:{TEXT}; font-size:13px; font-weight:600; background:transparent; border:none;")
        d = QLabel(desc)
        d.setStyleSheet(f"color:{TEXT2}; font-size:11px; background:transparent; border:none;")
        txt.addWidget(t)
        txt.addWidget(d)

        # ⓘ info button
        info_btn = QPushButton("ⓘ")
        info_btn.setFixedSize(28, 28)
        info_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        info_btn.setStyleSheet(f"""
            QPushButton {{
                color:{TEXT3}; background:transparent;
                border:1px solid {BORDER}; border-radius:6px;
                font-size:13px;
            }}
            QPushButton:hover {{ color:{ACCENT}; border-color:{ACCENT}; }}
        """)
        info_btn.clicked.connect(self._show_info)

        self.toggle = ModernToggle(checked=checked)

        lay.addLayout(txt, 1)
        lay.addWidget(info_btn)
        lay.addWidget(self.toggle)

    def _show_info(self):
        info = self._INFO.get(self._title)
        if not info:
            return
        enabled, disabled, perf, security = info

        popup = QFrame(self.window(), Qt.WindowType.Popup)
        popup.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE3};
                border: 1px solid {ACCENT}55;
                border-radius: 12px;
            }}
        """)
        shadow(popup, ACCENT, radius=24)
        popup.setFixedWidth(380)

        lay = QVBoxLayout(popup)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        title = QLabel(self._title.upper())
        title.setStyleSheet(f"color:{ACCENT}; font-size:11px; font-weight:700; "
                            f"letter-spacing:1.5px; background:transparent; border:none;")
        lay.addWidget(title)
        lay.addWidget(Divider())

        rows = [
            ("If enabled:",  enabled,   SUCCESS),
            ("If disabled:", disabled,  WARNING),
            ("Perf impact:", perf,      TEXT2),
            ("Security:",    security,  ACCENT),
        ]
        for lbl, val, col in rows:
            r = QHBoxLayout()
            l = QLabel(lbl)
            l.setFixedWidth(90)
            l.setStyleSheet(f"color:{TEXT3}; font-size:10px; font-weight:700; "
                            f"letter-spacing:0.5px; background:transparent; border:none;")
            v = QLabel(val)
            v.setStyleSheet(f"color:{col}; font-size:11px; background:transparent; border:none;")
            v.setWordWrap(True)
            r.addWidget(l)
            r.addWidget(v, 1)
            lay.addLayout(r)

        # position
        global_pos = self.mapToGlobal(QPoint(0, self.height() + 4))
        popup.move(global_pos)
        popup.show()
        popup.adjustSize()


# ══════════════════════════════════════════════════════════════════════════════
# SYSTEM HEALTH MONITOR
# ══════════════════════════════════════════════════════════════════════════════
