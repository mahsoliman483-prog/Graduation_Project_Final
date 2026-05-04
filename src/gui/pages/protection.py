from __future__ import annotations

from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame

from ..constants import *
from ..styles import shadow
from ..widgets.common import SectionHeader
from ..widgets.settings_widgets import SettingRow


class ProtectionPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        title = QLabel("PROTECTION SETTINGS")
        title.setStyleSheet(f"color:{TEXT}; font-size:16px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
        lay.addWidget(title)

        lay.addWidget(SectionHeader("DETECTION ENGINES"))
        for t, d, c in [
            ("Deep Packet Inspection",  "Analyzes every network flow using CIC-IDS features", True),
            ("XGBoost AI Engine",       "15-class ML attack classification (CIC-IDS2017/2018)", True),
            ("Kernel-Level Hooks (WFP)","Ring 0 packet blocking via Windows Filtering Platform", True),
            ("Flow Table Tracking",     "Bidirectional flow reconstruction — 10s / 60s timeouts", True),
        ]:
            lay.addWidget(SettingRow(t, d, c))

        lay.addWidget(SectionHeader("RESPONSE ACTIONS"))
        for t, d, c in [
            ("Auto-Block on Detection", "Send BlockRuleV1 to kernel without confirmation", False),
            ("Alert Popups",            "Show threat dialog for manual Block / Ignore decision", True),
            ("Session Logging",         "Persist all events to logs/secai_DATE.log", True),
        ]:
            lay.addWidget(SettingRow(t, d, c))

        lay.addWidget(SectionHeader("THRESHOLD CONFIGURATION"))
        thresh = QFrame()
        thresh.setStyleSheet(f"background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px;")
        shadow(thresh, BORDER, radius=12)
        t_lay = QVBoxLayout(thresh)
        t_lay.setContentsMargins(20, 16, 20, 16)
        t_lay.setSpacing(10)
        for label, value, color in [
            ("AI Confidence Threshold", "80%",  ACCENT),
            ("Inactive Flow Timeout",   "10 s",  TEXT2),
            ("Active Flow Timeout",     "60 s",  TEXT2),
            ("AI Batch Interval",       "2 s",   TEXT2),
        ]:
            r = QHBoxLayout()
            l = QLabel(label)
            l.setStyleSheet(f"color:{TEXT2}; font-size:12px; background:transparent; border:none;")
            v = QLabel(value)
            v.setStyleSheet(f"color:{color}; font-size:13px; font-weight:700; "
                            f"font-family:{FONT_MONO}; background:transparent; border:none;")
            r.addWidget(l); r.addStretch(); r.addWidget(v)
            t_lay.addLayout(r)
        lay.addWidget(thresh)
        lay.addStretch()


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: BLOCK RULE
# ══════════════════════════════════════════════════════════════════════════════
