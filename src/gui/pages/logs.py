from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea

from ..constants import *
from ..widgets.common import GlowButton
from ..widgets.log_widgets import LogEntryWidget


class LogsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        hdr = QHBoxLayout()
        title = QLabel("SECURITY EVENT LOG")
        title.setStyleSheet(f"color:{TEXT}; font-size:16px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
        hint = QLabel("Click any row to expand details")
        hint.setStyleSheet(f"color:{TEXT3}; font-size:10px; background:transparent; border:none;")
        clear_btn = GlowButton("Clear", DANGER)
        clear_btn.setFixedWidth(80)
        clear_btn.clicked.connect(self.clear)
        hdr.addWidget(title)
        hdr.addSpacing(12)
        hdr.addWidget(hint)
        hdr.addStretch()
        hdr.addWidget(clear_btn)
        lay.addLayout(hdr)

        col_hdr = QFrame()
        col_hdr.setStyleSheet(f"background:{SURFACE2}; border-radius:6px;")
        col_hdr.setFixedHeight(28)
        ch_lay = QHBoxLayout(col_hdr)
        ch_lay.setContentsMargins(12, 0, 12, 0)
        ch_lay.setSpacing(12)
        for t in ["TIME", "EVENT", "LEVEL"]:
            l = QLabel(t)
            l.setStyleSheet(f"color:{TEXT3}; font-size:9px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
            ch_lay.addWidget(l)
            if t == "EVENT": ch_lay.addStretch()
        lay.addWidget(col_hdr)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(f"""
            QScrollArea {{ border:none; background:transparent; }}
            QScrollBar:vertical {{ background:{BG2}; width:5px; border:none; }}
            QScrollBar::handle:vertical {{ background:{BORDER2}; border-radius:2px; }}
            QScrollBar::handle:vertical:hover {{ background:{TEXT3}; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height:0; }}
        """)
        self.log_container = QWidget()
        self.log_container.setStyleSheet("background:transparent;")
        self.log_layout = QVBoxLayout(self.log_container)
        self.log_layout.setContentsMargins(0, 0, 0, 0)
        self.log_layout.setSpacing(2)
        self.log_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        scroll.setWidget(self.log_container)
        lay.addWidget(scroll, 1)

    def add_entry(self, ts: str, event: str, level: str, animate: bool = True):
        row = LogEntryWidget(ts, event, level)
        self.log_layout.insertWidget(0, row)
        while self.log_layout.count() > 300:
            item = self.log_layout.takeAt(self.log_layout.count() - 1)
            if item and item.widget():
                item.widget().deleteLater()

    def clear(self):
        while self.log_layout.count():
            item = self.log_layout.takeAt(0)
            if item and item.widget():
                item.widget().deleteLater()


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: PROTECTION
# ══════════════════════════════════════════════════════════════════════════════
