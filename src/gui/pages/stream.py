from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, QSplitter

from ..constants import *
from ..widgets.packet_widgets import PacketInspector, PacketRow


class StreamPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        main_lay = QVBoxLayout(self)
        main_lay.setContentsMargins(0, 0, 0, 0)
        main_lay.setSpacing(12)

        # header
        hdr = QHBoxLayout()
        title = QLabel("LIVE PACKET STREAM")
        title.setStyleSheet(f"color:{TEXT}; font-size:16px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
        self.counter = QLabel("0 packets")
        self.counter.setStyleSheet(f"color:{TEXT2}; font-size:11px; "
                                   f"font-family:{FONT_MONO}; background:transparent; border:none;")
        hdr.addWidget(title)
        hdr.addStretch()
        hdr.addWidget(self.counter)
        main_lay.addLayout(hdr)

        # column headers
        col_hdr = QFrame()
        col_hdr.setStyleSheet(f"background:{SURFACE2}; border-radius:6px;")
        col_hdr.setFixedHeight(28)
        ch_lay = QHBoxLayout(col_hdr)
        ch_lay.setContentsMargins(10, 0, 10, 0)
        ch_lay.setSpacing(0)
        for t, w in [("TIMESTAMP", 84), ("VER", 28), ("PROTO", 48), ("SRC IP", 132),
                     ("SPORT", 54), ("DST IP", 132), ("DPORT", 54),
                     ("LEN", 56), ("DIR", 58), ("FLAGS", 110)]:
            l = QLabel(t)
            l.setFixedWidth(w)
            l.setStyleSheet(f"color:{TEXT3}; font-size:9px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
            ch_lay.addWidget(l)
        ch_lay.addStretch()
        main_lay.addWidget(col_hdr)

        # splitter: packet list | inspector
        self._splitter = QSplitter(Qt.Orientation.Horizontal)
        self._splitter.setStyleSheet("QSplitter::handle { background: transparent; }")

        self._pkt_widget = QWidget()
        self._pkt_widget.setStyleSheet("background:transparent;")
        pkt_outer = QVBoxLayout(self._pkt_widget)
        pkt_outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(f"""
            QScrollArea {{ border:none; background:transparent; }}
            QScrollBar:vertical {{ background:{BG2}; width:5px; border:none; }}
            QScrollBar::handle:vertical {{ background:{BORDER2}; border-radius:2px; }}
            QScrollBar::handle:vertical:hover {{ background:{TEXT3}; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height:0; }}
        """)
        self.pkt_container = QWidget()
        self.pkt_container.setStyleSheet("background:transparent;")
        self.pkt_layout = QVBoxLayout(self.pkt_container)
        self.pkt_layout.setContentsMargins(0, 0, 0, 0)
        self.pkt_layout.setSpacing(1)
        self.pkt_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        scroll.setWidget(self.pkt_container)
        pkt_outer.addWidget(scroll)

        self._inspector = PacketInspector()
        # وصّل الـ close signal للـ splitter مش لـ hide
        self._inspector.close_requested.connect(self._close_inspector)
        self._splitter.addWidget(self._pkt_widget)
        self._splitter.addWidget(self._inspector)
        # Inspector مخفي في البداية بـ splitter size = 0 (مش hide/show)
        self._splitter.setSizes([1, 0])
        self._inspector_open = False
        main_lay.addWidget(self._splitter, 1)

        self._count = 0

    def add_packets(self, pkts: list):
        for p in pkts:
            row = PacketRow(p)
            row.inspect_requested.connect(self._show_inspector)
            self.pkt_layout.insertWidget(0, row)
            self._count += 1
        while self.pkt_layout.count() > 300:
            item = self.pkt_layout.takeAt(self.pkt_layout.count() - 1)
            if item and item.widget():
                item.widget().deleteLater()
        self.counter.setText(f"{self._count:,} packets")

    def _show_inspector(self, pkt: dict):
        """يفتح الـ inspector بـ animation ويعبيه ببيانات الـ packet."""
        self._inspector.show_packet(pkt)
        if not self._inspector_open:
            self._inspector_open = True
            # animate splitter open
            total = self._splitter.width()
            self._splitter.setSizes([max(400, total - 340), 340])

    def _close_inspector(self):
        """يغلق الـ inspector بـ splitter setSizes."""
        self._inspector_open = False
        self._splitter.setSizes([1, 0])

    def clear(self):
        while self.pkt_layout.count():
            item = self.pkt_layout.takeAt(0)
            if item and item.widget():
                item.widget().deleteLater()
        self._count = 0
        self.counter.setText("0 packets")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: EVENT LOGS (expandable)
# ══════════════════════════════════════════════════════════════════════════════
