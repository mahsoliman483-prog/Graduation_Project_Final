from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal, QPoint
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QApplication, QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QMenu, QScrollArea, QWidget

from ..constants import *
from .common import Divider


class PacketRow(QFrame):
    _PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
    _FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
              (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]

    inspect_requested = pyqtSignal(dict)  # بيبعث الـ pkt للـ inspector

    def __init__(self, pkt: dict):
        super().__init__()
        self._pkt = pkt
        self._selected = False
        proto   = pkt["proto"]
        pname   = self._PROTO.get(proto, str(proto))
        dirn    = pkt["dir"]
        border  = {"TCP": ACCENT, "UDP": SUCCESS, "ICMP": WARNING}.get(pname, TEXT3)

        self._border_color = border
        self._normal_style()
        self.setFixedHeight(34)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._show_context)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 0, 10, 0)
        lay.setSpacing(0)

        def cell(txt, w, color=TEXT2, mono=False,
                 align=Qt.AlignmentFlag.AlignLeft):
            l = QLabel(str(txt))
            l.setFixedWidth(w)
            ff = FONT_MONO if mono else FONT_UI
            l.setStyleSheet(f"color:{color}; font-size:11px; "
                            f"font-family:{ff}; background:transparent; border:none;")
            l.setAlignment(align | Qt.AlignmentFlag.AlignVCenter)
            return l

        flags_str = "|".join(n for m, n in self._FLAGS if pkt["flags"] & m) or "—"
        dir_str   = "↓ IN" if dirn == 1 else "↑ OUT"
        dir_col   = SUCCESS if dirn == 1 else WARNING

        lay.addWidget(cell(pkt["ts"],          84,  TEXT3, mono=True))
        lay.addWidget(cell(f"v{pkt['ver']}",   28,  TEXT3))
        lay.addWidget(cell(pname,              48,  border))
        lay.addWidget(cell(pkt["src"],        132,  TEXT2, mono=True))
        lay.addWidget(cell(f":{pkt['sp']}",    54,  TEXT3, mono=True))
        lay.addWidget(cell(pkt["dst"],        132,  TEXT2, mono=True))
        lay.addWidget(cell(f":{pkt['dp']}",    54,  TEXT3, mono=True))
        lay.addWidget(cell(f"{pkt['len']}B",   56,  TEXT2, mono=True,
                           align=Qt.AlignmentFlag.AlignRight))
        lay.addWidget(cell(dir_str,            58,  dir_col,
                           align=Qt.AlignmentFlag.AlignCenter))
        lay.addWidget(cell(flags_str,         110,  TEXT3))
        lay.addStretch()

    def _normal_style(self):
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border-left: 2px solid {self._border_color};
                border-radius: 4px;
                margin: 1px 0;
            }}
            QFrame:hover {{ background: {SURFACE2}; }}
        """)

    def _selected_style(self):
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE3};
                border: 1px solid {self._border_color};
                border-left: 3px solid {self._border_color};
                border-radius: 4px;
                margin: 1px 0;
            }}
        """)

    def mousePressEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            self._selected = not self._selected
            if self._selected:
                self._selected_style()
                self.inspect_requested.emit(self._pkt)
            else:
                self._normal_style()
        super().mousePressEvent(e)

    def _show_context(self, pos: QPoint):
        """Right-click context menu."""
        menu = QMenu(self)
        menu.setStyleSheet(f"""
            QMenu {{
                background: {SURFACE3}; border: 1px solid {BORDER2};
                border-radius: 8px; padding: 4px;
                color: {TEXT}; font-size: 12px;
            }}
            QMenu::item {{ padding: 8px 20px; border-radius: 4px; }}
            QMenu::item:selected {{ background: {ACCENT}22; color: {ACCENT}; }}
            QMenu::separator {{ background: {BORDER}; height: 1px; margin: 4px 8px; }}
        """)
        p = self._pkt
        a1 = QAction(f"Copy Source IP  —  {p['src']}", menu)
        a2 = QAction(f"Copy Dest IP  —  {p['dst']}", menu)
        a3 = QAction(f"Inspect Packet", menu)
        menu.addSeparator()
        a4 = QAction(f"Generate Block Rule from this packet", menu)
        menu.addAction(a1); menu.addAction(a2); menu.addAction(a3)
        menu.addSeparator(); menu.addAction(a4)

        a1.triggered.connect(lambda: QApplication.clipboard().setText(p['src']))
        a2.triggered.connect(lambda: QApplication.clipboard().setText(p['dst']))
        a3.triggered.connect(lambda: self.inspect_requested.emit(p))
        a4.triggered.connect(lambda: self._gen_block_rule(p))

        menu.exec(self.mapToGlobal(pos))

    def _gen_block_rule(self, p):
        """يعمل block rule تلقائياً من بيانات الـ packet."""
        from PyQt6.QtWidgets import QMessageBox
        msg = QMessageBox(self.window())
        msg.setWindowTitle("Generate Block Rule")
        msg.setText(f"Block all traffic from:\n{p['src']}:{p['sp']} → {p['dst']}:{p['dp']}\nProtocol: {p['proto']}\nTTL: 60,000ms")
        msg.setStandardButtons(
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel)
        msg.setStyleSheet(f"background:{SURFACE3}; color:{TEXT};")
        if msg.exec() == QMessageBox.StandardButton.Yes:
            # إرسال للـ MainWindow عبر signal chain
            self.window()._on_auto_block_from_packet(p)


class PacketInspector(QFrame):
    """
    Side panel بيظهر تفاصيل الـ packet المختار.
    يتفتح على يمين الـ stream عبر QSplitter.
    """
    # signal للـ StreamPage عشان يعمل setSizes عند الإغلاق
    close_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        # مش بنعمل setFixedWidth هنا — الـ splitter هو اللي بيتحكم في العرض
        self.setMinimumWidth(0)
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border-left: 1px solid {BORDER2};
                border-radius: 0;
            }}
        """)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        hdr = QHBoxLayout()
        t = QLabel("PACKET INSPECTOR")
        t.setStyleSheet(f"color:{ACCENT}; font-size:10px; font-weight:700; "
                        f"letter-spacing:2px; background:transparent; border:none;")
        self._close_btn = QPushButton("✕")
        self._close_btn.setFixedSize(24, 24)
        self._close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._close_btn.setStyleSheet(f"""
            QPushButton {{
                color:{TEXT2}; background:transparent;
                border:1px solid {BORDER}; border-radius:5px; font-size:11px;
            }}
            QPushButton:hover {{ color:{DANGER}; border-color:{DANGER}; }}
        """)
        hdr.addWidget(t)
        hdr.addStretch()
        hdr.addWidget(self._close_btn)
        lay.addLayout(hdr)
        lay.addWidget(Divider())

        # Scroll area للـ body عشان لو فيه محتوى كتير ميتقطعش
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(f"""
            QScrollArea {{ border:none; background:transparent; }}
            QScrollBar:vertical {{ background:{BG2}; width:4px; border:none; }}
            QScrollBar::handle:vertical {{ background:{BORDER2}; border-radius:2px; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height:0; }}
        """)
        self._body_widget = QWidget()
        self._body_widget.setStyleSheet("background:transparent;")
        self._body = QVBoxLayout(self._body_widget)
        self._body.setSpacing(8)
        self._body.setContentsMargins(0, 4, 0, 4)
        self._body.addStretch()
        scroll.setWidget(self._body_widget)
        lay.addWidget(scroll, 1)

        # بنوصّل الـ close button للـ signal مش لـ hide مباشرة
        self._close_btn.clicked.connect(self.close_requested.emit)

    def show_packet(self, pkt: dict):
        # مسح كل الـ widgets القديمة من الـ body (ما عدا الـ stretch الأخير)
        while self._body.count() > 1:
            item = self._body.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                # مسح الـ layout وكل اللي جوه
                sub = item.layout()
                while sub.count():
                    sub_item = sub.takeAt(0)
                    if sub_item.widget():
                        sub_item.widget().deleteLater()

        _PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
        _FLAGS = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
                  (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]

        proto_name = _PROTO.get(pkt["proto"], str(pkt["proto"]))
        flags_str  = "|".join(n for m, n in _FLAGS if pkt["flags"] & m) or "NONE"

        # حساب الـ proto color
        proto_color = {6: ACCENT, 17: SUCCESS, 1: WARNING}.get(pkt["proto"], TEXT2)
        dir_color   = SUCCESS if pkt.get("dir", 0) == 1 else WARNING
        dir_txt     = "INBOUND ↓" if pkt.get("dir", 0) == 1 else "OUTBOUND ↑"

        fields = [
            ("Timestamp",   pkt["ts"],                     TEXT2),
            ("IP Version",  f"IPv{pkt['ver']}",            TEXT2),
            ("Protocol",    f"{proto_name} ({pkt['proto']})", proto_color),
            ("Source",      f"{pkt['src']}:{pkt['sp']}",   TEXT),
            ("Destination", f"{pkt['dst']}:{pkt['dp']}",   TEXT),
            ("Wire Length", f"{pkt['len']} bytes",         TEXT2),
            ("Direction",   dir_txt,                       dir_color),
            ("TCP Flags",   flags_str,                     ACCENT if flags_str != "NONE" else TEXT3),
        ]

        insert_pos = 0  # نضيف قبل الـ stretch
        for label, value, color in fields:
            row_w = QWidget()
            row_w.setStyleSheet("background:transparent;")
            row_l = QHBoxLayout(row_w)
            row_l.setContentsMargins(0, 2, 0, 2)
            row_l.setSpacing(8)
            l = QLabel(label)
            l.setFixedWidth(90)
            l.setStyleSheet(f"color:{TEXT3}; font-size:10px; letter-spacing:0.5px; "
                            f"background:transparent; border:none;")
            v = QLabel(value)
            v.setStyleSheet(f"color:{color}; font-size:11px; font-family:{FONT_MONO}; "
                            f"font-weight:{'600' if color != TEXT2 else '400'}; "
                            f"background:transparent; border:none;")
            v.setWordWrap(True)
            row_l.addWidget(l)
            row_l.addWidget(v, 1)
            self._body.insertWidget(insert_pos, row_w)
            insert_pos += 1

        # Divider
        div = Divider()
        self._body.insertWidget(insert_pos, div)
        insert_pos += 1

        # HEX DUMP section
        hex_title = QLabel("HEX DUMP")
        hex_title.setStyleSheet(f"color:{TEXT3}; font-size:9px; letter-spacing:2px; "
                                f"font-weight:700; background:transparent; border:none;")
        self._body.insertWidget(insert_pos, hex_title)
        insert_pos += 1

        hex_area = QLabel(
            "45 00 00 3c  1c 46 40 00  40 06 00 00\n"
            "c0 a8 84 80  12 61 24 17  01 bb f0 a7\n"
            "-- -- -- -- -- -- -- -- -- -- -- -- --\n"
            "(Full payload when driver exposes\nraw frame buffer)"
        )
        hex_area.setStyleSheet(f"""
            color:{TEXT3}; font-size:10px; font-family:{FONT_MONO};
            background:{BG2}; padding:10px; border-radius:6px;
            border:1px solid {BORDER}; line-height:160%;
        """)
        hex_area.setWordWrap(True)
        self._body.insertWidget(insert_pos, hex_area)
        insert_pos += 1

        # Copy buttons row
        btn_row = QWidget()
        btn_row.setStyleSheet("background:transparent;")
        btn_lay = QHBoxLayout(btn_row)
        btn_lay.setContentsMargins(0, 4, 0, 0)
        btn_lay.setSpacing(8)
        for lbl, val in [("Copy Src", f"{pkt['src']}:{pkt['sp']}"),
                          ("Copy Dst", f"{pkt['dst']}:{pkt['dp']}")]:
            b = QPushButton(lbl)
            b.setFixedHeight(26)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setStyleSheet(f"""
                QPushButton {{
                    background:{ACCENT}18; color:{ACCENT};
                    border:1px solid {ACCENT}44; border-radius:5px;
                    font-size:10px; font-weight:600;
                }}
                QPushButton:hover {{ background:{ACCENT}33; }}
            """)
            _v = val  # capture
            b.clicked.connect(lambda _, v=_v: QApplication.clipboard().setText(v))
            btn_lay.addWidget(b)
        btn_lay.addStretch()
        self._body.insertWidget(insert_pos, btn_row)


# ══════════════════════════════════════════════════════════════════════════════
# EXPANDABLE LOG ENTRY
# ══════════════════════════════════════════════════════════════════════════════
