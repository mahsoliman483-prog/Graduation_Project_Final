from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QFrame, QLineEdit, QComboBox

from ..constants import *
from ..styles import shadow


class BlockRulePage(QWidget):
    rule_submitted = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)

        title = QLabel("INJECT BLOCK RULE")
        title.setStyleSheet(f"color:{DANGER}; font-size:16px; font-weight:700; "
                            f"letter-spacing:1px; background:transparent; border:none;")
        sub = QLabel("Send a manual BlockRuleV1 directly to the kernel via IOCTL_ADD_BLOCK_RULE (0x802)")
        sub.setStyleSheet(f"color:{TEXT2}; font-size:11px; background:transparent; border:none;")
        lay.addWidget(title)
        lay.addWidget(sub)

        form = QFrame()
        form.setStyleSheet(f"background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px;")
        shadow(form, DANGER, radius=16)
        f_lay = QVBoxLayout(form)
        f_lay.setContentsMargins(24, 20, 24, 20)
        f_lay.setSpacing(14)

        def field_row(label, placeholder, default=""):
            r = QHBoxLayout()
            l = QLabel(label)
            l.setFixedWidth(150)
            l.setStyleSheet(f"color:{TEXT2}; font-size:11px; font-weight:600; "
                            f"letter-spacing:0.5px; background:transparent; border:none;")
            e = QLineEdit()
            e.setPlaceholderText(placeholder)
            e.setText(default)
            e.setStyleSheet(f"""
                QLineEdit {{
                    background:{BG2}; color:{TEXT};
                    border:1px solid {BORDER}; border-radius:8px;
                    padding:7px 10px; font-size:12px; font-family:{FONT_MONO};
                }}
                QLineEdit:focus {{ border-color:{ACCENT}; }}
            """)
            r.addWidget(l); r.addWidget(e, 1)
            return r, e

        def combo_row(label, options, default=0):
            r = QHBoxLayout()
            l = QLabel(label)
            l.setFixedWidth(150)
            l.setStyleSheet(f"color:{TEXT2}; font-size:11px; font-weight:600; "
                            f"background:transparent; border:none;")
            c = QComboBox()
            c.addItems(options)
            c.setCurrentIndex(default)
            c.setStyleSheet(f"""
                QComboBox {{
                    background:{BG2}; color:{TEXT};
                    border:1px solid {BORDER}; border-radius:8px;
                    padding:7px 10px; font-size:12px;
                }}
                QComboBox:focus {{ border-color:{ACCENT}; }}
                QComboBox QAbstractItemView {{
                    background:{SURFACE3}; color:{TEXT};
                    border:1px solid {BORDER};
                    selection-background-color:{ACCENT}22;
                }}
            """)
            r.addWidget(l); r.addWidget(c, 1)
            return r, c

        r1, self.ipver_cb   = combo_row("IP Version",      ["IPv4", "IPv6"])
        r2, self.proto_cb   = combo_row("Protocol",        ["TCP (6)", "UDP (17)", "ICMP (1)", "Any (0)"])
        r3, self.src_ip_e   = field_row("Source IP",       "0.0.0.0 = any", "0.0.0.0")
        r4, self.dst_ip_e   = field_row("Destination IP",  "0.0.0.0 = any", "0.0.0.0")
        r5, self.src_port_e = field_row("Source Port",     "0 = any", "0")
        r6, self.dst_port_e = field_row("Dest Port",       "e.g. 443", "443")
        r7, self.ttl_e      = field_row("TTL (ms)",        "e.g. 10000", "10000")

        for r in [r1, r2, r3, r4, r5, r6, r7]:
            f_lay.addLayout(r)

        lay.addWidget(form)

        self.status_lbl = QLabel("")
        self.status_lbl.setStyleSheet(
            f"color:{SUCCESS}; font-size:11px; font-family:{FONT_MONO}; "
            f"background:transparent; border:none;")
        lay.addWidget(self.status_lbl)

        fire_btn = QPushButton("⛔   FIRE IOCTL RULE  →  KERNEL")
        fire_btn.setFixedHeight(48)
        fire_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        fire_btn.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 #280008, stop:1 #180006);
                color: {DANGER};
                border: 1px solid {DANGER}66;
                border-radius: 10px;
                font-size: 13px; font-weight: 700; letter-spacing: 1.5px;
            }}
            QPushButton:hover {{
                background: {DANGER}22;
                border-color: {DANGER};
            }}
            QPushButton:pressed {{ background: {DANGER}33; }}
        """)
        fire_btn.clicked.connect(self._fire)
        lay.addWidget(fire_btn)
        lay.addStretch()

    def _fire(self):
        import socket as _sock
        ver   = 4 if self.ipver_cb.currentText() == "IPv4" else 6
        proto = {"TCP (6)": 6, "UDP (17)": 17, "ICMP (1)": 1, "Any (0)": 0}.get(
            self.proto_cb.currentText(), 6)

        def parse_ip(t):
            t = t.strip()
            if not t or t in ("0.0.0.0", "::", "any", ""):
                return b'\x00' * 16
            af = _sock.AF_INET if ver == 4 else _sock.AF_INET6
            try:
                return (_sock.inet_pton(af, t) + b'\x00' * 12)[:16]
            except Exception:
                raise ValueError(f"Invalid IP: {t}")

        try:
            src_ip   = parse_ip(self.src_ip_e.text())
            dst_ip   = parse_ip(self.dst_ip_e.text())
            src_port = int(self.src_port_e.text() or "0")
            dst_port = int(self.dst_port_e.text() or "0")
            ttl_ms   = int(self.ttl_e.text() or "10000")
        except ValueError as e:
            self.show_result(False, str(e))
            return

        self.rule_submitted.emit({
            "ip_version": ver, "proto": proto,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": src_port, "dst_port": dst_port,
            "ttl_ms": ttl_ms,
        })

    def show_result(self, ok: bool, msg: str):
        color = SUCCESS if ok else DANGER
        icon  = "✓" if ok else "✗"
        self.status_lbl.setStyleSheet(
            f"color:{color}; font-size:11px; font-family:{FONT_MONO}; "
            f"background:transparent; border:none;")
        self.status_lbl.setText(f"{icon}  {msg}")


# ══════════════════════════════════════════════════════════════════════════════
# MAIN WINDOW
# ══════════════════════════════════════════════════════════════════════════════
