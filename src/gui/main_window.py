from __future__ import annotations

import logging
import os
import sys
from datetime import datetime

if __package__ in (None, ""):
    _ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QMainWindow, QPushButton, QStackedWidget, QVBoxLayout, QWidget

from src.gui.backend import AppBackend, BackendSignals, _HIM_AVAILABLE, _KP_AVAILABLE, kp, logger
from src.gui.constants import *
from src.gui.pages.block_rule import BlockRulePage
from src.gui.pages.logs import LogsPage
from src.gui.pages.overview import OverviewPage
from src.gui.pages.protection import ProtectionPage
from src.gui.pages.stream import StreamPage
from src.gui.widgets.ai_sidekick import AISidekick
from src.gui.widgets.common import GlowButton, PulsingDot, SectionHeader, SidebarButton


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("AMTE SecAI  ·  AI-Powered Intrusion Prevention")
        self.resize(1380, 900)
        self.setMinimumSize(1100, 700)
        self.setStyleSheet(f"background-color: {BG};")

        self._signals  = BackendSignals()
        self._backend  = AppBackend(self._signals)
        self._capturing = False

        self._signals.log_received.connect(self._on_log)
        self._signals.attack_detected.connect(self._on_attack)
        self._signals.stats_updated.connect(self._on_stats)
        self._signals.connection_changed.connect(self._on_connection)

        self._build_ui()

        self._poll_timer = QTimer()
        self._poll_timer.timeout.connect(self._poll)
        self._poll_timer.setInterval(POLL_MS)

        self._stats_timer = QTimer()
        self._stats_timer.timeout.connect(self._update_metrics)
        self._stats_timer.start(1000)

    # ── UI construction ──────────────────────────────────────────────────────
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self._build_sidebar(root)
        self._build_content(root)

    def _build_sidebar(self, parent):
        sidebar = QFrame()
        sidebar.setFixedWidth(SIDEBAR_W)
        sidebar.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border-right: 1px solid {BORDER};
            }}
        """)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(16, 28, 16, 24)
        lay.setSpacing(4)

        # Logo
        logo_row = QHBoxLayout()
        self._logo_dot = PulsingDot(DANGER, 8)
        logo_lbl = QLabel("AMTE SecAI")
        logo_lbl.setStyleSheet(f"color:{ACCENT}; font-size:17px; font-weight:800; "
                                f"letter-spacing:1px; background:transparent; border:none;")
        logo_row.addWidget(self._logo_dot)
        logo_row.addSpacing(8)
        logo_row.addWidget(logo_lbl)
        logo_row.addStretch()
        lay.addLayout(logo_row)

        sub = QLabel("Intrusion Prevention System")
        sub.setStyleSheet(f"color:{TEXT3}; font-size:9px; letter-spacing:0.5px; "
                          f"background:transparent; border:none;")
        lay.addWidget(sub)
        lay.addSpacing(20)

        # Connection
        conn_frame = QFrame()
        conn_frame.setStyleSheet(f"background:{BG}; border:1px solid {BORDER}; border-radius:10px;")
        c_lay = QVBoxLayout(conn_frame)
        c_lay.setContentsMargins(12, 10, 12, 10)
        c_lay.setSpacing(8)
        self._conn_lbl = QLabel("● DISCONNECTED")
        self._conn_lbl.setStyleSheet(f"color:{DANGER}; font-size:9px; font-weight:700; "
                                      f"letter-spacing:1.5px; background:transparent; border:none;")
        self._conn_btn = GlowButton("Connect to Driver", ACCENT)
        self._conn_btn.setFixedHeight(30)
        self._conn_btn.clicked.connect(self._toggle_connection)
        c_lay.addWidget(self._conn_lbl)
        c_lay.addWidget(self._conn_btn)
        lay.addWidget(conn_frame)
        lay.addSpacing(20)

        # Nav
        lay.addWidget(SectionHeader("NAVIGATION"))
        lay.addSpacing(4)

        self._nav_btns: dict[str, SidebarButton] = {}
        pages = [
            ("◈", "Overview",    "overview"),
            ("◉", "Live Stream", "stream"),
            ("≡", "Event Logs",  "logs"),
            ("⬡", "Protection",  "protection"),
            ("⛔", "Block Rule",  "block"),
        ]
        for icon, label, key in pages:
            btn = SidebarButton(icon, label)
            btn.clicked.connect(lambda _, k=key: self._switch_page(k))
            self._nav_btns[key] = btn
            lay.addWidget(btn)

        lay.addSpacing(16)

        # AI Sidekick toggle
        ai_btn = GlowButton("🤖  AI Sidekick", PURPLE)
        ai_btn.clicked.connect(self._toggle_sidekick)
        lay.addWidget(ai_btn)

        lay.addStretch()

        # Capture button
        self._stream_btn = QPushButton("▶  Start Capture")
        self._stream_btn.setFixedHeight(40)
        self._stream_btn.setEnabled(False)
        self._stream_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._stream_btn.setStyleSheet(f"""
            QPushButton {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 {ACCENT2}, stop:1 {ACCENT});
                color: {BG}; border: none; border-radius: 10px;
                font-size: 12px; font-weight: 800;
            }}
            QPushButton:hover {{ background: {ACCENT}; }}
            QPushButton:disabled {{ background: {BORDER}; color: {TEXT3}; }}
        """)
        self._stream_btn.clicked.connect(self._toggle_capture)
        lay.addWidget(self._stream_btn)

        # AI status
        ai_row = QHBoxLayout()
        ai_lbl = QLabel("AI Engine:")
        ai_lbl.setStyleSheet(f"color:{TEXT3}; font-size:10px; background:transparent; border:none;")
        self._ai_lbl = QLabel("Ready" if _HIM_AVAILABLE else "Unavailable")
        self._ai_lbl.setStyleSheet(
            f"color:{SUCCESS if _HIM_AVAILABLE else TEXT3}; font-size:10px; "
            f"font-family:{FONT_MONO}; background:transparent; border:none;")
        ai_row.addWidget(ai_lbl)
        ai_row.addStretch()
        ai_row.addWidget(self._ai_lbl)
        lay.addLayout(ai_row)

        parent.addWidget(sidebar)

    def _build_content(self, parent):
        # Wrapper: stack + sidekick panel side by side
        content_w = QWidget()
        content_w.setStyleSheet("background:transparent;")
        c_lay = QHBoxLayout(content_w)
        c_lay.setContentsMargins(0, 0, 0, 0)
        c_lay.setSpacing(0)

        self._stack = QStackedWidget()
        self._stack.setStyleSheet("background:transparent;")

        self._pages = {}
        page_constructors = {
            "overview":   OverviewPage,
            "stream":     StreamPage,
            "logs":       LogsPage,
            "protection": ProtectionPage,
            "block":      BlockRulePage,
        }
        for key, cls in page_constructors.items():
            wrapper = QWidget()
            wrapper.setStyleSheet("background:transparent;")
            w_lay = QVBoxLayout(wrapper)
            w_lay.setContentsMargins(32, 28, 32, 28)
            page = cls()
            if key == "block":
                page.rule_submitted.connect(self._on_manual_rule)
            self._pages[key] = page
            w_lay.addWidget(page)
            self._stack.addWidget(wrapper)

        c_lay.addWidget(self._stack, 1)

        # AI Sidekick panel (right edge)
        self._sidekick = AISidekick(content_w)
        c_lay.addWidget(self._sidekick)

        parent.addWidget(content_w, 1)
        self._switch_page("overview")

    # ── page switching ────────────────────────────────────────────────────────
    def _switch_page(self, key: str):
        idx = list(self._pages.keys()).index(key)
        self._stack.setCurrentIndex(idx)
        for k, btn in self._nav_btns.items():
            btn.setChecked(k == key)
        # page switch — instant (opacity animation removed to avoid QPainter conflicts)
        self._stack.currentWidget().update()

    def _toggle_sidekick(self):
        if self._sidekick.isVisible():
            self._sidekick.hide()
        else:
            self._sidekick.show()

    # ── connection ────────────────────────────────────────────────────────────
    def _toggle_connection(self):
        if self._backend.connected:
            if self._capturing:
                self._toggle_capture()
            self._backend.disconnect_driver()
        else:
            ok, msg = self._backend.connect_driver()
            self._on_log(datetime.now().strftime("%H:%M:%S"), msg,
                         "Info" if ok else "Critical")

    def _on_connection(self, connected: bool):
        if connected:
            self._conn_lbl.setText("● CONNECTED")
            self._conn_lbl.setStyleSheet(
                f"color:{SUCCESS}; font-size:9px; font-weight:700; "
                f"letter-spacing:1.5px; background:transparent; border:none;")
            self._conn_btn._color = DANGER
            self._conn_btn.setText("Disconnect")
            self._conn_btn._refresh_style(False)
            self._stream_btn.setEnabled(True)
            self._logo_dot.set_color(SUCCESS)
            self._pages["overview"].set_status(True)
        else:
            self._conn_lbl.setText("● DISCONNECTED")
            self._conn_lbl.setStyleSheet(
                f"color:{DANGER}; font-size:9px; font-weight:700; "
                f"letter-spacing:1.5px; background:transparent; border:none;")
            self._conn_btn._color = ACCENT
            self._conn_btn.setText("Connect to Driver")
            self._conn_btn._refresh_style(False)
            self._stream_btn.setEnabled(False)
            self._logo_dot.set_color(DANGER)
            self._pages["overview"].set_status(False)

    # ── capture ───────────────────────────────────────────────────────────────
    def _toggle_capture(self):
        if self._capturing:
            self._capturing = False
            self._poll_timer.stop()
            self._backend.stop_capture()
            self._stream_btn.setText("▶  Start Capture")
            self._stream_btn.setStyleSheet(f"""
                QPushButton {{
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 {ACCENT2}, stop:1 {ACCENT});
                    color: {BG}; border:none; border-radius:10px;
                    font-size:12px; font-weight:800;
                }}
                QPushButton:hover {{ background:{ACCENT}; }}
            """)
            self._on_log(datetime.now().strftime("%H:%M:%S"), "Capture stopped", "Warning")
        else:
            self._capturing = True
            self._backend.start_capture()
            self._poll_timer.start()
            self._stream_btn.setText("⏸  Stop Capture")
            self._stream_btn.setStyleSheet(f"""
                QPushButton {{
                    background: {DANGER}22; color:{DANGER};
                    border:1px solid {DANGER}66; border-radius:10px;
                    font-size:12px; font-weight:800;
                }}
                QPushButton:hover {{ background:{DANGER}44; }}
            """)
            self._on_log(datetime.now().strftime("%H:%M:%S"),
                         "Capture started — polling every 50ms", "Info")
            if _HIM_AVAILABLE and self._backend._him_ok:
                self._on_log(datetime.now().strftime("%H:%M:%S"),
                             "AI pipeline active — XGBoost inference every 2s", "Info")

    # ── poll ──────────────────────────────────────────────────────────────────
    def _poll(self):
        if not self._capturing:
            return
        pkts = self._backend.poll_once()
        if pkts:
            self._pages["stream"].add_packets(pkts)

    def _update_metrics(self):
        metrics = self._backend.get_metrics()
        overview = self._pages["overview"]
        for k, v in metrics.items():
            if k in overview.kern_vars:
                overview.kern_vars[k].setText(f"{v:,}")

    # ── signals ───────────────────────────────────────────────────────────────
    def _on_log(self, ts: str, event: str, level: str):
        self._pages["logs"].add_entry(ts, event, level)

    def _on_attack(self, reason: str, src: str, dst: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self._pages["logs"].add_entry(ts, f"[AI BLOCK] {reason}  {src} → {dst}", "Attack")
        self._ai_lbl.setText(f"⚠ {reason}")
        self._ai_lbl.setStyleSheet(
            f"color:{DANGER}; font-size:10px; font-family:{FONT_MONO}; "
            f"background:transparent; border:none;")
        self._sidekick.add_attack_context(reason, src, dst)
        QTimer.singleShot(5000, lambda: (
            self._ai_lbl.setText("Active"),
            self._ai_lbl.setStyleSheet(
                f"color:{SUCCESS}; font-size:10px; font-family:{FONT_MONO}; "
                f"background:transparent; border:none;"),
        ))

    def _on_stats(self, s: dict):
        metrics = self._backend.get_metrics()
        self._pages["overview"].update_stats(s, metrics)

    def _on_manual_rule(self, rule_dict: dict):
        if not _KP_AVAILABLE:
            self._pages["block"].show_result(False, "kernel_panel not available")
            return
        try:
            rule = kp.BlockRuleV1(**{k: rule_dict[k] for k in
                ["ip_version","proto","src_ip","dst_ip","src_port","dst_port","ttl_ms"]})
            ok = self._backend.send_manual_rule(rule)
            if ok:
                self._pages["block"].show_result(
                    True, f"Rule sent — TTL={rule_dict['ttl_ms']}ms")
                ts = datetime.now().strftime("%H:%M:%S")
                self._on_log(ts, f"Manual block rule fired — port {rule_dict['dst_port']} "
                                 f"TTL={rule_dict['ttl_ms']}ms", "Warning")
            else:
                self._pages["block"].show_result(False, "Kernel rejected rule")
        except Exception as e:
            self._pages["block"].show_result(False, str(e))

    def _on_auto_block_from_packet(self, pkt: dict):
        """بيتستدعى من PacketRow._gen_block_rule عبر self.window()."""
        import socket as _sock
        ver = pkt["ver"]
        try:
            src_bytes = (_sock.inet_pton(
                _sock.AF_INET6 if ver == 6 else _sock.AF_INET, pkt["src"]
            ) + b'\x00' * 12)[:16]
            dst_bytes = (_sock.inet_pton(
                _sock.AF_INET6 if ver == 6 else _sock.AF_INET, pkt["dst"]
            ) + b'\x00' * 12)[:16]
            self._on_manual_rule({
                "ip_version": ver, "proto": pkt["proto"],
                "src_ip": src_bytes, "dst_ip": dst_bytes,
                "src_port": pkt["sp"], "dst_port": pkt["dp"],
                "ttl_ms": 60000,
            })
        except Exception as e:
            logger.error("Auto-block from packet failed: %s", e)

    def closeEvent(self, e):
        self._poll_timer.stop()
        self._stats_timer.stop()
        if self._backend.connected:
            self._backend.disconnect_driver()
        e.accept()


# ══════════════════════════════════════════════════════════════════════════════



def main() -> int:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s  %(levelname)-8s  %(message)s")
    app = QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 10))
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
