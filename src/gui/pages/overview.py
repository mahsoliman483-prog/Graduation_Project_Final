from __future__ import annotations

import psutil

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame

from ..constants import *
from ..styles import shadow
from ..widgets.common import ModernToggle, PulsingDot, SectionHeader, Divider
from ..widgets.health import HealthBar
from ..widgets.stat_card import DrillDownOverlay, StatCard


class OverviewPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setStyleSheet("background:transparent;")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(18)

        # ── hero banner ─────────────────────────────────────────────────
        self.hero = QFrame()
        self.hero.setFixedHeight(116)
        self.hero.setStyleSheet(f"""
            QFrame {{
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 #001822, stop:1 #000E18);
                border: 1px solid {ACCENT}44;
                border-radius: 16px;
            }}
        """)
        shadow(self.hero, ACCENT, radius=24)
        h_lay = QHBoxLayout(self.hero)
        h_lay.setContentsMargins(28, 0, 28, 0)
        h_lay.setSpacing(16)

        # SVG-style shield icon (drawn via QLabel with rich HTML)
        shield = QLabel()
        shield.setFixedSize(60, 60)
        shield.setStyleSheet("background:transparent; border:none;")
        shield.setText("🛡")
        shield.setAlignment(Qt.AlignmentFlag.AlignCenter)
        shield.setStyleSheet(f"font-size:40px; background:transparent; border:none;")

        hero_txt = QVBoxLayout()
        hero_txt.setSpacing(4)
        self.hero_title = QLabel("SYSTEM SECURE")
        self.hero_title.setStyleSheet(
            f"color:{ACCENT}; font-size:20px; font-weight:800; "
            f"letter-spacing:4px; background:transparent; border:none;")
        self.hero_sub = QLabel("Real-time AI protection active  ·  All systems nominal")
        self.hero_sub.setStyleSheet(
            f"color:{TEXT2}; font-size:11px; background:transparent; border:none;")
        hero_txt.addWidget(self.hero_title)
        hero_txt.addWidget(self.hero_sub)

        self.hero_dot = PulsingDot(SUCCESS, 14)

        h_lay.addWidget(shield)
        h_lay.addLayout(hero_txt, 1)
        h_lay.addWidget(self.hero_dot)
        lay.addWidget(self.hero)

        # ── stat cards (4 across) ────────────────────────────────────────
        cards_lay = QHBoxLayout()
        cards_lay.setSpacing(12)
        self.cards = {
            "pkts":    StatCard("Packets",        "0", ACCENT,   "⬡"),
            "flows":   StatCard("Flows",           "0", ACCENT_G, "⬡"),
            "attacks": StatCard("Attacks Blocked", "0", DANGER,   "⛔"),
            "pps":     StatCard("Packets / sec",   "0", WARNING,  "⚡"),
        }
        for key, card in self.cards.items():
            card.clicked.connect(lambda k=key: self._show_drill(k))
            cards_lay.addWidget(card)
        lay.addLayout(cards_lay)
        self._drill_overlay = None  # current drill-down overlay

        # ── second row: modules + ring buffer + health ───────────────────
        row2 = QHBoxLayout()
        row2.setSpacing(12)

        # Active modules
        mod_frame = QFrame()
        mod_frame.setStyleSheet(f"background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px;")
        shadow(mod_frame, BORDER, radius=12)
        mod_lay = QVBoxLayout(mod_frame)
        mod_lay.setContentsMargins(20, 16, 20, 16)
        mod_lay.setSpacing(10)
        mod_lay.addWidget(SectionHeader("ACTIVE MODULES"))
        mod_lay.addWidget(Divider())
        self.toggles = {}
        for name, on in [("Real-Time AI Engine", True), ("Flow Analysis (HIM)", True),
                          ("Kernel WFP Capture", True), ("Alert System", True)]:
            r = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setStyleSheet(f"color:{TEXT}; font-size:12px; background:transparent; border:none;")
            dot = PulsingDot(SUCCESS if on else DANGER, 6)
            t = ModernToggle(checked=on)
            self.toggles[name] = t
            r.addWidget(dot)
            r.addSpacing(6)
            r.addWidget(lbl)
            r.addStretch()
            r.addWidget(t)
            mod_lay.addLayout(r)
        row2.addWidget(mod_frame, 3)

        # Ring buffer
        kern_frame = QFrame()
        kern_frame.setStyleSheet(f"background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px;")
        shadow(kern_frame, BORDER, radius=12)
        kern_lay = QVBoxLayout(kern_frame)
        kern_lay.setContentsMargins(20, 16, 20, 16)
        kern_lay.setSpacing(8)
        kern_lay.addWidget(SectionHeader("RING BUFFER"))
        kern_lay.addWidget(Divider())
        self.kern_vars = {}
        for label, key, color in [("Head", "head", ACCENT), ("Tail", "tail", ACCENT_G),
                                    ("Capacity", "capacity", TEXT2), ("Dropped", "dropped", DANGER)]:
            r = QHBoxLayout()
            l = QLabel(label)
            l.setStyleSheet(f"color:{TEXT2}; font-size:11px; background:transparent; border:none;")
            v = QLabel("—")
            v.setStyleSheet(f"color:{color}; font-size:12px; font-family:{FONT_MONO}; "
                            f"background:transparent; border:none;")
            self.kern_vars[key] = v
            r.addWidget(l); r.addStretch(); r.addWidget(v)
            kern_lay.addLayout(r)
        row2.addWidget(kern_frame, 2)

        # System health
        health_frame = QFrame()
        health_frame.setStyleSheet(f"background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px;")
        shadow(health_frame, BORDER, radius=12)
        h_lay2 = QVBoxLayout(health_frame)
        h_lay2.setContentsMargins(20, 16, 20, 16)
        h_lay2.setSpacing(10)
        h_lay2.addWidget(SectionHeader("SYSTEM HEALTH"))
        h_lay2.addWidget(Divider())
        self._cpu_bar  = HealthBar("CPU",   ACCENT)
        self._ram_bar  = HealthBar("RAM",   SUCCESS)
        self._disk_bar = HealthBar("Disk",  WARNING)
        h_lay2.addWidget(self._cpu_bar)
        h_lay2.addWidget(self._ram_bar)
        h_lay2.addWidget(self._disk_bar)
        row2.addWidget(health_frame, 2)

        lay.addLayout(row2)
        lay.addStretch()

        # health timer
        self._health_timer = QTimer()
        self._health_timer.timeout.connect(self._refresh_health)
        self._health_timer.start(2000)
        self._refresh_health()

    def _refresh_health(self):
        try:
            self._cpu_bar.set_value(psutil.cpu_percent())
            self._ram_bar.set_value(psutil.virtual_memory().percent)
            self._disk_bar.set_value(psutil.disk_usage('/').percent)
        except Exception:
            pass

    def _show_drill(self, key: str):
        if self._drill_overlay:
            try: self._drill_overlay.deleteLater()
            except RuntimeError: pass
            self._drill_overlay = None

        titles = {"pkts": "Packet Statistics", "flows": "Flow Analytics",
                  "attacks": "Attack Breakdown", "pps": "Throughput"}
        colors = {"pkts": ACCENT, "flows": ACCENT_G, "attacks": DANGER, "pps": WARNING}

        overlay = DrillDownOverlay(titles[key], colors[key], self)
        overlay.setGeometry(40, 140, self.width() - 80, 280)
        overlay.closed.connect(lambda: setattr(self, '_drill_overlay', None))

        # Copy sparkline data from card
        card = self.cards[key]
        for v in card.spark._data:
            overlay.big_spark.push(v)

        # Stats depend on key
        if key == "pkts":
            overlay.add_stat("Total", self.cards["pkts"]._val_lbl.text())
            overlay.add_stat("Rate", self.cards["pps"]._val_lbl.text() + "/s")
            overlay.add_stat("Flows", self.cards["flows"]._val_lbl.text())
        elif key == "attacks":
            overlay.add_stat("Blocked", self.cards["attacks"]._val_lbl.text())
            overlay.add_stat("Total Flows", self.cards["flows"]._val_lbl.text())
            overlay.add_stat("TTL Range", "30s – 10min")
        else:
            overlay.add_stat("Value", card._val_lbl.text())

        overlay.show()
        overlay.raise_()
        self._drill_overlay = overlay

    def update_stats(self, s: dict, metrics: dict):
        c = self.cards
        pkts    = s.get('total_pkts', 0)
        flows   = s.get('total_flows', 0)
        attacks = s.get('attacks', 0)
        pps     = s.get('pps', 0)

        c["pkts"].set_value(f"{pkts:,}")
        c["flows"].set_value(f"{flows:,}")
        c["attacks"].set_value(str(attacks))
        c["pps"].set_value(f"{pps:,}")

        # push sparklines
        c["pkts"].spark.push(pkts % 10000)
        c["flows"].spark.push(flows % 1000)
        c["attacks"].spark.push(float(attacks))
        c["pps"].spark.push(float(pps))

        for k, v in metrics.items():
            if k in self.kern_vars:
                self.kern_vars[k].setText(f"{v:,}" if isinstance(v, int) else str(v))

    def set_status(self, ok: bool):
        if ok:
            self.hero.setStyleSheet(f"""
                QFrame {{
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 #001822, stop:1 #000E18);
                    border: 1px solid {ACCENT}44; border-radius: 16px;
                }}
            """)
            self.hero_title.setText("SYSTEM SECURE")
            self.hero_title.setStyleSheet(
                f"color:{ACCENT}; font-size:20px; font-weight:800; "
                f"letter-spacing:4px; background:transparent; border:none;")
            self.hero_dot.set_color(SUCCESS)
        else:
            self.hero.setStyleSheet(f"""
                QFrame {{
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 #200008, stop:1 #140005);
                    border: 1px solid {DANGER}44; border-radius: 16px;
                }}
            """)
            self.hero_title.setText("DRIVER DISCONNECTED")
            self.hero_title.setStyleSheet(
                f"color:{DANGER}; font-size:20px; font-weight:800; "
                f"letter-spacing:4px; background:transparent; border:none;")
            self.hero_dot.set_color(DANGER)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: LIVE STREAM
# ══════════════════════════════════════════════════════════════════════════════
