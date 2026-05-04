from __future__ import annotations

import re

from PyQt6.QtCore import Qt, QPropertyAnimation, QEasingCurve
from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QSizePolicy, QWidget

from ..constants import *


class LogEntryWidget(QFrame):
    """
    Log row قابل للتوسع — ضغطة تكشف:
    - Full Reason
    - Confidence Score
    - Affected Process
    - Suggested Action
    """
    _COLORS = {"Info": TEXT2, "Warning": WARNING, "Critical": DANGER, "Attack": PURPLE}
    _SUGGESTIONS = {
        "Attack":   "Block the source IP and review firewall rules immediately.",
        "Critical": "Investigate the affected process and consider system isolation.",
        "Warning":  "Monitor traffic and increase logging verbosity.",
        "Info":     "No action required.",
    }

    def __init__(self, ts: str, event: str, level: str):
        super().__init__()
        self._expanded = False
        self._ts    = ts
        self._event = event
        self._level = level
        color = self._COLORS.get(level, TEXT2)
        bg    = "#150820" if level == "Attack" else SURFACE

        self.setStyleSheet(f"""
            QFrame {{
                background: {bg};
                border-left: 2px solid {color};
                border-radius: 6px;
                margin: 1px 0;
            }}
        """)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        self._main_lay = QVBoxLayout(self)
        self._main_lay.setContentsMargins(12, 0, 12, 0)
        self._main_lay.setSpacing(0)

        # ── collapsed row ──
        collapsed = QWidget()
        collapsed.setFixedHeight(40)
        collapsed.setStyleSheet("background:transparent;")
        c_lay = QHBoxLayout(collapsed)
        c_lay.setContentsMargins(0, 0, 0, 0)
        c_lay.setSpacing(12)

        ts_lbl = QLabel(ts)
        ts_lbl.setFixedWidth(90)
        ts_lbl.setStyleSheet(f"color:{TEXT3}; font-size:10px; font-family:{FONT_MONO}; "
                              f"background:transparent; border:none;")
        ev_lbl = QLabel(event)
        ev_lbl.setStyleSheet(f"color:{TEXT}; font-size:11px; background:transparent; border:none;")

        badge = QLabel(level.upper())
        badge.setFixedWidth(72)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        badge.setStyleSheet(f"""
            color:{color}; background:transparent;
            border:1px solid {color}; border-radius:3px;
            font-size:9px; font-weight:700; letter-spacing:1px;
            padding:2px 4px;
        """)
        self._chevron = QLabel("›")
        self._chevron.setStyleSheet(f"color:{TEXT3}; font-size:14px; background:transparent; border:none;")

        c_lay.addWidget(ts_lbl)
        c_lay.addWidget(ev_lbl, 1)
        c_lay.addWidget(badge)
        c_lay.addWidget(self._chevron)
        self._main_lay.addWidget(collapsed)

        # ── expanded detail ──
        self._detail = QWidget()
        self._detail.setStyleSheet(f"""
            background: {BG2};
            border-radius: 8px;
            border: 1px solid {color}33;
        """)
        d_lay = QVBoxLayout(self._detail)
        d_lay.setContentsMargins(14, 12, 14, 12)
        d_lay.setSpacing(8)

        # ── الـ fields: كل field في QWidget مستقل ──────────────────────
        suggestion = self._SUGGESTIONS.get(level, "—")
        sug_color  = {
            "Attack":   DANGER,
            "Critical": WARNING,
            "Warning":  WARNING,
            "Info":     SUCCESS,
        }.get(level, TEXT2)

        detail_rows = self._detail_rows(color, suggestion, sug_color)
        for lbl_txt, val_txt, val_color in detail_rows:
            row_w = QWidget()
            row_w.setStyleSheet("background:transparent;")
            row_l = QHBoxLayout(row_w)
            row_l.setContentsMargins(0, 0, 0, 0)
            row_l.setSpacing(10)

            lbl = QLabel(lbl_txt)
            lbl.setFixedWidth(90)
            lbl.setStyleSheet(
                f"color:{TEXT3}; font-size:9px; font-weight:700; "
                f"letter-spacing:1.5px; background:transparent; border:none;")

            val = QLabel(val_txt)
            val.setWordWrap(True)
            val.setStyleSheet(
                f"color:{val_color}; font-size:11px; "
                f"font-family:{FONT_UI}; background:transparent; border:none;")

            row_l.addWidget(lbl)
            row_l.addWidget(val, 1)
            d_lay.addWidget(row_w)

        # ── collapsed بـ maximumHeight = 0 ─────────────────────────────
        # نحسب الـ height الحقيقي بعد ما الـ layout يترتب
        self._detail.setMaximumHeight(0)
        self._detail.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
        self._main_lay.addWidget(self._detail)

        # ── animation على maximumHeight ──────────────────────────────────
        self._anim = QPropertyAnimation(self._detail, b"maximumHeight")
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.setDuration(250)

    def _detail_rows(self, level_color: str, suggestion: str, sug_color: str):
        rows = [
            ("FULL EVENT", self._event, TEXT),
            ("TIMESTAMP", self._ts, TEXT2),
            ("LEVEL", self._level, level_color),
        ]

        event = self._event.strip()
        lower = event.lower()
        attack = re.search(
            r"\[(?:AI|AI BLOCK)\]\s*(?P<reason>.*?)\s*(?:blocked:)?\s+"
            r"(?P<src>[0-9a-fA-F:.]+(?::\d+)?)\s*(?:→|->|â†’)\s*"
            r"(?P<dst>[0-9a-fA-F:.]+(?::\d+)?)",
            event,
        )

        if attack:
            rows.extend([
                ("MODULE", "HIMPipeline / XGBoost intrusion classifier", ACCENT),
                ("ATTACK", attack.group("reason").strip(), DANGER),
                ("SOURCE", attack.group("src"), WARNING),
                ("TARGET", attack.group("dst"), ACCENT_G),
                ("ACTION", "Block rule generated and sent to kernel WFP layer", DANGER),
            ])
        elif "manual block rule" in lower:
            port = re.search(r"port\s+(\d+)", event, re.IGNORECASE)
            ttl = re.search(r"TTL=(\d+)ms", event, re.IGNORECASE)
            rows.extend([
                ("MODULE", "Manual Block Rule / IOCTL_ADD_BLOCK_RULE", ACCENT),
                ("DEST PORT", port.group(1) if port else "Any / not parsed", WARNING),
                ("TTL", f"{ttl.group(1)} ms" if ttl else "Not parsed", TEXT2),
                ("ACTION", "User-created rule submitted to kernel_panel", DANGER),
            ])
        elif "capture started" in lower:
            rows.extend([
                ("MODULE", "Kernel WFP Capture", ACCENT),
                ("POLLING", "Reads packet batches every 50 ms", ACCENT_G),
                ("ACTION", "Live stream and HIM pipeline can now receive packets", SUCCESS),
            ])
        elif "capture stopped" in lower:
            rows.extend([
                ("MODULE", "Kernel WFP Capture", ACCENT),
                ("ACTION", "Polling timer stopped and backend capture flag disabled", WARNING),
            ])
        elif "ai pipeline active" in lower or "xgboost" in lower:
            rows.extend([
                ("MODULE", "HIMPipeline / XGBoost", PURPLE),
                ("INTERVAL", "Inference runs on completed flows every 2 seconds", ACCENT),
                ("ACTION", "Flow features are classified into CIC-IDS attack classes", SUCCESS),
            ])
        elif "driver" in lower or "kernel_panel" in lower:
            rows.extend([
                ("MODULE", "kernel_panel / Windows driver bridge", ACCENT),
                ("ACTION", "Driver connection state changed or failed", level_color),
            ])
        else:
            rows.append(("MODULE", "AMTE SecAI dashboard event", TEXT2))

        rows.append(("SUGGESTED", suggestion, sug_color))
        return rows

    def mousePressEvent(self, e):
        self._toggle()
        super().mousePressEvent(e)

    def _toggle(self):
        self._expanded = not self._expanded
        self._chevron.setText("⌄" if self._expanded else "›")
        if self._expanded:
            self.setMaximumHeight(16777215)
            # احسب الـ height الحقيقي من الـ sizeHint
            self._detail.setMaximumHeight(16777215)   # رفع القيد مؤقتاً
            target = self._detail.sizeHint().height()
            self._detail.setMaximumHeight(0)          # ارجع لـ 0 عشان الـ animation تبدأ من 0
            self._anim.setStartValue(0)
            self._anim.setEndValue(max(target, 120))  # على الأقل 120px
        else:
            self._anim.setStartValue(self._detail.maximumHeight())
            self._anim.setEndValue(0)
        self._anim.start()


# ══════════════════════════════════════════════════════════════════════════════
# PROTECTION SETTING ROW  (with ⓘ info popup)
# ══════════════════════════════════════════════════════════════════════════════
