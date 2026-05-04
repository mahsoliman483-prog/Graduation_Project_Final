from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QLineEdit, QTextEdit

from ..constants import *
from .common import Divider


class AISidekick(QFrame):
    """
    Mini AI chat panel.
    يجاوب على أسئلة زي "لماذا اتحجب الـ flow ده؟"
    باستخدام context من الـ pipeline.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedWidth(300)
        self.setStyleSheet(f"""
            QFrame {{
                background: {SURFACE};
                border-left: 1px solid {PURPLE}44;
                border-radius: 0;
            }}
        """)
        self._attack_context = []  # آخر الـ attacks للـ context

        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        hdr = QHBoxLayout()
        t = QLabel("AI SIDEKICK")
        t.setStyleSheet(f"color:{PURPLE}; font-size:10px; font-weight:700; "
                        f"letter-spacing:2px; background:transparent; border:none;")
        close_btn = QPushButton("✕")
        close_btn.setFixedSize(24, 24)
        close_btn.setStyleSheet(f"color:{TEXT2}; background:transparent; "
                                f"border:none; font-size:11px;")
        close_btn.clicked.connect(self.hide)
        hdr.addWidget(t)
        hdr.addStretch()
        hdr.addWidget(close_btn)
        lay.addLayout(hdr)
        lay.addWidget(Divider())

        # chat history
        self._chat = QTextEdit()
        self._chat.setReadOnly(True)
        self._chat.setStyleSheet(f"""
            QTextEdit {{
                background: {BG2}; color: {TEXT2};
                border: 1px solid {BORDER}; border-radius: 8px;
                font-size: 11px; font-family: {FONT_UI};
                padding: 8px;
            }}
        """)
        self._chat.setPlainText("Ask me anything about your network security.\n\n"
                                 "Examples:\n• Why was this flow blocked?\n"
                                 "• What is SSH-Patator?\n• How can I reduce false positives?")
        lay.addWidget(self._chat, 1)

        # quick prompts
        for qp in ["Why was this blocked?", "Explain SSH-Patator", "Reduce false positives"]:
            btn = QPushButton(qp)
            btn.setFixedHeight(28)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background:{PURPLE}18; color:{PURPLE};
                    border:1px solid {PURPLE}44; border-radius:6px;
                    font-size:10px; text-align:left; padding:0 8px;
                }}
                QPushButton:hover {{ background:{PURPLE}33; }}
            """)
            btn.clicked.connect(lambda _, q=qp: self._ask(q))
            lay.addWidget(btn)

        # input
        inp_row = QHBoxLayout()
        self._input = QLineEdit()
        self._input.setPlaceholderText("Ask a security question...")
        self._input.setStyleSheet(f"""
            QLineEdit {{
                background:{BG2}; color:{TEXT};
                border:1px solid {BORDER}; border-radius:8px;
                padding:6px 10px; font-size:11px;
            }}
            QLineEdit:focus {{ border-color:{PURPLE}; }}
        """)
        self._input.returnPressed.connect(self._send)
        send_btn = QPushButton("→")
        send_btn.setFixedSize(32, 32)
        send_btn.setStyleSheet(f"""
            QPushButton {{
                background:{PURPLE}33; color:{PURPLE};
                border:1px solid {PURPLE}66; border-radius:8px; font-size:14px;
            }}
            QPushButton:hover {{ background:{PURPLE}55; }}
        """)
        send_btn.clicked.connect(self._send)
        inp_row.addWidget(self._input, 1)
        inp_row.addWidget(send_btn)
        lay.addLayout(inp_row)

        self.hide()

    def add_attack_context(self, reason: str, src: str, dst: str):
        self._attack_context.append(f"{reason} | {src} → {dst}")
        if len(self._attack_context) > 10:
            self._attack_context.pop(0)

    def _ask(self, question: str):
        self._input.setText(question)
        self._send()

    def _send(self):
        q = self._input.text().strip()
        if not q:
            return
        self._input.clear()
        self._chat.append(f"\n[YOU] {q}")
        answer = self._generate_answer(q)
        self._chat.append(f"\n[AI] {answer}")
        self._chat.verticalScrollBar().setValue(
            self._chat.verticalScrollBar().maximum())

    def _generate_answer(self, q: str) -> str:
        q_lower = q.lower()
        ctx = self._attack_context

        if "block" in q_lower or "why" in q_lower:
            if ctx:
                last = ctx[-1]
                parts = last.split("|")
                attack = parts[0].strip()
                flow   = parts[1].strip() if len(parts) > 1 else "unknown"
                return (f"The most recent block was '{attack}' from {flow}. "
                        f"XGBoost classified this flow with ≥80% confidence "
                        f"based on 60 CIC-IDS features including IAT, packet "
                        f"length distribution, and TCP flag patterns.")
            return ("No attacks blocked yet this session. "
                    "The AI engine flags flows where XGBoost confidence ≥ 80%.")

        if "ssh" in q_lower and "patator" in q_lower:
            return ("SSH-Patator is a brute-force tool that attempts many "
                    "password combinations against SSH servers. "
                    "It produces high packet rates to a single destination port "
                    "with short, uniform IAT values — making it distinctive in "
                    "flow-level features. TTL: 600,000ms (10 min) once blocked.")

        if "false" in q_lower and "positive" in q_lower:
            return ("To reduce false positives:\n"
                    "1. Raise confidence threshold from 80% to 90%+\n"
                    "2. Add alert cooldown (e.g. 5 min per source IP)\n"
                    "3. Whitelist known-safe IP ranges\n"
                    "4. Retrain XGBoost on your specific network traffic.")

        if "dos" in q_lower or "ddos" in q_lower:
            return ("DoS/DDoS attacks flood the target with traffic. "
                    "The model identifies these via:\n"
                    "• Very high Fwd_Packets/s\n"
                    "• Low Fwd_IAT_Mean\n"
                    "• Low packet length variance\n"
                    "Block TTL: 60–120 seconds.")

        if "confidence" in q_lower or "threshold" in q_lower:
            return ("The XGBoost model outputs a probability vector (15 classes). "
                    "The highest probability class is chosen. "
                    "If that probability ≥ 80% AND the class is not BENIGN, "
                    "a BlockRuleV1 is generated and sent to the kernel via IOCTL.")

        return ("I can help with: why a flow was blocked, attack explanations, "
                "threshold tuning, and feature interpretation. "
                "Try: 'What is SSH-Patator?' or 'How to reduce false positives?'")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: OVERVIEW
# ══════════════════════════════════════════════════════════════════════════════
