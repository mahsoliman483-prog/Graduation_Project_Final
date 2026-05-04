from __future__ import annotations

import logging
import os
import sys
import time
from collections import deque
from datetime import datetime

from PyQt6.QtCore import QObject, pyqtSignal

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "src", "core"))

try:
    import kernel_panel as kp
    _KP_AVAILABLE = True
except ImportError:
    kp = None
    _KP_AVAILABLE = False

try:
    from src.him_pipeline import HIMPipeline
    from src.alert_system.alert_manager import AlertManager
    _HIM_AVAILABLE = True
except ImportError:
    HIMPipeline = None
    AlertManager = None
    _HIM_AVAILABLE = False

MODEL_PATH = os.path.join(_ROOT, "src", "models", "xgboost", "xgboost_model.pkl")
logger = logging.getLogger(__name__)


class BackendSignals(QObject):
    log_received      = pyqtSignal(str, str, str)   # ts, event, level
    attack_detected   = pyqtSignal(str, str, str)   # reason, src, dst
    stats_updated     = pyqtSignal(dict)
    connection_changed = pyqtSignal(bool)


class AppBackend(QObject):
    def __init__(self, signals: BackendSignals):
        super().__init__()
        self.signals        = signals
        self.logs           = deque(maxlen=500)
        self.connected      = False
        self.capturing      = False
        self._pipeline      = None
        self._alert_manager = None
        self._him_ok        = False
        self._total_pkts    = 0
        self._total_flows   = 0
        self._total_attacks = 0
        self._total_rules   = 0
        self._session_start = 0.0
        self._init_him()

    def _init_him(self):
        if not _HIM_AVAILABLE:
            return
        try:
            self._pipeline      = HIMPipeline(model_path=MODEL_PATH)
            self._alert_manager = AlertManager()
            self._him_ok        = True
        except Exception as e:
            logger.warning("HIM init failed: %s", e)

    def connect_driver(self) -> tuple[bool, str]:
        if not _KP_AVAILABLE:
            return False, "kernel_panel not available"
        try:
            kp.kp_init_driver()
            self.connected = True
            self.signals.connection_changed.emit(True)
            return True, "Driver connected — 16 MB shared memory mapped"
        except Exception as e:
            return False, str(e)

    def disconnect_driver(self):
        self.capturing = False
        if self._him_ok and self._pipeline:
            try:
                result = self._pipeline.flush()
                for rule in result.block_rules:
                    if _KP_AVAILABLE:
                        kp.kp_add_block_rule(rule.to_kp_rule())
            except Exception:
                pass
        if _KP_AVAILABLE:
            try: kp.kp_close_driver()
            except Exception: pass
        self.connected = False
        self.signals.connection_changed.emit(False)

    def get_metrics(self) -> dict:
        if not _KP_AVAILABLE or not self.connected:
            return {"head": 0, "tail": 0, "capacity": 0, "dropped": 0}
        try:
            h, t, c, d = kp.kp_get_metrics()
            return {"head": h, "tail": t, "capacity": c, "dropped": d}
        except Exception:
            return {"head": 0, "tail": 0, "capacity": 0, "dropped": 0}

    def poll_once(self) -> list:
        if not _KP_AVAILABLE or not self.connected:
            return []
        try:
            batch = kp.kp_read_batch(kp._shared_memory_view)
        except Exception:
            return []
        if batch is None or len(batch) == 0:
            return []

        self._total_pkts += len(batch)

        if self._him_ok and self._pipeline:
            try:
                result = self._pipeline.process_batch(batch)
                if result.block_rules:
                    for rule in result.block_rules:
                        self._handle_rule(rule)
                stats = self._pipeline.stats
                self._total_flows   = stats["total_flows"]
                self._total_attacks = stats["total_attacks"]
                self._total_rules   = stats["total_rules_sent"]
            except Exception as e:
                logger.error("HIM error: %s", e)

        elapsed = max(time.time() - self._session_start, 0.001)
        self.signals.stats_updated.emit({
            "total_pkts":  self._total_pkts,
            "pps":         int(self._total_pkts / elapsed),
            "elapsed":     elapsed,
            "total_flows": self._total_flows,
            "attacks":     self._total_attacks,
            "rules":       self._total_rules,
            "active_flows": self._pipeline.stats["active_flows"] if self._him_ok and self._pipeline else 0,
        })

        import socket as _sock
        sample = batch[-15:] if len(batch) > 15 else batch
        out = []
        for p in sample:
            ver = int(p["ip_version"])
            try:
                src = _sock.inet_ntop(_sock.AF_INET6 if ver == 6 else _sock.AF_INET,
                                      bytes(p["src_ip"][:16 if ver == 6 else 4]))
                dst = _sock.inet_ntop(_sock.AF_INET6 if ver == 6 else _sock.AF_INET,
                                      bytes(p["dst_ip"][:16 if ver == 6 else 4]))
            except Exception:
                src = dst = "?.?.?.?"
            out.append({
                "ts": datetime.now().strftime("%H:%M:%S.%f")[:12],
                "ver": ver, "proto": int(p["proto"]),
                "src": src, "sp": int(p["src_port"]),
                "dst": dst, "dp": int(p["dst_port"]),
                "len": int(p["wire_len"]),
                "dir": int(p["direction"]),
                "flags": int(p["tcp_flags"]),
            })
        return out

    def _handle_rule(self, rule):
        src = f"{rule.src_ip}:{rule.src_port}"
        dst = f"{rule.dst_ip}:{rule.dst_port}"
        decision = "BLOCK"
        if self._alert_manager:
            try:
                decision = self._alert_manager.trigger_alert(
                    threat_type=rule.reason, severity="CRITICAL",
                    description=f"AI detected {rule.reason}.\nSource: {src}",
                    technical_data={
                        "proc_id": src, "path": f"→ {dst}",
                        "behavior": rule.reason,
                        "engine": "XGBoost (CIC-IDS)", "status": "ACTION REQUIRED",
                    })
            except Exception:
                decision = "BLOCK"
        if decision == "BLOCK" and _KP_AVAILABLE:
            try: kp.kp_add_block_rule(rule.to_kp_rule())
            except Exception: pass
        ts = datetime.now().strftime("%H:%M:%S")
        self.logs.appendleft((ts, f"[AI] {rule.reason} — {src} → {dst}", "Attack"))
        self.signals.attack_detected.emit(rule.reason, src, dst)
        self.signals.log_received.emit(ts, f"[AI] {rule.reason} blocked: {src} → {dst}", "Attack")

    def start_capture(self):
        self._total_pkts = 0
        self._session_start = time.time()
        self.capturing = True

    def stop_capture(self):
        self.capturing = False

    def send_manual_rule(self, rule) -> bool:
        if not _KP_AVAILABLE:
            return False
        return bool(kp.kp_add_block_rule(rule))


# ══════════════════════════════════════════════════════════════════════════════
# BASE WIDGETS
# ══════════════════════════════════════════════════════════════════════════════
