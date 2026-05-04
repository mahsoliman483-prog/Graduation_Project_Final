"""
src/him_pipeline.py
═══════════════════════════════════════════════════════════════════════
HIM Pipeline — الـ "main" بتاع HIM.

مش بيشتغل standalone — بيتشغّل من جوا الـ GUI loop (showcase_gui.py
أو dashboard.py) كل ما kp_read_batch() يرجّع batch جديد.

الاستخدام (من جوا الـ GUI):
────────────────────────────
    from src.him_pipeline import HIMPipeline

    pipeline = HIMPipeline(model_path="path/to/model.pkl")

    # في الـ poll loop (كل 50ms):
    batch = kp.kp_read_batch(kp._shared_memory_view)
    results = pipeline.process_batch(batch)
    for rule in results.block_rules:
        kp.kp_add_block_rule(rule.to_kp_rule())

الترتيب الداخلي:
────────────────
    kp_read_batch()  →  FlowTable  →  FeatureBuilder  →  XGBModel
         ↓                  ↓               ↓                ↓
    numpy records     Flow objects     X (n,60)        predictions
                                                      + BlockRuleV1

FIXES (pipeline-level — xgb_model.py لم يُعدَّل):
───────────────────────────────────────────────────
  1. Per-class confidence thresholds  — SSH/FTP-Patator → 0.95
  2. Deduplication cache              — نفس الـ flow مش هيتبلّغ تاني خلال dedup_ttl ثانية
  3. Trusted-src-port heuristic       — src_port 443/80/... مع SSH/FTP-Patator → 0.98
  4. Cache cleanup                    — يتنظف في كل _run_ai() لمنع memory leak
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

import numpy as np

from .flow_builder.flow_table import FlowTable
from .flow_builder.flow       import Flow
from .features.features       import build_feature_batch, FEATURE_COLUMNS
from .models.xgboost.xgb_model import (
    XGBModel,
    BlockRuleV1,
    PredictionResult,
    LABEL_MAP,
    BLOCK_CLASSES,
    TTL_MAP,
)

logger = logging.getLogger(__name__)


# ══════════════════════════════════════════════════════════════════════════════
# FIX 1 — Per-class confidence thresholds
# ══════════════════════════════════════════════════════════════════════════════
# SSH-Patator (8) و FTP-Patator (7) رُفعت لـ 0.95 لأنهم بيطلعوا false positives
# باقي الهجمات رُفعت شوية عن الـ 0.80 الأصلي في XGBModel
_CONFIDENCE_THRESHOLD_MAP: Dict[int, float] = {
    1:  0.90,   # DoS_Hulk
    2:  0.90,   # DoS_GoldenEye
    3:  0.90,   # DoS_Slowloris
    4:  0.90,   # DoS_SlowHTTPTest
    5:  0.85,   # DDoS
    6:  0.85,   # PortScan
    7:  0.95,   # FTP-Patator   ← raised
    8:  0.95,   # SSH-Patator   ← raised
    9:  0.90,   # Bot
    10: 0.90,   # Web_Attack_Brute_Force
    11: 0.90,   # Web_Attack_XSS
    12: 0.95,   # Web_Attack_SQL_Injection
    13: 0.95,   # Infiltration
    14: 0.95,   # Heartbleed
}
_DEFAULT_THRESHOLD = 0.85

# FIX 3 — Trusted source ports (ports يجي منهم server responses طبيعية)
# لو الـ src_port من هدول والكلاس SSH/FTP-Patator، نرفع الـ threshold لـ 0.98
_TRUSTED_SRC_PORTS: Set[int] = {80, 443, 8080, 8443}
_TRUSTED_PORT_THRESHOLD = 0.98


def _get_threshold(cid: int, src_port: int) -> float:
    """حسب الـ threshold المناسب للكلاس والـ src_port."""
    # FIX 3: src_port 443/80 + SSH/FTP-Patator → almost certainly response traffic
    if src_port in _TRUSTED_SRC_PORTS and cid in {7, 8}:
        return _TRUSTED_PORT_THRESHOLD
    return _CONFIDENCE_THRESHOLD_MAP.get(cid, _DEFAULT_THRESHOLD)


# ══════════════════════════════════════════════════════════════════════════════
# Pipeline Result
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class PipelineResult:
    """ما ترجعه process_batch() لكل batch."""

    finished_flows:   List[Flow]             = field(default_factory=list)
    predictions:      List[PredictionResult] = field(default_factory=list)
    block_rules:      List[BlockRuleV1]      = field(default_factory=list)

    packets_in_batch: int = 0
    attacks_detected: int = 0
    flows_active:     int = 0


# ══════════════════════════════════════════════════════════════════════════════
# HIM Pipeline
# ══════════════════════════════════════════════════════════════════════════════
class HIMPipeline:
    """
    Pipeline كامل بتاع HIM.

    Parameters
    ----------
    model_path        : مسار ملف الـ XGBoost .pkl
    inactive_timeout  : ثوان قبل ما الـ flow يتحذف لو مفيش باكيتس (default 10s)
    active_timeout    : ثوان max عمر أي flow (default 60s)
    ai_interval_s     : كل كام ثانية نشغّل الـ AI على الـ flows المكتملة (default 2s)
    dedup_ttl         : ثوان — نفس الـ flow مش هيتبلّغ عنه تاني خلال المدة دي (default 60s)
    """

    def __init__(
        self,
        model_path:       str,
        inactive_timeout: float = 10.0,
        active_timeout:   float = 60.0,
        ai_interval_s:    float = 2.0,
        dedup_ttl:        float = 60.0,
    ):
        # 1. Flow table
        self.flow_table = FlowTable(
            inactive_timeout=inactive_timeout,
            active_timeout=active_timeout,
        )

        # 2. XGBoost model (نفس الاستخدام الأصلي — مش عدّلنا فيه)
        self.model = XGBModel(model_path)

        # 3. AI batch interval
        self._ai_interval  = ai_interval_s
        self._last_ai_time = time.monotonic()

        # 4. FIX 2 — Deduplication cache
        #    key: "src_ip:src_port-dst_ip:dst_port"   value: last_alert_time (monotonic)
        self._dedup_cache: Dict[str, float] = {}
        self._dedup_ttl = dedup_ttl

        # 5. counters للـ UI
        self.total_packets    = 0
        self.total_flows      = 0
        self.total_attacks    = 0
        self.total_rules_sent = 0

        logger.info(
            "HIMPipeline ready — model=%s inactive=%ss active=%ss "
            "ai_interval=%ss dedup_ttl=%ss",
            model_path, inactive_timeout, active_timeout,
            ai_interval_s, dedup_ttl,
        )

    # ── Entry point الوحيد اللي الـ GUI بيستدعيه ────────────────────────────
    def process_batch(self, batch: np.ndarray) -> PipelineResult:
        """
        استقبل batch من kp_read_batch() وشغّل الـ pipeline كامل.

        Parameters
        ----------
        batch : numpy structured array (packet_dtype) من kp_read_batch()
                ممكن يكون فاضي (len == 0) — الدالة بتتعامل معاه صح.

        Returns
        -------
        PipelineResult  ← الـ GUI بياخد منه block_rules ويبعتها للكيرنل
        """
        result = PipelineResult()

        if batch is None or len(batch) == 0:
            result.flows_active = len(self.flow_table._flows)
            return result

        # ── الخطوة 1: أدخل كل باكيت في الـ FlowTable ────────────────────
        result.packets_in_batch = len(batch)
        self.total_packets += len(batch)

        for i in range(len(batch)):
            self.flow_table.add_packet(batch[i])

        result.flows_active = len(self.flow_table._flows)

        # ── الخطوة 2: كل ai_interval ثانية — شغّل الـ AI ─────────────────
        now = time.monotonic()
        if (now - self._last_ai_time) >= self._ai_interval:
            self._run_ai(result)
            self._last_ai_time = now

        return result

    def flush(self) -> PipelineResult:
        """
        Force-expire كل الـ flows النشطة وشغّل الـ AI عليهم.
        استدعيها عند الإغلاق أو عند stop streaming.
        """
        self.flow_table.flush_all()
        result = PipelineResult()
        self._run_ai(result)
        return result

    # ── stats للـ UI ──────────────────────────────────────────────────────
    @property
    def stats(self) -> dict:
        return {
            "total_packets":    self.total_packets,
            "total_flows":      self.total_flows,
            "total_attacks":    self.total_attacks,
            "total_rules_sent": self.total_rules_sent,
            "active_flows":     len(self.flow_table._flows),
        }

    # ══════════════════════════════════════════════════════════════════════
    # Private helpers
    # ══════════════════════════════════════════════════════════════════════

    @staticmethod
    def _dedup_key(rule: BlockRuleV1) -> str:
        """مفتاح فريد لكل flow بناءً على الـ 4-tuple."""
        return f"{rule.src_ip}:{rule.src_port}-{rule.dst_ip}:{rule.dst_port}"

    def _cleanup_dedup_cache(self) -> None:
        """FIX 4 — احذف الإدخالات المنتهية الصلاحية من الـ cache."""
        now = time.monotonic()
        expired = [
            k for k, t in self._dedup_cache.items()
            if now - t > self._dedup_ttl
        ]
        for k in expired:
            del self._dedup_cache[k]

    def _run_ai(self, result: PipelineResult) -> None:
        """
        اجمع الـ flows المكتملة، شغّل المودل، وطبّق الـ fixes
        (per-class threshold + dedup + trusted-port) قبل ما تملأ result.
        """
        # FIX 4 — نظّف الـ cache في بداية كل دورة
        self._cleanup_dedup_cache()

        finished = self.flow_table.get_finalized_flows()
        if not finished:
            return

        result.finished_flows = finished
        self.total_flows += len(finished)

        # ── الخطوة 3: شغّل المودل (الأصلي) ─────────────────────────────
        # run_inference() ترجع predictions + block_rules بالـ threshold الأصلي (0.80)
        raw_predictions, raw_block_rules = self.model.run_inference(finished)

        result.predictions = raw_predictions

        # ── الخطوة 4: طبّق الـ pipeline-level filters ───────────────────
        # بدل ما نعدّل في xgb_model، بنصفّي النتائج هنا

        # ابن lookup سريع: flow_key → PredictionResult
        pred_map = {
            id(p.meta["flow_key"]): p for p in raw_predictions
        }

        now = time.monotonic()
        filtered_rules: List[BlockRuleV1] = []

        for rule in raw_block_rules:
            flow_key = rule._flow_key
            pred = pred_map.get(id(flow_key))

            if pred is None:
                # مش المفروض يحصل، لكن خلّيه يعدي بأمان
                filtered_rules.append(rule)
                continue

            cid  = pred.class_id
            conf = pred.confidence

            # ── FIX 1+3: تحقق من الـ threshold الصح للكلاس والـ port ────
            threshold = _get_threshold(cid, rule.src_port)
            if conf < threshold:
                logger.debug(
                    "SUPPRESSED (low conf) %-20s %s:%d → %s:%d  conf=%.0f%% < threshold=%.0f%%",
                    rule.reason,
                    rule.src_ip, rule.src_port,
                    rule.dst_ip, rule.dst_port,
                    conf * 100, threshold * 100,
                )
                continue

            # ── FIX 2: Deduplication ────────────────────────────────────
            cache_key = self._dedup_key(rule)
            last_seen = self._dedup_cache.get(cache_key, 0.0)

            if now - last_seen < self._dedup_ttl:
                logger.debug(
                    "SUPPRESSED (dedup) %-20s %s:%d → %s:%d  "
                    "last_alert=%.0fs ago",
                    rule.reason,
                    rule.src_ip, rule.src_port,
                    rule.dst_ip, rule.dst_port,
                    now - last_seen,
                )
                continue

            # اجتاز كل الـ filters → أضفه
            self._dedup_cache[cache_key] = now
            filtered_rules.append(rule)

        result.block_rules      = filtered_rules
        result.attacks_detected = len(filtered_rules)

        self.total_attacks    += len(filtered_rules)
        self.total_rules_sent += len(filtered_rules)

        # ── Log ─────────────────────────────────────────────────────────
        conf_map = {
            p.meta["flow_key"]: p.confidence
            for p in raw_predictions
        }

        if filtered_rules:
            for rule in filtered_rules:
                conf_pct = conf_map.get(rule._flow_key, 0) * 100
                logger.warning(
                    "ATTACK %-25s  %s:%d → %s:%d  conf=%.0f%%  TTL=%dms",
                    rule.reason,
                    rule.src_ip, rule.src_port,
                    rule.dst_ip, rule.dst_port,
                    conf_pct,
                    rule.ttl_ms,
                )
        else:
            suppressed = len(raw_block_rules) - len(filtered_rules)
            logger.debug(
                "batch processed: %d flows, 0 alerts sent "
                "(%d suppressed by pipeline filters)",
                len(finished), suppressed,
            )
