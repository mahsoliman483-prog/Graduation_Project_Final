"""
debug_pipeline.py
══════════════════════════════════════════════════════════════════════════════
أداة تشخيص HIM Pipeline — بتطبع كل مرحلة بالتفصيل:

    Stage 1 → الـ Flows المكتملة
    Stage 2 → الـ Features المستخرجة (60 feature)
    Stage 3 → X matrix و Meta
    Stage 4 → رد المودل (label, confidence, threshold, قرار الحجب)

الاستخدام:
──────────
    python debug_pipeline.py
    python debug_pipeline.py --model path/to/model.pkl
    python debug_pipeline.py --model path/to/model.pkl --flows 5 --live

المتطلبات:
    pip install joblib numpy colorama tabulate
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import time
from typing import List, Tuple

import numpy as np

# ── color helper ──────────────────────────────────────────────────────────────
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    RED    = Fore.RED
    GREEN  = Fore.GREEN
    YELLOW = Fore.YELLOW
    CYAN   = Fore.CYAN
    BLUE   = Fore.BLUE
    BOLD   = Style.BRIGHT
    RESET  = Style.RESET_ALL
except ImportError:
    RED = GREEN = YELLOW = CYAN = BLUE = BOLD = RESET = ""

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

# ─────────────────────────────────────────────────────────────────────────────
# استيراد مكونات المشروع
# ─────────────────────────────────────────────────────────────────────────────
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.flow_builder.flow      import Flow, FlowKeyV1, _ip_to_str
from src.features.features  import (
    FeatureBuilder, build_feature_batch, FEATURE_COLUMNS, N_FEATURES
)
from src.models.xgboost.xgb_model import (
    XGBModel, LABEL_MAP, BLOCK_CLASSES,
    TTL_MAP,
)

# Per-class thresholds من him_pipeline (نفس القيم)
_THRESHOLD_MAP = {
    1: 0.90, 2: 0.90, 3: 0.90, 4: 0.90,
    5: 0.85, 6: 0.85, 7: 0.95, 8: 0.95,
    9: 0.90, 10: 0.90, 11: 0.90, 12: 0.95,
    13: 0.95, 14: 0.95,
}
_TRUSTED_PORTS   = {80, 443, 8080, 8443}
_TRUSTED_THR     = 0.98
_DEFAULT_THR     = 0.85


def _get_threshold(cid: int, src_port: int) -> float:
    if src_port in _TRUSTED_PORTS and cid in {7, 8}:
        return _TRUSTED_THR
    return _THRESHOLD_MAP.get(cid, _DEFAULT_THR)


# ─────────────────────────────────────────────────────────────────────────────
# Fake packet generator (لما مفيش driver)
# ─────────────────────────────────────────────────────────────────────────────

PACKET_DTYPE = np.dtype([
    ("mono_ts_ns",      np.int64),
    ("schema_version",  np.uint8),
    ("if_index",        np.uint32),
    ("captured_len",    np.uint16),
    ("wire_len",        np.uint16),
    ("src_port",        np.uint16),
    ("dst_port",        np.uint16),
    ("direction",       np.uint8),
    ("ip_version",      np.uint8),
    ("proto",           np.uint8),
    ("tcp_flags",       np.uint8),
    ("src_ip",          np.uint8, (16,)),
    ("dst_ip",          np.uint8, (16,)),
])


def _ip4_bytes(ip_str: str) -> np.ndarray:
    packed = socket.inet_pton(socket.AF_INET, ip_str)
    arr = np.zeros(16, dtype=np.uint8)
    arr[:4] = np.frombuffer(packed, dtype=np.uint8)
    return arr


SCENARIOS = [
    # (label_hint, src_ip, dst_ip, src_port, dst_port, proto, n_pkts)
    ("SSH-Patator (FP?)", "18.97.36.13",    "192.168.132.128", 443,  62623, 6, 12),
    ("SSH-Patator",       "203.0.113.55",   "192.168.132.128", 5522, 22,    6, 20),
    ("BENIGN HTTPS",      "172.217.0.1",    "192.168.132.128", 443,  55001, 6,  8),
    ("PortScan",          "10.10.10.99",    "192.168.132.128", 4444, 80,    6, 50),
    ("DoS_Hulk",          "185.220.101.50", "192.168.132.128", 9999, 80,    6, 80),
    ("BENIGN DNS",        "8.8.8.8",        "192.168.132.128", 53,   45000, 17, 4),
]


def _make_fake_flows(n: int = 3) -> List[Flow]:
    """ينشئ flows اصطناعية بناءً على scenarios حقيقية."""
    flows = []
    chosen = random.sample(SCENARIOS, min(n, len(SCENARIOS)))

    for hint, src_ip, dst_ip, src_port, dst_port, proto, n_pkts in chosen:
        src_ip_b = _ip4_bytes(src_ip)
        dst_ip_b = _ip4_bytes(dst_ip)

        # canonical key
        key = FlowKeyV1(
            ip_version=4,
            proto=proto,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
        )

        base_ts = int(time.time_ns())
        first_pkt = np.zeros(1, dtype=PACKET_DTYPE)[0]
        first_pkt["mono_ts_ns"]  = base_ts
        first_pkt["wire_len"]    = random.randint(40, 1500)
        first_pkt["src_port"]    = src_port
        first_pkt["dst_port"]    = dst_port
        first_pkt["ip_version"]  = 4
        first_pkt["proto"]       = proto
        first_pkt["tcp_flags"]   = 0x02  # SYN
        first_pkt["src_ip"]      = src_ip_b
        first_pkt["dst_ip"]      = dst_ip_b
        first_pkt["direction"]   = 0

        flow = Flow(key, first_pkt)
        flow._hint = hint  # type: ignore[attr-defined]

        # أضف باكتات إضافية
        for i in range(1, n_pkts):
            pkt = np.zeros(1, dtype=PACKET_DTYPE)[0]
            delay_ns = random.randint(1_000_000, 50_000_000)
            pkt["mono_ts_ns"]  = base_ts + i * delay_ns
            pkt["wire_len"]    = random.randint(40, 1500)
            pkt["src_port"]    = dst_port if i % 2 else src_port
            pkt["dst_port"]    = src_port if i % 2 else dst_port
            pkt["ip_version"]  = 4
            pkt["proto"]       = proto
            pkt["tcp_flags"]   = random.choice([0x10, 0x18, 0x11, 0x02])
            pkt["src_ip"]      = dst_ip_b if i % 2 else src_ip_b
            pkt["dst_ip"]      = src_ip_b if i % 2 else dst_ip_b
            pkt["direction"]   = i % 2
            flow.add_packet(pkt)

        flow.finalize()
        flows.append(flow)
        print(f"  {CYAN}[FAKE FLOW]{RESET} {hint:25s} "
              f"{src_ip}:{src_port} → {dst_ip}:{dst_port}  "
              f"pkts={n_pkts}  proto={'TCP' if proto==6 else 'UDP'}")

    return flows


# ─────────────────────────────────────────────────────────────────────────────
# Pretty printers
# ─────────────────────────────────────────────────────────────────────────────

SEP  = "─" * 72
SEP2 = "═" * 72


def _section(title: str) -> None:
    print(f"\n{BOLD}{BLUE}{SEP2}{RESET}")
    print(f"{BOLD}{BLUE}  {title}{RESET}")
    print(f"{BOLD}{BLUE}{SEP2}{RESET}")


def _sub(title: str) -> None:
    print(f"\n{BOLD}{CYAN}{SEP}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{SEP}{RESET}")


def print_stage1_flows(flows: List[Flow]) -> None:
    _section("STAGE 1 — الـ Flows المكتملة")
    print(f"  عدد الـ flows: {BOLD}{len(flows)}{RESET}\n")
    for i, f in enumerate(flows):
        hint = getattr(f, "_hint", "—")
        fwd  = len(f.fwd_lens)
        bwd  = len(f.bwd_lens)
        dur  = f.get_duration_seconds()
        proto_str = {6: "TCP", 17: "UDP"}.get(f.key.proto, str(f.key.proto))
        print(
            f"  [{i}] {BOLD}{hint}{RESET}\n"
            f"      {f.key.src_ip}:{f.key.src_port} ↔ "
            f"{f.key.dst_ip}:{f.key.dst_port}\n"
            f"      proto={proto_str}  fwd_pkts={fwd}  bwd_pkts={bwd}  "
            f"duration={dur:.3f}s\n"
            f"      TCP flags: SYN={f.syn_cnt} FIN={f.fin_cnt} "
            f"RST={f.rst_cnt} PSH={f.psh_cnt} ACK={f.ack_cnt}\n"
        )


def print_stage2_features(flows: List[Flow]) -> None:
    _section("STAGE 2 — الـ Features المستخرجة (60 feature per flow)")

    for i, f in enumerate(flows):
        hint = getattr(f, "_hint", f"flow[{i}]")
        feat = FeatureBuilder.build_features_dict(f)
        _sub(f"Flow [{i}] — {hint}")

        if HAS_TABULATE:
            rows = [(j, col, f"{val:.4f}") for j, (col, val)
                    in enumerate(feat.items())]
            print(tabulate(rows, headers=["#", "Feature", "Value"],
                           tablefmt="simple", colalign=("right", "left", "right")))
        else:
            for j, (col, val) in enumerate(feat.items()):
                print(f"  {j:2d}  {col:<35s}  {val:.4f}")


def print_stage3_matrix(X: np.ndarray, meta_list: list) -> None:
    _section("STAGE 3 — X Matrix و Meta")

    print(f"  X.shape = {BOLD}{X.shape}{RESET}  dtype={X.dtype}")
    print(f"  NaN count  = {np.isnan(X).sum()}")
    print(f"  Inf count  = {np.isinf(X).sum()}")
    print(f"  Min value  = {X.min():.4f}")
    print(f"  Max value  = {X.max():.4f}")

    print(f"\n  {BOLD}Meta List:{RESET}")
    for i, m in enumerate(meta_list):
        proto_str = {6: "TCP", 17: "UDP"}.get(m["proto"], str(m["proto"]))
        print(
            f"  [{i}]  {m['src_ip']}:{m['src_port']} → "
            f"{m['dst_ip']}:{m['dst_port']}\n"
            f"       proto={proto_str}  ip_version={m['ip_version']}"
            f"  n_pkts={m['n_pkts']}\n"
            f"       start_ns={m['start_ns']}  end_ns={m['end_ns']}\n"
        )


def print_stage4_model(model: XGBModel, flows: List[Flow],
                       X: np.ndarray, meta_list: list) -> None:
    _section("STAGE 4 — رد المودل والقرار النهائي")

    # احسب الـ probabilities
    proba = model.predict_proba(X)  # (n, 15)
    cids  = np.argmax(proba, axis=1).astype(int)
    confs = proba[np.arange(len(proba)), cids]

    for i, (cid, conf, meta) in enumerate(zip(cids, confs, meta_list)):
        cid  = int(cid)
        conf = float(conf)
        label = model.get_label(cid)
        hint  = getattr(flows[i], "_hint", f"flow[{i}]")

        threshold = _get_threshold(cid, meta["src_port"])
        is_attack = (cid in BLOCK_CLASSES) and (conf >= threshold)

        # لون القرار
        if is_attack:
            decision_str = f"{RED}{BOLD}⛔ BLOCK{RESET}"
        elif cid != 0:
            decision_str = f"{YELLOW}⚠ SUPPRESSED (conf < threshold){RESET}"
        else:
            decision_str = f"{GREEN}✅ BENIGN{RESET}"

        _sub(f"Flow [{i}] — {hint}")
        print(f"  Predicted Class  : {BOLD}{cid}{RESET}  →  {BOLD}{label}{RESET}")
        print(f"  Confidence       : {BOLD}{conf*100:.1f}%{RESET}")
        print(f"  Threshold        : {threshold*100:.0f}%"
              + (" (trusted-port override)" if meta["src_port"] in _TRUSTED_PORTS else ""))
        print(f"  Is Attack Class  : {'Yes' if cid in BLOCK_CLASSES else 'No'}")
        print(f"  Decision         : {decision_str}")

        if is_attack:
            ttl = TTL_MAP.get(cid, 60_000)
            print(f"  TTL (block)      : {ttl/1000:.0f} seconds")

        # أعلى 3 احتمالات
        top3_idx = np.argsort(proba[i])[::-1][:3]
        print(f"\n  {BOLD}Top-3 احتمالات:{RESET}")
        for rank, idx in enumerate(top3_idx):
            bar_len = int(proba[i][idx] * 30)
            bar = "█" * bar_len + "░" * (30 - bar_len)
            lbl = LABEL_MAP.get(idx, f"UNK_{idx}")
            color = RED if idx != 0 else GREEN
            print(f"    {rank+1}. {color}{lbl:<30}{RESET}  "
                  f"{bar}  {proba[i][idx]*100:5.1f}%")
        print()


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def run_debug(model_path: str, n_flows: int, live: bool) -> None:
    print(f"\n{BOLD}{'═'*72}")
    print("  HIM Pipeline — Debug Inspector")
    print(f"{'═'*72}{RESET}")
    print(f"  Model : {model_path}")
    print(f"  Flows : {n_flows}")
    print(f"  Mode  : {'LIVE (real driver)' if live else 'FAKE (synthetic)'}")
    print()

    # ── تحميل النموذج ────────────────────────────────────────────────────
    print(f"{BOLD}[*] Loading model...{RESET}")
    try:
        model = XGBModel(model_path)
        print(f"{GREEN}[✓] Model loaded — classes={getattr(model.model, 'n_classes_', '?')}{RESET}")
    except Exception as e:
        print(f"{RED}[✗] Failed to load model: {e}{RESET}")
        print(f"{YELLOW}[!] Running in FEATURE-ONLY mode (no model predictions){RESET}")
        model = None

    # ── Stage 1: Flows ───────────────────────────────────────────────────
    print(f"\n{BOLD}[*] Generating fake flows...{RESET}")
    flows = _make_fake_flows(n_flows)

    print_stage1_flows(flows)

    # ── Stage 2: Features ────────────────────────────────────────────────
    print_stage2_features(flows)

    # ── Stage 3: X matrix ────────────────────────────────────────────────
    X, meta_list = build_feature_batch(flows)
    np.nan_to_num(X, copy=False, nan=0.0, posinf=0.0, neginf=0.0)
    print_stage3_matrix(X, meta_list)

    # ── Stage 4: Model ───────────────────────────────────────────────────
    if model is not None:
        print_stage4_model(model, flows, X, meta_list)
    else:
        _section("STAGE 4 — Model (SKIPPED — no model loaded)")
        print(f"  {YELLOW}مفيش نموذج — تأكد من المسار وأعد التشغيل{RESET}")

    print(f"\n{BOLD}{GREEN}{'═'*72}")
    print("  Done ✓")
    print(f"{'═'*72}{RESET}\n")


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="HIM Pipeline Debug Inspector"
    )
    parser.add_argument(
        "--model",
        default=r"src\models\xgboost\xgboost_model.pkl",
        help="مسار ملف الـ XGBoost .pkl"
    )
    parser.add_argument(
        "--flows", type=int, default=3,
        help="عدد الـ flows الاصطناعية (1–6)"
    )
    parser.add_argument(
        "--live", action="store_true",
        help="استخدم الـ driver الحقيقي بدل الـ fake flows"
    )
    args = parser.parse_args()

    run_debug(
        model_path=args.model,
        n_flows=min(max(args.flows, 1), 6),
        live=args.live,
    )
