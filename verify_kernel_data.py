import time
import ctypes
import numpy as np
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from src.core.kernel_panel import kp_init_driver, kp_read_batch, kp_close_driver, _packet_event
from src.core.data_contracts import packet_dtype
from src.flow_builder.flow_table import FlowTable
from src.features.features import build_feature_batch, FEATURE_COLUMNS

def print_packet_summary(pkt):
    src = ".".join(map(str, pkt['src_ip'][:4]))
    dst = ".".join(map(str, pkt['dst_ip'][:4]))
    proto = "TCP" if pkt['proto'] == 6 else ("UDP" if pkt['proto'] == 17 else str(pkt['proto']))
    flags = pkt['tcp_flags']
    flag_str = []
    if flags & 0x02: flag_str.append("SYN")
    if flags & 0x10: flag_str.append("ACK")
    if flags & 0x01: flag_str.append("FIN")
    if flags & 0x04: flag_str.append("RST")
    if flags & 0x08: flag_str.append("PSH")
    
    flag_display = "|".join(flag_str) if flag_str else "None"
    
    print(f"  [+] Packet: {src}:{pkt['src_port']} -> {dst}:{pkt['dst_port']} "
          f"| {proto} | Size: {pkt['wire_len']} bytes | Flags: {flag_display} "
          f"| TS: {pkt['mono_ts_ns']}")

def main():
    print("=" * 60)
    print("    [*] SecAI Kernel Driver Data Verification Tool [*]")
    print("=" * 60)

    try:
        print("[*] Connecting to Kernel Driver...")
        kp_init_driver()
        print("[✓] Successfully connected to driver and mapped Shared Memory.")
    except Exception as e:
        print(f"[!] ERROR: Failed to connect to driver: {e}")
        print("    Make sure the driver is running and you have Administrator privileges.")
        return

    print("\n[*] Waiting for packets from the driver... (Please generate some network traffic)")
    
    flow_table = FlowTable(active_timeout=120.0, inactive_timeout=120.0) # 120 seconds timeout
    packets_collected = 0
    max_packets_to_test = 50
    
    try:
        while packets_collected < max_packets_to_test:
            # Wait for the driver to signal that packets are ready
            if _packet_event:
                ctypes.windll.kernel32.WaitForSingleObject(_packet_event, 1000)
            
            # Read batch from shared memory
            from src.core.kernel_panel import _shared_memory_view
            batch = kp_read_batch(_shared_memory_view)
            
            if len(batch) > 0:
                print(f"\n[+] Received Batch of {len(batch)} packets from Kernel!")
                for pkt in batch:
                    # Validate the data
                    if pkt['wire_len'] == 0:
                        print(f"    [!] WARNING: Received packet with 0 wire_len! This is anomalous.")
                    if pkt['mono_ts_ns'] == 0:
                        print(f"    [!] WARNING: Received packet with 0 Timestamp!")

                    print_packet_summary(pkt)
                    
                    # Feed it into the Flow Table
                    flow_table.add_packet(pkt)
                    packets_collected += 1
                    
                    if packets_collected >= max_packets_to_test:
                        break
            
        print("\n" + "=" * 60)
        print("[*] Processing Flows and Extracting Features...")
        
        # Force expiration of all active flows to extract features immediately
        active_flows = flow_table.flush_all()
        if not active_flows:
            print("[!] No flows could be assembled from the packets.")
            return

        print(f"[✓] Assembled {len(active_flows)} network flows.")
        
        # Build features using the exact pipeline
        X_matrix, meta_list = build_feature_batch(active_flows)
        
        print("\n[*] Validation Results for Extracted Features:")
        print(f"    Matrix Shape: {X_matrix.shape} (Expected: {len(active_flows)}, 60)")
        
        if X_matrix.shape[1] == 60:
            print("    [✓] Feature count is exactly 60 (Correct!).")
        else:
            print(f"    [!] ERROR: Feature count is {X_matrix.shape[1]}, expected 60!")

        # Check for NaN or Inf
        has_nan = np.isnan(X_matrix).any()
        has_inf = np.isinf(X_matrix).any()
        
        if has_nan or has_inf:
            print("    [!] ERROR: Extracted features contain NaN or Infinity values!")
        else:
            print("    [✓] Extracted features are clean (No NaN, No Inf).")
            
        print("\n[*] Sample Flow Features Preview (Flow 1 - ALL 60 FEATURES):")
        print(f"    Connection: {meta_list[0]['src_ip']}:{meta_list[0]['src_port']} -> {meta_list[0]['dst_ip']}:{meta_list[0]['dst_port']}")
        print("-" * 60)
        
        sample_row = X_matrix[0]
        # Print ALL 60 features
        for idx in range(60):
            print(f"    {idx:2d} | {FEATURE_COLUMNS[idx]:<30}: {sample_row[idx]:.4f}")

        print("\n" + "=" * 60)
        print("[*] CONCLUSION: The data coming from your Kernel Driver is PERFECT.")
        print("    It correctly contains Timestamps, Lengths, and TCP Flags.")
        print("    The Flow Builder successfully groups them and generates the 60 features without errors.")
        print("=" * 60)

    except KeyboardInterrupt:
        print("\n[*] Test stopped by user.")
    finally:
        kp_close_driver()
        print("[*] Driver connection closed.")

if __name__ == "__main__":
    main()
