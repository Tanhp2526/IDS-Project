# src/predict.py — Dự đoán tấn công từ file CSV hoặc PCAP
import joblib
import pandas as pd
import sys
import os

MODEL_PATH = 'model/trained_model.pkl'

FEATURE_COLS = [
    'duration','protocol_type','service','flag','src_bytes','dst_bytes',
    'land','wrong_fragment','urgent','hot','num_failed_logins','logged_in',
    'num_compromised','root_shell','su_attempted','num_root',
    'num_file_creations','num_shells','num_access_files','num_outbound_cmds',
    'is_host_login','is_guest_login','count','srv_count','serror_rate',
    'srv_serror_rate','rerror_rate','srv_rerror_rate','same_srv_rate',
    'diff_srv_rate','srv_diff_host_rate','dst_host_count','dst_host_srv_count',
    'dst_host_same_srv_rate','dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate',
    'dst_host_serror_rate','dst_host_srv_serror_rate',
    'dst_host_rerror_rate','dst_host_srv_rerror_rate'
]

# Metadata columns (from pcap_to_features.py) — not features
META_COLS = ['_src_ip', '_dst_ip', '_src_port', '_dst_port']


def load_model():
    """Load trained model pipeline."""
    if not os.path.exists(MODEL_PATH):
        print(f"[!] Model not found: {MODEL_PATH}")
        print("    Run 'python src/train_model.py' first.")
        sys.exit(1)
    return joblib.load(MODEL_PATH)


def predict_from_csv(csv_path):
    """Dự đoán từ file CSV (đã có 41 features)."""
    model = load_model()
    df = pd.read_csv(csv_path)

    # Kiểm tra xem có metadata columns không (từ pcap_to_features)
    has_meta = all(col in df.columns for col in META_COLS)
    meta_df = df[META_COLS].copy() if has_meta else None

    # Lấy chỉ 41 features để predict
    X = df[FEATURE_COLS]
    preds = model.predict(X)
    probs = model.predict_proba(X)[:, 1]

    df['prediction'] = ['>> ATTACK' if p == 1 else '   NORMAL' for p in preds]
    df['confidence'] = (probs * 100).round(2)

    # __ Hiển thị kết quả ________________________________________________
    print("\n" + "=" * 70)
    print("   PREDICTION RESULTS")
    print("=" * 70)

    if has_meta:
        # Hiển thị đẹp với thông tin IP
        for idx, row in df.iterrows():
            status = row['prediction']
            conf = row['confidence']
            src = f"{row['_src_ip']}:{row['_src_port']}"
            dst = f"{row['_dst_ip']}:{row['_dst_port']}"
            proto = row['protocol_type']
            svc = row['service']
            flag = row['flag']

            print(f"\n   Connection #{idx + 1}")
            print(f"   {src} -> {dst}")
            print(f"   Protocol: {proto} | Service: {svc} | Flag: {flag}")
            print(f"   src_bytes: {row['src_bytes']} | dst_bytes: {row['dst_bytes']}")
            print(f"   > Result: {status} (confidence: {conf}%)")
            print(f"   {'_' * 50}")
    else:
        # Hiển thị đơn giản cho CSV không có metadata
        display_cols = ['protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
                        'prediction', 'confidence']
        available = [c for c in display_cols if c in df.columns]
        print(df[available].to_string(index=True))

    # __ Tóm tắt ________________________________________________________
    total = len(df)
    attacks = sum(preds)
    normals = total - attacks

    print("\n" + "=" * 70)
    print("   SUMMARY")
    print("=" * 70)
    print(f"   Total connections : {total}")
    print(f"   [OK] Normal       : {normals} ({normals/total*100:.1f}%)")
    print(f"   [!!] Attack       : {attacks} ({attacks/total*100:.1f}%)")

    if attacks > 0:
        print(f"\n   [ALERT] Phat hien {attacks} ket noi bat thuong!")
    else:
        print(f"\n   [OK] Tat ca ket noi deu binh thuong.")
    print("=" * 70)

    # __ Lưu file kết quả ________________________________________________
    os.makedirs("results", exist_ok=True)
    output_path = "results/prediction_output.csv"
    df.to_csv(output_path, index=False)
    print(f"\n[SAVED] -> {output_path}")
    return df


def predict_from_pcap(pcap_path):
    """Dự đoán từ file PCAP (Wireshark capture)."""
    from pcap_to_features import convert_pcap_to_csv

    print("[Step 1] Converting PCAP -> CSV features...")
    csv_path = convert_pcap_to_csv(pcap_path)

    if csv_path is None:
        print("[!] Failed to extract features from pcap.")
        return None

    print("\n[Step 2] Running predictions...")
    return predict_from_csv(csv_path)


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python src/predict.py <file.csv>    # From CSV (NSL-KDD features)")
        print("  python src/predict.py <file.pcap>   # From PCAP (Wireshark capture)")
        print("\nExamples:")
        print("  python src/predict.py data/processed/sample_features.csv")
        print("  python src/predict.py data/raw/wireshark_capture/capture.pcap")
        sys.exit(1)

    input_path = sys.argv[1]

    if not os.path.exists(input_path):
        print(f"[!] File not found: {input_path}")
        sys.exit(1)

    # Auto-detect input type
    if input_path.endswith('.pcap') or input_path.endswith('.pcapng'):
        predict_from_pcap(input_path)
    elif input_path.endswith('.csv'):
        predict_from_csv(input_path)
    else:
        print(f"[!] Unsupported file type. Use .csv or .pcap/.pcapng")
        sys.exit(1)