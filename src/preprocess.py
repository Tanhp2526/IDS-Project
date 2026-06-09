import pandas as pd

# 1. Khai báo tên cột (đầy đủ 43 cột theo chuẩn NSL-KDD)
columns = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land","wrong_fragment","urgent","hot",
    "num_failed_logins","logged_in","num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count","srv_count",
    "serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
]

def optimized_preprocess():
    # 1. Đọc cả 2 file
    train_df = pd.read_csv('data/raw/NSL-KDD/KDDTrain+.txt', names=columns)
    test_df = pd.read_csv('data/raw/NSL-KDD/KDDTest+.txt', names=columns)
    
    # Tạo một cột để đánh dấu đâu là train, đâu là test trước khi gộp
    train_df['is_train'] = 1
    test_df['is_train'] = 0
    
    combined_df = pd.concat([train_df, test_df])
    
    # 2. Loại bỏ cột difficulty và chuẩn hóa nhãn về 0-1
    combined_df.drop(['difficulty'], axis=1, inplace=True)
    combined_df['label'] = combined_df['label'].apply(lambda x: 0 if x == 'normal' else 1)

    # 3. KHONG ma hoa o day.
    # De deploy du doan tu du lieu moi (GNS3/Wireshark), ta se dua buoc encoding vao sklearn Pipeline
    # voi OrdinalEncoder(handle_unknown='use_encoded_value') trong train_model.py.

    # 4. Tách lại thành 2 tập ban đầu
    train_final = combined_df[combined_df['is_train'] == 1].drop(['is_train'], axis=1)
    test_final = combined_df[combined_df['is_train'] == 0].drop(['is_train'], axis=1)
    
    train_final.to_csv('data/processed/cleaned_train.csv', index=False)
    test_final.to_csv('data/processed/cleaned_test.csv', index=False)
    
    # 5. In thong ke du lieu
    print("=" * 60)
    print("        THONG KE DU LIEU SAU TIEN XU LY")
    print("=" * 60)
    train_normal = len(train_final[train_final['label'] == 0])
    train_attack = len(train_final[train_final['label'] == 1])
    test_normal = len(test_final[test_final['label'] == 0])
    test_attack = len(test_final[test_final['label'] == 1])
    print(f"\n[DATA] Tap TRAIN: {len(train_final)} mau")
    print(f"   - Normal : {train_normal:>6} ({train_normal / len(train_final) * 100:.1f}%)")
    print(f"   - Attack : {train_attack:>6} ({train_attack / len(train_final) * 100:.1f}%)")
    print(f"\n[DATA] Tap TEST:  {len(test_final)} mau")
    print(f"   - Normal : {test_normal:>6} ({test_normal / len(test_final) * 100:.1f}%)")
    print(f"   - Attack : {test_attack:>6} ({test_attack / len(test_final) * 100:.1f}%)")
    print(f"\n[INFO] So features: {len(train_final.columns) - 1}")
    print(f"[INFO] Cac cot categorical: protocol_type, service, flag")
    print(f"   - protocol_type: {train_final['protocol_type'].nunique()} loai -> {list(train_final['protocol_type'].unique())}")
    print(f"   - service      : {train_final['service'].nunique()} loai")
    print(f"   - flag          : {train_final['flag'].nunique()} loai")
    print("=" * 60)
    print("[OK] Preprocess done. Saved cleaned_train.csv and cleaned_test.csv")

if __name__ == "__main__":
    optimized_preprocess()