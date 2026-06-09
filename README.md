# Network Intrusion Detection System

Dự án phát hiện xâm nhập mạng sử dụng Random Forest trên dataset NSL-KDD. Hỗ trợ phân tích traffic thực tế qua GNS3 + Wireshark.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.4-orange?logo=scikit-learn)

---

## Results

| Evaluation | Accuracy |
|------------|----------|
| Validation (20% split) | 99.89% |
| Official KDDTest+ | 77.63% |
| 5-Fold Cross-Validation | 99.90% +/- 0.02% |

### Confusion Matrix
![Confusion Matrix](results/confusion_matrix.png)

### Feature Importance (Top 15)
![Feature Importance](results/feature_importance.png)

---

## Pipeline

```
NSL-KDD Dataset --> preprocess.py --> train_model.py --> predict.py
                                                           ^
PCAP (Wireshark) --> pcap_to_features.py --> CSV ----------|
```

Hỗ trợ 2 cách predict:
- **CSV**: Từ file NSL-KDD features
- **PCAP**: Từ file capture Wireshark (tự trích xuất 41 features)

---

## Quick Start

```bash
# Cài thư viện
pip install -r requirements.txt

# Tiền xử lý
python src/preprocess.py

# Train model
python src/train_model.py

# Predict
python src/predict.py data/processed/cleaned_test.csv
python src/predict.py data/raw/capture.pcap
```

### Dataset
Download [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) và đặt vào `data/raw/NSL-KDD/`

---

## Project Structure

```
├── src/
│   ├── preprocess.py          # Tiền xử lý dữ liệu
│   ├── train_model.py         # Train + đánh giá model
│   ├── predict.py             # Predict từ CSV hoặc PCAP
│   ├── pcap_to_features.py    # Trích xuất features từ PCAP
│   └── generate_sample_pcap.py
├── data/
│   ├── raw/NSL-KDD/           # Dataset gốc
│   └── processed/             # Cleaned CSV
├── model/
│   └── trained_model.pkl      # Model đã train
├── results/
│   ├── confusion_matrix.png
│   ├── feature_importance.png
│   └── evaluation.txt
├── gns3/                      # Config mô phỏng mạng GNS3
└── requirements.txt
```

## Tech Stack

- **ML**: scikit-learn (Random Forest, Pipeline, Cross-Validation)
- **Data**: Pandas, NumPy
- **Visualization**: Matplotlib, Seaborn
- **Network**: Scapy, GNS3, Wireshark

## Notes

- Gap giữa validation (99.89%) và test (77.63%) là hiện tượng quen thuộc với NSL-KDD — test set chứa các loại tấn công mới mà model chưa thấy khi train
- Top features: `src_bytes`, `dst_bytes`, `flag` — phù hợp với trực giác về network security
