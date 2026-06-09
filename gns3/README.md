# Huong Dan Mo Phong IDS Tren GNS3

## TOPOLOGY

```
    LAN 1 (10.0.0.0/24)                    LAN 2 (192.168.217.0/24)

  [Ubuntu]        [Switch1]     [Router]     [Switch2]        [VPCS]
  (Attacker)                    (C3745)                       (Victim)
  10.0.0.10        f0/0: 10.0.0.1   f0/1: 192.168.217.1         192.168.217.10
```

### Bang dia chi IP

| Thiet bi         | IP              | Vai tro          |
|------------------|-----------------|------------------|
| Router f0/0      | 10.0.0.1   | Gateway LAN 1    |
| Router f0/1      | 192.168.217.1        | Gateway LAN 2    |
| Ubuntu           | 10.0.0.10  | Attacker         |
| VPCS (PC1)       | 192.168.217.10       | Victim           |

---

## BUOC 1: CHUAN BI

### 1.1 Cai dat Ubuntu VM trong VMware

1. Mo VMware Workstation
2. Import Ubuntu VM (File -> Open hoac Import)
3. Cau hinh RAM: 2048 MB (2 GB)
4. Network Adapter: de mac dinh (GNS3 se tu quan ly)

### 1.2 Cai cong cu tan cong tren Ubuntu

Truoc khi lien ket voi GNS3, can cai nmap va hping3:

1. Trong VMware, tam doi Network Adapter cua Ubuntu sang **NAT** (de co internet)
2. Bat Ubuntu, mo Terminal, chay:
```bash
sudo apt update && sudo apt install nmap hping3 -y
```
3. Tat Ubuntu
4. Doi Network Adapter ve **Host-only** (hoac de nguyen, GNS3 tu doi)

### 1.3 Them Ubuntu vao GNS3

1. Trong GNS3: Edit -> Preferences -> VMware -> VMware VMs
2. Click **New** -> chon "Run this VM on my local computer" -> Next
3. Chon **Ubuntu** tu danh sach -> Finish
4. Chon Ubuntu -> click **Edit** -> tab Network:
   - Tick "Allow GNS3 to use any configured VMware adapter"
5. OK -> Apply -> OK

### 1.4 Cau hinh VMnet (neu bi loi)

1. GNS3: Edit -> Preferences -> VMware
2. Nhan nut **Configure** de tao VMnet interfaces
3. Cho chay xong -> Apply -> OK

---

## BUOC 2: TAO PROJECT VA DUNG TOPOLOGY

### 2.1 Tao project

1. File -> New blank project
2. Ten: `IDS_Network`
3. OK

### 2.2 Keo tha thiet bi

Tu panel "All devices", keo lan luot vao workspace:
1. **Ubuntu** (ben trai)
2. **Ethernet switch** (canh Ubuntu)
3. **Router** hoac **C3745** (o giua)
4. **Ethernet switch** thu 2 (canh Router)
5. **VPCS** (ben phai)

### 2.3 Noi cap

1. Click icon cable tren toolbar
2. Ubuntu Ethernet0 -> Switch1 Ethernet0
3. Switch1 Ethernet1 -> Router FastEthernet0/0
4. Router FastEthernet0/1 -> Switch2 Ethernet0
5. Switch2 Ethernet1 -> VPCS Ethernet0

---

## BUOC 3: CAU HINH IP

### 3.1 Start tat ca

Nhan nut Play (tam giac xanh) tren toolbar. Doi 1-2 phut cho Ubuntu boot.

### 3.2 Cau hinh Router (C3745)

Double-click vao Router -> doi thay `Router>` -> go:

```
enable
configure terminal
interface FastEthernet0/0
ip address 10.0.0.1 255.255.255.0
no shutdown
exit
interface FastEthernet0/1
ip address 192.168.217.1 255.255.255.0
no shutdown
exit
exit
write memory
```

> Luu y: Lenh `write memory` se luu cau hinh, restart khong bi mat.

### 3.3 Cau hinh VPCS (Victim)

Double-click vao PC1 (VPCS) -> go:

```
ip 192.168.217.10/24 192.168.217.1
```

### 3.4 Cau hinh Ubuntu (Attacker)

Chuyen sang VMware -> vao Ubuntu -> mo Terminal -> go:

```bash
sudo ip addr add 10.0.0.10/24 dev ens33
sudo ip link set ens33 up
sudo ip route add 192.168.217.0/24 via 10.0.0.1
```

> Luu y: `ens33` la ten card mang. Neu loi, go `ip addr` de xem ten card mang that.

### 3.5 Test ket noi

Tren Ubuntu Terminal:

```bash
ping 192.168.217.10 -c 3
```

Thay reply -> mang da thong!

---

## BUOC 4: BAT GOI TIN VA TAN CONG

### 4.1 Bat Wireshark capture

1. Trong GNS3, click phai vao duong day giua **Router1** va **Switch2**
2. Chon "Start capture"
3. Bo tick "Start the capture visualization program" (tranh loi)
4. OK

> File pcap se tu dong luu tai:
> `gns3/ids-project/ids-project/project-files/captures/`

### 4.2 Tao traffic binh thuong

Tren Ubuntu Terminal:

```bash
ping 192.168.217.10 -c 10
```

Doi ping xong (10 giay).

### 4.3 Tan cong thu 1: Port Scan

```bash
sudo nmap -sS 192.168.217.10
```

Doi nmap chay xong (10-20 giay). Tu dong dung.

### 4.4 Tan cong thu 2: SYN Flood

```bash
sudo hping3 -S --flood -p 80 192.168.217.10
```

Chay **3 giay** roi nhan **Ctrl+C** de dung.

> QUAN TRONG: Chi chay 3-5 giay! Neu chay lau, file pcap se rat lon va xu ly cham.

### 4.5 Tan cong thu 3: Ping Flood

```bash
sudo ping -f 192.168.217.10
```

Chay **3 giay** roi nhan **Ctrl+C** de dung.

### 4.6 Dung capture

1. Quay lai GNS3
2. Click phai vao duong day -> "Stop capture"

---

## BUOC 5: CHAY IDS PREDICTION

### 5.1 Mo Command Prompt tren Windows

```
cd "C:\Users\NGOC TU\OneDrive\Desktop\IDS-Project"
.venv\Scripts\activate
```

### 5.2 Tim file pcap

```
dir /s /b gns3\*.pcap
```

Hoac dung PowerShell:
```powershell
Get-ChildItem -Path "gns3" -Recurse -Filter "*.pcap" | Format-List Name, Length, LastWriteTime
```

### 5.3 Chay du doan

```
python src/predict.py "gns3\ids-project\ids-project\project-files\captures\Router1_Ethernet01_to_Switch2_Ethernet0.pcap"
```

### 5.4 Ket qua mong doi

```
SUMMARY
   Total connections : 48563
   [OK] Normal       : 995 (2.0%)
   [!!] Attack       : 47568 (98.0%)

   [ALERT] Phat hien 47568 ket noi bat thuong!
```

Model AI phan biet chinh xac:
- Traffic binh thuong (ping) -> NORMAL
- Traffic tan cong (nmap, SYN flood, ping flood) -> ATTACK

---

## KET QUA TRAINING MODEL

| Metric                        | Gia tri            |
|-------------------------------|--------------------|
| Internal Validation Accuracy  | 99.89%             |
| 5-Fold Cross-Validation       | 99.90% +/- 0.02%  |
| KDDTest+ Accuracy             | 77.63%             |
| Model                         | RandomForest (300) |
| Dataset                       | NSL-KDD            |

---

## CAU TRUC PROJECT

```
IDS-Project/
|-- data/
|   |-- raw/
|   |   |-- NSL-KDD/                # Dataset goc
|   |   |-- sample_pcap/            # Pcap mau (test)
|   |-- processed/                  # CSV da xu ly
|-- model/
|   |-- trained_model.pkl           # Model da train
|-- src/
|   |-- preprocess.py               # Tien xu ly NSL-KDD
|   |-- train_model.py              # Train + evaluate model
|   |-- pcap_to_features.py         # Chuyen pcap -> 41 features
|   |-- predict.py                  # Du doan tu CSV hoac PCAP
|   |-- generate_sample_pcap.py     # Tao pcap mau
|-- gns3/
|   |-- README.md                   # Huong dan nay
|   |-- ids-project/                # Project GNS3
|-- results/
|   |-- evaluation.txt              # Bao cao danh gia
|   |-- confusion_matrix.png        # Bieu do confusion matrix
|   |-- feature_importance.png      # Bieu do feature importance
|   |-- prediction_output.csv       # Ket qua du doan
|-- requirements.txt                # Thu vien Python
```

---

## SCREENSHOTS CAN CHUP CHO BAO CAO

1. Topology GNS3 (man hinh GNS3 voi 5 thiet bi)
2. Console Router (cau hinh IP)
3. Ubuntu Terminal (cac lenh tan cong)
4. Wireshark hoac capture dialog
5. Ket qua predict.py (NORMAL)
6. Ket qua predict.py (ATTACK + SUMMARY)
7. Confusion matrix (file results/confusion_matrix.png)
8. Feature importance (file results/feature_importance.png)

---

## TROUBLESHOOTING

### Ubuntu khong ping duoc VPCS
- Kiem tra IP: `ip addr show ens33`
- Kiem tra route: `ip route`
- Kiem tra Router da bat interface chua: `show ip interface brief`

### Loi "No VMnet interface available"
- GNS3: Edit -> Preferences -> VMware -> nhan Configure

### Ubuntu can qua nhieu RAM
- VMware: Ubuntu -> Settings -> Memory -> doi xuong 2048 MB

### File pcap qua lon, xu ly cham
- Chi chay flood 3-5 giay
- Hoac dung Ctrl+C som hon

### Lenh nmap/hping3 khong tim thay
- Cai dat: `sudo apt install nmap hping3 -y`
- Can co internet (doi Network Adapter sang NAT tam thoi)
