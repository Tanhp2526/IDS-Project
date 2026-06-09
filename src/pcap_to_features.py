# src/pcap_to_features.py
# Chuyển đổi file pcap (Wireshark) -> CSV với 41 features theo chuẩn NSL-KDD
# để đưa vào model đã train.

import sys
import os
import pandas as pd
from collections import defaultdict

try:
    from scapy.all import rdpcap, IP, TCP, UDP, ICMP
except ImportError:
    print("[!] Cần cài scapy: pip install scapy")
    sys.exit(1)


# __ Bảng ánh xạ port -> service (theo chuẩn NSL-KDD) ____________________
PORT_SERVICE_MAP = {
    20: 'ftp_data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
    53: 'domain_u', 79: 'finger', 80: 'http', 110: 'pop_3', 111: 'sunrpc',
    113: 'auth', 119: 'nntp', 139: 'netbios_ssn', 143: 'imap4',
    443: 'http_443', 512: 'exec', 513: 'login', 514: 'shell',
    515: 'printer', 530: 'courier', 540: 'uucp', 993: 'http_443',
    995: 'http_443', 1080: 'other', 3306: 'other', 5432: 'other',
    8080: 'http', 8443: 'http_443',
}

# __ Bảng ánh xạ TCP flags -> flag name (theo chuẩn NSL-KDD) _____________
def get_tcp_flag_name(flags_int):
    """Ánh xạ TCP flags thành tên flag theo NSL-KDD."""
    SYN = 0x02
    ACK = 0x10
    FIN = 0x01
    RST = 0x04
    PSH = 0x08

    if flags_int & RST:
        if flags_int & ACK:
            return 'RSTR'   # Reset with ACK (responder reset)
        return 'REJ'       # Rejected
    if flags_int & SYN:
        if flags_int & ACK:
            return 'S1'    # SYN-ACK seen (connection established from server side)
        return 'S0'        # SYN only (no response — connection attempt)
    if flags_int & FIN:
        return 'SF'        # Normal finish
    if flags_int & ACK:
        return 'SF'        # Established connection (data exchange)
    return 'OTH'           # Other


def get_service(packet):
    """Xác định service dựa trên port đích."""
    if TCP in packet:
        dst_port = packet[TCP].dport
        return PORT_SERVICE_MAP.get(dst_port, 'other')
    elif UDP in packet:
        dst_port = packet[UDP].dport
        if dst_port == 53:
            return 'domain_u'
        return PORT_SERVICE_MAP.get(dst_port, 'other')
    elif ICMP in packet:
        return 'eco_i'     # echo (ping)
    return 'other'


def get_connection_key(packet):
    """Tạo 5-tuple key để nhóm packets thành connections."""
    if IP not in packet:
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    proto = packet[IP].proto  # 6=TCP, 17=UDP, 1=ICMP

    src_port = 0
    dst_port = 0
    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    # Sắp xếp để gom cả 2 chiều vào cùng 1 connection
    if (src_ip, src_port) > (dst_ip, dst_port):
        return (dst_ip, dst_port, src_ip, src_port, proto)
    return (src_ip, src_port, dst_ip, dst_port, proto)


def get_protocol_type(packet):
    """Xác định protocol_type: tcp, udp, hoặc icmp."""
    if TCP in packet:
        return 'tcp'
    elif UDP in packet:
        return 'udp'
    elif ICMP in packet:
        return 'icmp'
    return 'tcp'  # default


def pcap_to_connections(pcap_path):
    """
    Đọc pcap và nhóm packets thành connections.
    Trả về dict: connection_key -> list[packet]
    """
    print(f"[*] Reading pcap: {pcap_path}")
    packets = rdpcap(pcap_path)
    print(f"   Total packets: {len(packets)}")

    connections = defaultdict(list)
    for pkt in packets:
        key = get_connection_key(pkt)
        if key is not None:
            connections[key].append(pkt)

    print(f"   Total connections: {len(connections)}")
    return connections


def extract_features(connections):
    """
    Trích xuất 41 features NSL-KDD cho mỗi connection.
    Trả về DataFrame.
    """
    records = []
    conn_keys = list(connections.keys())

    # Để tính time-based & host-based features, ta cần track lịch sử
    # Ta sẽ dùng sliding window 2 giây (giống KDD original)
    all_conn_info = []  # List of (timestamp, dst_ip, dst_port, service, flag, src_ip, src_port)

    # Bước 1: Trích basic info cho từng connection trước
    for key, pkts in connections.items():
        src_ip, src_port, dst_ip, dst_port, proto = key
        first_pkt = pkts[0]
        last_pkt = pkts[-1]

        # Basic features
        duration = 0
        if hasattr(first_pkt, 'time') and hasattr(last_pkt, 'time'):
            duration = int(float(last_pkt.time) - float(first_pkt.time))
        if duration < 0:
            duration = 0

        protocol_type = get_protocol_type(first_pkt)
        service = get_service(first_pkt)

        # Flag
        flag = 'OTH'
        if TCP in first_pkt:
            # Analyze the connection behavior from all packets
            has_syn = any(TCP in p and (p[TCP].flags & 0x02) for p in pkts)
            has_synack = any(TCP in p and (p[TCP].flags & 0x12) == 0x12 for p in pkts)
            has_fin = any(TCP in p and (p[TCP].flags & 0x01) for p in pkts)
            has_rst = any(TCP in p and (p[TCP].flags & 0x04) for p in pkts)
            has_ack = any(TCP in p and (p[TCP].flags & 0x10) for p in pkts)

            if has_syn and has_synack and has_fin:
                flag = 'SF'      # Normal completed connection
            elif has_syn and has_synack and has_rst:
                flag = 'RSTR'    # Reset by responder
            elif has_syn and not has_synack:
                flag = 'S0'      # SYN only — no response (scan / SYN flood)
            elif has_syn and has_synack and not has_fin and not has_rst:
                flag = 'S1'      # Established but not finished
            elif has_rst:
                flag = 'REJ'     # Connection rejected
            elif has_ack:
                flag = 'SF'      # Data exchanged
            else:
                flag = 'OTH'
        elif UDP in first_pkt:
            flag = 'SF'          # UDP is connectionless -> always "completed"
        elif ICMP in first_pkt:
            flag = 'SF'

        # src_bytes, dst_bytes
        src_bytes = sum(len(p) for p in pkts if IP in p and p[IP].src == src_ip)
        dst_bytes = sum(len(p) for p in pkts if IP in p and p[IP].dst == src_ip)

        # land: 1 nếu src_ip==dst_ip và src_port==dst_port
        land = 1 if (src_ip == dst_ip and src_port == dst_port) else 0

        # wrong_fragment
        wrong_fragment = sum(1 for p in pkts if IP in p and (p[IP].flags & 0x1))  # MF flag

        # urgent
        urgent = sum(1 for p in pkts if TCP in p and p[TCP].urgptr > 0)

        timestamp = float(first_pkt.time) if hasattr(first_pkt, 'time') else 0

        all_conn_info.append({
            'key': key,
            'timestamp': timestamp,
            'src_ip': src_ip, 'src_port': src_port,
            'dst_ip': dst_ip, 'dst_port': dst_port,
            'protocol_type': protocol_type,
            'service': service,
            'flag': flag,
            'duration': duration,
            'src_bytes': src_bytes,
            'dst_bytes': dst_bytes,
            'land': land,
            'wrong_fragment': wrong_fragment,
            'urgent': urgent,
        })

    # Bước 2: Tính time-based và host-based features
    for i, info in enumerate(all_conn_info):

        # __ Content features (cần DPI — set 0 cho traffic cơ bản) _______
        hot = 0
        num_failed_logins = 0
        logged_in = 0
        num_compromised = 0
        root_shell = 0
        su_attempted = 0
        num_root = 0
        num_file_creations = 0
        num_shells = 0
        num_access_files = 0
        num_outbound_cmds = 0
        is_host_login = 0
        is_guest_login = 0

        # __ Time-based features (2-second window) ______________________
        window_conns = [c for c in all_conn_info
                        if 0 <= (info['timestamp'] - c['timestamp']) <= 2.0 and c is not info]

        count = len(window_conns) + 1  # connections to same dst host in 2s
        same_dst = [c for c in window_conns if c['dst_ip'] == info['dst_ip']]
        count = len(same_dst) + 1

        srv_count_list = [c for c in window_conns if c['service'] == info['service']]
        srv_count = len(srv_count_list) + 1

        # serror_rate: % connections với SYN error (S0, S1, S2, S3) trong window
        serror_flags = {'S0', 'S1', 'S2', 'S3'}
        serror_count = sum(1 for c in same_dst if c['flag'] in serror_flags)
        if info['flag'] in serror_flags:
            serror_count += 1
        serror_rate = serror_count / count if count > 0 else 0.0

        srv_serror = sum(1 for c in srv_count_list if c['flag'] in serror_flags)
        if info['flag'] in serror_flags:
            srv_serror += 1
        srv_serror_rate = srv_serror / srv_count if srv_count > 0 else 0.0

        # rerror_rate: % connections bị REJ
        rerror_count = sum(1 for c in same_dst if c['flag'] == 'REJ')
        if info['flag'] == 'REJ':
            rerror_count += 1
        rerror_rate = rerror_count / count if count > 0 else 0.0

        srv_rerror = sum(1 for c in srv_count_list if c['flag'] == 'REJ')
        if info['flag'] == 'REJ':
            srv_rerror += 1
        srv_rerror_rate = srv_rerror / srv_count if srv_count > 0 else 0.0

        # same_srv_rate: % connections cùng service
        same_srv_in_dst = sum(1 for c in same_dst if c['service'] == info['service'])
        same_srv_rate = (same_srv_in_dst + 1) / count if count > 0 else 0.0

        # diff_srv_rate: % connections khác service
        diff_srv_rate = 1.0 - same_srv_rate

        # srv_diff_host_rate
        diff_host_in_srv = sum(1 for c in srv_count_list if c['dst_ip'] != info['dst_ip'])
        srv_diff_host_rate = diff_host_in_srv / srv_count if srv_count > 0 else 0.0

        # __ Host-based features (last 100 connections) _________________
        start_idx = max(0, i - 100)
        host_window = all_conn_info[start_idx:i]

        dst_host_conns = [c for c in host_window if c['dst_ip'] == info['dst_ip']]
        dst_host_count = len(dst_host_conns) + 1

        dst_host_srv_conns = [c for c in dst_host_conns if c['service'] == info['service']]
        dst_host_srv_count = len(dst_host_srv_conns) + 1

        dst_host_same_srv_rate = dst_host_srv_count / dst_host_count if dst_host_count > 0 else 0.0
        dst_host_diff_srv_rate = 1.0 - dst_host_same_srv_rate

        # same_src_port_rate
        same_port = sum(1 for c in dst_host_conns if c['src_port'] == info['src_port'])
        dst_host_same_src_port_rate = (same_port + 1) / dst_host_count if dst_host_count > 0 else 0.0

        # srv_diff_host_rate (host-based)
        diff_host_srv = sum(1 for c in dst_host_srv_conns if c['src_ip'] != info['src_ip'])
        dst_host_srv_diff_host_rate = diff_host_srv / dst_host_srv_count if dst_host_srv_count > 0 else 0.0

        # serror rates (host-based)
        dh_serror = sum(1 for c in dst_host_conns if c['flag'] in serror_flags)
        if info['flag'] in serror_flags:
            dh_serror += 1
        dst_host_serror_rate = dh_serror / dst_host_count if dst_host_count > 0 else 0.0

        dh_srv_serror = sum(1 for c in dst_host_srv_conns if c['flag'] in serror_flags)
        if info['flag'] in serror_flags:
            dh_srv_serror += 1
        dst_host_srv_serror_rate = dh_srv_serror / dst_host_srv_count if dst_host_srv_count > 0 else 0.0

        # rerror rates (host-based)
        dh_rerror = sum(1 for c in dst_host_conns if c['flag'] == 'REJ')
        if info['flag'] == 'REJ':
            dh_rerror += 1
        dst_host_rerror_rate = dh_rerror / dst_host_count if dst_host_count > 0 else 0.0

        dh_srv_rerror = sum(1 for c in dst_host_srv_conns if c['flag'] == 'REJ')
        if info['flag'] == 'REJ':
            dh_srv_rerror += 1
        dst_host_srv_rerror_rate = dh_srv_rerror / dst_host_srv_count if dst_host_srv_count > 0 else 0.0

        # __ Build record _______________________________________________
        record = {
            'duration': info['duration'],
            'protocol_type': info['protocol_type'],
            'service': info['service'],
            'flag': info['flag'],
            'src_bytes': info['src_bytes'],
            'dst_bytes': info['dst_bytes'],
            'land': info['land'],
            'wrong_fragment': info['wrong_fragment'],
            'urgent': info['urgent'],
            'hot': hot,
            'num_failed_logins': num_failed_logins,
            'logged_in': logged_in,
            'num_compromised': num_compromised,
            'root_shell': root_shell,
            'su_attempted': su_attempted,
            'num_root': num_root,
            'num_file_creations': num_file_creations,
            'num_shells': num_shells,
            'num_access_files': num_access_files,
            'num_outbound_cmds': num_outbound_cmds,
            'is_host_login': is_host_login,
            'is_guest_login': is_guest_login,
            'count': round(count),
            'srv_count': round(srv_count),
            'serror_rate': round(serror_rate, 2),
            'srv_serror_rate': round(srv_serror_rate, 2),
            'rerror_rate': round(rerror_rate, 2),
            'srv_rerror_rate': round(srv_rerror_rate, 2),
            'same_srv_rate': round(same_srv_rate, 2),
            'diff_srv_rate': round(diff_srv_rate, 2),
            'srv_diff_host_rate': round(srv_diff_host_rate, 2),
            'dst_host_count': round(dst_host_count),
            'dst_host_srv_count': round(dst_host_srv_count),
            'dst_host_same_srv_rate': round(dst_host_same_srv_rate, 2),
            'dst_host_diff_srv_rate': round(dst_host_diff_srv_rate, 2),
            'dst_host_same_src_port_rate': round(dst_host_same_src_port_rate, 2),
            'dst_host_srv_diff_host_rate': round(dst_host_srv_diff_host_rate, 2),
            'dst_host_serror_rate': round(dst_host_serror_rate, 2),
            'dst_host_srv_serror_rate': round(dst_host_srv_serror_rate, 2),
            'dst_host_rerror_rate': round(dst_host_rerror_rate, 2),
            'dst_host_srv_rerror_rate': round(dst_host_srv_rerror_rate, 2),
        }

        # Lưu thêm metadata (không phải feature) để hiển thị kết quả
        record['_src_ip'] = info['src_ip']
        record['_dst_ip'] = info['dst_ip']
        record['_src_port'] = info['src_port']
        record['_dst_port'] = info['dst_port']

        records.append(record)

    df = pd.DataFrame(records)
    return df


def convert_pcap_to_csv(pcap_path, output_csv=None):
    """
    Main function: đọc pcap -> trích xuất features -> lưu CSV.
    """
    connections = pcap_to_connections(pcap_path)

    if len(connections) == 0:
        print("[!] Không tìm thấy connection nào trong file pcap.")
        return None

    df = extract_features(connections)

    if output_csv is None:
        base = os.path.splitext(os.path.basename(pcap_path))[0]
        output_csv = f"data/processed/{base}_features.csv"

    os.makedirs(os.path.dirname(output_csv), exist_ok=True)
    df.to_csv(output_csv, index=False)
    print(f"\n[OK] Extracted {len(df)} connections -> {output_csv}")
    print(f"   Columns: {len([c for c in df.columns if not c.startswith('_')])} features + metadata")
    return output_csv


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python src/pcap_to_features.py <path_to_pcap> [output_csv]")
        print("Example: python src/pcap_to_features.py data/raw/capture.pcap")
        sys.exit(1)

    pcap_file = sys.argv[1]
    out_csv = sys.argv[2] if len(sys.argv) > 2 else None
    convert_pcap_to_csv(pcap_file, out_csv)
