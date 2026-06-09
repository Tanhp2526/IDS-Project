# src/generate_sample_pcap.py
# Tạo file pcap mẫu để test pipeline (không cần GNS3/Wireshark)
# Gồm cả traffic NORMAL và ATTACK

import sys
import os

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, Ether, Raw,
        wrpcap, RandShort
    )
except ImportError:
    print("[!] Cần cài scapy: pip install scapy")
    sys.exit(1)


def generate_normal_traffic():
    """Tạo lưu lượng bình thường: HTTP, DNS, SSH."""
    packets = []

    # __ 1. HTTP GET request (normal web browsing) _______________________
    client_ip = "192.168.1.10"
    server_ip = "10.0.0.1"

    # TCP 3-way handshake
    syn = IP(src=client_ip, dst=server_ip) / TCP(sport=45321, dport=80, flags="S")
    synack = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=45321, flags="SA")
    ack = IP(src=client_ip, dst=server_ip) / TCP(sport=45321, dport=80, flags="A")
    # HTTP GET
    http_req = IP(src=client_ip, dst=server_ip) / TCP(sport=45321, dport=80, flags="PA") / Raw(load="GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    http_resp = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=45321, flags="PA") / Raw(load="HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + "A" * 100)
    # FIN
    fin1 = IP(src=client_ip, dst=server_ip) / TCP(sport=45321, dport=80, flags="FA")
    fin2 = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=45321, flags="FA")

    packets.extend([syn, synack, ack, http_req, http_resp, fin1, fin2])

    # __ 2. DNS query (normal) __________________________________________
    dns_req = IP(src=client_ip, dst="8.8.8.8") / UDP(sport=12345, dport=53) / Raw(load=b"\x00" * 30)
    dns_resp = IP(src="8.8.8.8", dst=client_ip) / UDP(sport=53, dport=12345) / Raw(load=b"\x00" * 60)
    packets.extend([dns_req, dns_resp])

    # __ 3. SSH session (normal) ________________________________________
    ssh_syn = IP(src=client_ip, dst="10.0.0.2") / TCP(sport=54321, dport=22, flags="S")
    ssh_synack = IP(src="10.0.0.2", dst=client_ip) / TCP(sport=22, dport=54321, flags="SA")
    ssh_ack = IP(src=client_ip, dst="10.0.0.2") / TCP(sport=54321, dport=22, flags="A")
    ssh_data = IP(src=client_ip, dst="10.0.0.2") / TCP(sport=54321, dport=22, flags="PA") / Raw(load="SSH-2.0-OpenSSH_8.0\r\n")
    ssh_resp = IP(src="10.0.0.2", dst=client_ip) / TCP(sport=22, dport=54321, flags="PA") / Raw(load="SSH-2.0-OpenSSH_8.0\r\n")
    ssh_fin = IP(src=client_ip, dst="10.0.0.2") / TCP(sport=54321, dport=22, flags="FA")
    ssh_finack = IP(src="10.0.0.2", dst=client_ip) / TCP(sport=22, dport=54321, flags="FA")
    packets.extend([ssh_syn, ssh_synack, ssh_ack, ssh_data, ssh_resp, ssh_fin, ssh_finack])

    # __ 4. Thêm vài kết nối HTTP bình thường nữa ______________________
    for i in range(3):
        sport = 50000 + i
        s = IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=80, flags="S")
        sa = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=sport, flags="SA")
        a = IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=80, flags="A")
        d = IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=80, flags="PA") / Raw(load=f"GET /page{i} HTTP/1.1\r\n\r\n")
        r = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=sport, flags="PA") / Raw(load="HTTP/1.1 200 OK\r\n\r\nOK")
        f1 = IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=80, flags="FA")
        f2 = IP(src=server_ip, dst=client_ip) / TCP(sport=80, dport=sport, flags="FA")
        packets.extend([s, sa, a, d, r, f1, f2])

    return packets


def generate_attack_traffic():
    """Tạo lưu lượng tấn công: SYN Flood, Port Scan, Ping Flood."""
    packets = []
    attacker_ip = "192.168.1.100"
    victim_ip = "10.0.0.1"

    # __ 1. SYN Flood (DoS — neptune) __________________________________
    # Gửi rất nhiều SYN mà không hoàn thành 3-way handshake
    print("   Generating SYN flood packets...")
    for i in range(50):
        sport = 30000 + i
        syn = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=sport, dport=80, flags="S")
        packets.append(syn)

    # __ 2. Port Scan (Probe — portsweep) ______________________________
    # Scan nhiều port khác nhau trên victim
    print("   Generating port scan packets...")
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                  993, 995, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
    for port in scan_ports:
        syn = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=44444, dport=port, flags="S")
        # Victim trả RST (port closed)
        rst = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=port, dport=44444, flags="RA")
        packets.extend([syn, rst])

    # __ 3. ICMP Flood (DoS — smurf) __________________________________
    print("   Generating ICMP flood packets...")
    for i in range(30):
        ping = IP(src=attacker_ip, dst=victim_ip) / ICMP(type=8) / Raw(load=b"X" * 1000)
        packets.append(ping)

    # __ 4. UDP Flood __________________________________________________
    print("   Generating UDP flood packets...")
    for i in range(20):
        udp_flood = IP(src=attacker_ip, dst=victim_ip) / UDP(sport=55555, dport=53) / Raw(load=b"\x00" * 500)
        packets.append(udp_flood)

    return packets


def main():
    output_dir = "data/raw/sample_pcap"
    os.makedirs(output_dir, exist_ok=True)

    print("=" * 60)
    print("   GENERATING SAMPLE PCAP FILES")
    print("=" * 60)

    # __ File 1: Mixed traffic (Normal + Attack) ________________________
    print("\n[1] Generating mixed traffic (normal + attack)...")
    normal_pkts = generate_normal_traffic()
    attack_pkts = generate_attack_traffic()
    all_pkts = normal_pkts + attack_pkts

    mixed_path = os.path.join(output_dir, "mixed_traffic.pcap")
    wrpcap(mixed_path, all_pkts)
    print(f"   [OK] Saved {len(all_pkts)} packets -> {mixed_path}")

    # __ File 2: Normal only ___________________________________________
    normal_path = os.path.join(output_dir, "normal_traffic.pcap")
    wrpcap(normal_path, normal_pkts)
    print(f"   [OK] Saved {len(normal_pkts)} packets -> {normal_path}")

    # __ File 3: Attack only ___________________________________________
    attack_path = os.path.join(output_dir, "attack_traffic.pcap")
    wrpcap(attack_path, attack_pkts)
    print(f"   [OK] Saved {len(attack_pkts)} packets -> {attack_path}")

    print(f"\n[DONE] Generated 3 pcap files in {output_dir}/")
    print(f"\n[NEXT STEPS]")
    print(f"   1. python src/pcap_to_features.py {mixed_path}")
    print(f"   2. python src/predict.py data/processed/mixed_traffic_features.csv")
    print(f"   Or directly:")
    print(f"   python src/predict.py {mixed_path}")


if __name__ == '__main__':
    main()
