from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP

def packet_to_record(packet, interface=None, source="live"):
    timestamp = datetime.now().isoformat(timespec="seconds")
    src_ip = dst_ip = "Unknown"
    src_port = dst_port = None
    protocol = "OTHER"

    if IP in packet:
        src_ip, dst_ip = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src_ip, dst_ip = packet[IPv6].src, packet[IPv6].dst

    if TCP in packet:
        protocol = "TCP"
        src_port, dst_port = packet[TCP].sport, packet[TCP].dport
    elif UDP in packet:
        protocol = "UDP"
        src_port, dst_port = packet[UDP].sport, packet[UDP].dport
    elif ICMP in packet:
        protocol = "ICMP"

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": len(packet),
        "interface": interface or "default",
        "source": source,
    }

def capture_packets(count=100, interface=None, timeout=30):
    records = []
    def callback(packet):
        records.append(packet_to_record(packet, interface, "live"))
    sniff(iface=interface, prn=callback, count=count, timeout=timeout, store=False)
    return records
