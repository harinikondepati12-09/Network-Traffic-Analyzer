from datetime import datetime, timedelta
import random
from config import COMMON_PORTS

def generate_sample_packets(count=250):
    private_ips = [
        "192.168.1.10", "192.168.1.20", "192.168.1.25",
        "10.0.0.15", "10.0.0.20"
    ]
    destinations = [
        "8.8.8.8", "1.1.1.1", "142.250.72.14",
        "172.217.160.78", "192.168.1.1"
    ]
    protocols = ["TCP", "UDP", "ICMP"]
    ports = list(COMMON_PORTS.keys())
    start = datetime.now() - timedelta(minutes=20)
    records = []

    for i in range(count):
        src = random.choice(private_ips)
        dst = random.choice(destinations)
        protocol = random.choice(protocols)
        dst_port = random.choice(ports) if protocol in ("TCP", "UDP") else None
        src_port = random.randint(1024, 65535) if protocol in ("TCP", "UDP") else None

        # Create a few intentionally suspicious-but-synthetic patterns.
        if i % 47 == 0:
            dst_port = random.choice([23, 3389, 445])
        if 150 <= i < 190:
            src = "10.0.0.99"

        records.append({
            "timestamp": (start + timedelta(seconds=i * 5)).isoformat(timespec="seconds"),
            "src_ip": src,
            "dst_ip": dst,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "length": random.randint(60, 1500),
            "interface": "simulation",
            "source": "simulation",
        })
    return records
