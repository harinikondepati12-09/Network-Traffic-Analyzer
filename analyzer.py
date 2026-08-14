from collections import Counter
from datetime import datetime
import pandas as pd
from config import SPIKE_THRESHOLD, REPEATED_ACCESS_THRESHOLD

SUSPICIOUS_PORTS = {23: "Telnet", 445: "SMB", 3389: "RDP"}

def analyze_packets(df):
    if df.empty:
        return {
            "total_packets": 0, "total_bytes": 0,
            "protocol_counts": {}, "top_sources": {}, "top_destinations": {}
        }
    return {
        "total_packets": int(len(df)),
        "total_bytes": int(pd.to_numeric(df["length"], errors="coerce").fillna(0).sum()),
        "protocol_counts": df["protocol"].value_counts().to_dict(),
        "top_sources": df["src_ip"].value_counts().head(10).to_dict(),
        "top_destinations": df["dst_ip"].value_counts().head(10).to_dict(),
    }

def detect_alerts(df):
    if df.empty:
        return []

    alerts = []
    work = df.copy()
    work["length"] = pd.to_numeric(work["length"], errors="coerce").fillna(0)
    work["dst_port"] = pd.to_numeric(work["dst_port"], errors="coerce")

    # 1. Repeated access attempts
    counts = work.groupby(["src_ip", "dst_ip"]).size().reset_index(name="count")
    for _, row in counts[counts["count"] >= REPEATED_ACCESS_THRESHOLD].iterrows():
        alerts.append({
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "alert_type": "Repeated Access",
            "severity": "Medium",
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "description": f'{int(row["count"])} packets observed between the same source and destination.'
        })

    # 2. Suspicious destination ports
    for port, service in SUSPICIOUS_PORTS.items():
        hits = work[work["dst_port"] == port]
        if not hits.empty:
            for _, row in hits.head(5).iterrows():
                alerts.append({
                    "timestamp": str(row["timestamp"]),
                    "alert_type": "Unusual Port",
                    "severity": "High" if port in (23, 3389) else "Medium",
                    "src_ip": row["src_ip"],
                    "dst_ip": row["dst_ip"],
                    "description": f"Traffic observed to {service} destination port {port}."
                })

    # 3. High-volume source
    source_counts = work["src_ip"].value_counts()
    for src, count in source_counts.items():
        if count >= SPIKE_THRESHOLD:
            alerts.append({
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "alert_type": "Traffic Spike",
                "severity": "Medium",
                "src_ip": src,
                "dst_ip": "Multiple",
                "description": f"Source generated {int(count)} packets in the analyzed sample."
            })

    return alerts

def severity_counts(alerts):
    return Counter(a["severity"] for a in alerts)
