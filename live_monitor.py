"""Consent-based short-duration packet metadata demo for a device/network the user is authorized to monitor."""
from collections import Counter
from time import time

def capture_metadata(duration_seconds=10, interface=None):
    try:
        from scapy.all import sniff, IP, TCP, UDP
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed. Run: pip install scapy") from exc
    packets = []
    def collect(packet):
        if IP not in packet:
            return
        protocol, dst_port = "OTHER", None
        if TCP in packet:
            protocol, dst_port = "TCP", int(packet[TCP].dport)
        elif UDP in packet:
            protocol, dst_port = "UDP", int(packet[UDP].dport)
        packets.append({"size": int(len(packet)), "protocol": protocol, "dst_port": dst_port})
    started = time()
    try:
        sniff(prn=collect, timeout=int(duration_seconds), iface=interface or None,
              store=False, filter="ip")
    except PermissionError as exc:
        raise RuntimeError("Capture permission denied. Use only an authorized interface with the required OS permissions.") from exc
    except OSError as exc:
        raise RuntimeError(f"Packet capture could not start: {exc}. Windows may require Npcap.") from exc
    elapsed = max(time() - started, 1.0)
    ports = {p["dst_port"] for p in packets if p["dst_port"] is not None}
    protocol_counts = Counter(p["protocol"] for p in packets)
    total_bytes = sum(p["size"] for p in packets)
    count = len(packets)
    rate = count / elapsed
    indicators = []
    if len(ports) >= 20:
        indicators.append("Many distinct destination ports observed")
    if rate >= 80:
        indicators.append("High packet rate observed during capture window")
    if count == 0:
        status, severity = "No IP packets observed", "Unknown"
    elif len(indicators) >= 2:
        status, severity = "Needs review", "High"
    elif indicators:
        status, severity = "Needs review", "Medium"
    else:
        status, severity = "No obvious threshold trigger", "Low"
    return {
        "capture_seconds": round(elapsed, 1), "packet_count": count,
        "total_bytes": total_bytes, "unique_destination_ports": len(ports),
        "packet_rate_per_second": round(rate, 2),
        "average_packet_size": round(total_bytes / count, 1) if count else 0,
        "protocol_counts": dict(protocol_counts), "indicators": indicators,
        "status": status, "severity": severity,
        "privacy": "Only aggregate packet metadata is retained; IP addresses and payloads are not saved."
    }
