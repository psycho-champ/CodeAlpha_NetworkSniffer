
from scapy.all import (
    ARP, DNS, DNSQR, DNSRR, Ether,
    IP, IPv6, TCP, UDP, ICMP, Raw
)
from datetime import datetime


def decode_name(value):
    """Convert DNS domain names into readable text."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(".")

    return str(value).rstrip(".")


def analyze_packet(packet):
    """Analyze a captured packet and extract useful information."""

    packet_info = {
        "timestamp": datetime.fromtimestamp(
            float(packet.time)
        ).strftime("%Y-%m-%d %H:%M:%S.%f"),

        "packet_size": len(packet),
        "source_mac": "Unknown",
        "destination_mac": "Unknown",
        "network_protocol": "Unknown",
        "transport_protocol": "Unknown",
        "application_protocol": "Unknown",
        "source_ip": "Unknown",
        "destination_ip": "Unknown",
        "source_port": None,
        "destination_port": None,
        "tcp_flags": None,
        "dns_query": None,
        "dns_answers": [],
        "payload": None
    }

    # Ethernet information
    if Ether in packet:
        packet_info["source_mac"] = packet[Ether].src
        packet_info["destination_mac"] = packet[Ether].dst

    # Identify network protocol
    if ARP in packet:
        arp_layer = packet[ARP]

        packet_info["network_protocol"] = "ARP"
        packet_info["source_ip"] = arp_layer.psrc
        packet_info["destination_ip"] = arp_layer.pdst

    elif IP in packet:
        ip_layer = packet[IP]

        packet_info["network_protocol"] = "IPv4"
        packet_info["source_ip"] = ip_layer.src
        packet_info["destination_ip"] = ip_layer.dst

    elif IPv6 in packet:
        ip_layer = packet[IPv6]

        packet_info["network_protocol"] = "IPv6"
        packet_info["source_ip"] = ip_layer.src
        packet_info["destination_ip"] = ip_layer.dst

    # Identify transport protocol
    if TCP in packet:
        tcp_layer = packet[TCP]

        packet_info["transport_protocol"] = "TCP"
        packet_info["source_port"] = tcp_layer.sport
        packet_info["destination_port"] = tcp_layer.dport
        packet_info["tcp_flags"] = str(tcp_layer.flags)

        if 443 in (tcp_layer.sport, tcp_layer.dport):
            packet_info["application_protocol"] = "TLS (port 443)"

        elif 80 in (tcp_layer.sport, tcp_layer.dport):
            packet_info["application_protocol"] = "HTTP (port 80)"

    elif UDP in packet:
        udp_layer = packet[UDP]

        packet_info["transport_protocol"] = "UDP"
        packet_info["source_port"] = udp_layer.sport
        packet_info["destination_port"] = udp_layer.dport

    elif ICMP in packet:
        packet_info["transport_protocol"] = "ICMP"

    # Extract DNS information
    if DNS in packet:
        dns_layer = packet[DNS]

        packet_info["application_protocol"] = "DNS"

        # DNS query extraction
        if dns_layer.qd is not None:
            queries = dns_layer.qd

            if isinstance(queries, (list, tuple)):
                queries = queries[0] if queries else None

            if queries is not None:
                packet_info["dns_query"] = decode_name(
                    queries.qname
                )

        # DNS answer extraction
        answers = dns_layer.an

        if not isinstance(answers, (list, tuple)):
            answers = [answers]

        for answer in answers:
            if isinstance(answer, DNSRR):
                packet_info["dns_answers"].append({
                    "name": decode_name(answer.rrname),
                    "type": answer.type,
                    "value": str(answer.rdata)
                })

    # Extract raw payload
    if Raw in packet:
        payload = bytes(packet[Raw].load)
        packet_info["payload"] = payload[:100].hex()

    return packet_info


def display_packet(packet_info):
    """Display analyzed packet information."""

    print("\n" + "=" * 60)
    print("                  PACKET ANALYSIS")
    print("=" * 60)

    for key, value in packet_info.items():
        print(f"{key.replace('_', ' ').title():25}: {value}")

    print("=" * 60)
