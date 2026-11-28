
import argparse
import os
from datetime import datetime

from scapy.all import sniff, wrpcap
from packet_analyzer import analyze_packet, display_packet


def process_packet(packet):
    """
    Process each captured packet.
    """

    packet_info = analyze_packet(packet)
    display_packet(packet_info)


def start_sniffer(interface, count, packet_filter, output_file):
    """
    Start capturing network packets.
    """

    print("\n" + "=" * 55)
    print("             CODEALPHA NETWORK SNIFFER")
    print("=" * 55)

    print(f"Interface       : {interface}")
    print(f"Packet Count    : {count if count > 0 else 'Unlimited'}")
    print(f"Filter          : {packet_filter or 'None'}")
    print(f"Output File     : {output_file}")
    print("=" * 55)

    packets = []

    try:
        print("\n[*] Starting packet capture...")
        print("[*] Press CTRL+C to stop capture.\n")

        packets = sniff(
            iface=interface,
            count=count,
            filter=packet_filter,
            prn=process_packet,
            store=True
        )

    except KeyboardInterrupt:
        print("\n[!] Capture interrupted by user.")

    except Exception as error:
        print(f"\n[ERROR] {error}")
        return

    finally:
        if packets:
            output_dir = os.path.dirname(output_file)

            if output_dir:
                os.makedirs(output_dir, exist_ok=True)

            wrpcap(output_file, packets)

            print(f"\n[+] Saved {len(packets)} packets.")
            print(f"[+] PCAP file: {output_file}")

        print("\n[*] Sniffer stopped.")

def main():

    parser = argparse.ArgumentParser(
        description="CodeAlpha Basic Network Sniffer"
    )

    parser.add_argument(
        "-i", "--interface",
        default="eth0",
        help="Network interface (default: eth0)"
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=20,
        help="Number of packets to capture (default: 20, 0 = unlimited)"
    )

    parser.add_argument(
        "-f", "--filter",
        default=None,
        help="BPF packet filter, e.g. 'tcp' or 'icmp'"
    )

    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output PCAP file"
    )

    args = parser.parse_args()

    if args.count < 0:
        parser.error("Packet count cannot be negative.")

    if args.output:
        output_file = args.output
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = f"captures/capture_{timestamp}.pcap"

    start_sniffer(
        args.interface,
        args.count,
        args.filter,
        output_file
    )


if __name__ == "__main__":
    main()
