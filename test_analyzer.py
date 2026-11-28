from scapy.all import IP, TCP, Raw
from packet_analyzer import analyze_packet, display_packet

# Construct a sample TCP Packet
packet = (
	IP(src="192.168.1.10", dst="8.8.8.8") /
	TCP(sport=54321, dport=443) /
	Raw(load=b"Hello Network Sniffer")
)

# Analyze the packet
result = analyze_packet(packet)

#Display the result
display_packet(result)

