from scapy.all import sniff, IP, TCP, UDP, ICMP

def process_packet(packet):
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"
            src_port = "-"
            dst_port = "-"
        else:
            protocol = "OTHER"
            src_port = "-"
            dst_port = "-"

        print("-" * 60)
        print(f"Source IP:      {src_ip}")
        print(f"Destination IP: {dst_ip}")
        print(f"Protocol:       {protocol}")
        print(f"Source Port:    {src_port}")
        print(f"Dest Port:      {dst_port}")

        if packet.haslayer("Raw"):
            payload = packet["Raw"].load
            print(f"Payload (bytes): {payload[:50]}")

print("Starting packet capture... (press Ctrl+C to stop early)")
sniff(prn=process_packet, count=20)
print("Capture complete.")