from scapy.all import sniff, rdpcap, Dot11, EAPOL

def capture_live(interface, packet_handler):
    sniff(
        iface=interface,
        prn=packet_handler,
        store=False,
        monitor=True
    )

def capture_from_pcap(pcap_file, packet_handler):
    packets = rdpcap(pcap_file)
    for pkt in packets:
        packet_handler(pkt)