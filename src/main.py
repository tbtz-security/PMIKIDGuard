from scapy.all import sniff, Dot11
import sys
import eapol_parser as detector
from alert import alert

MONITOR_INTERFACE = "wlan0"
alert_cooldowns = {}
COOLDOWN_SECONDS = 5.0  

def handle_packet(pkt):
    if not pkt.haslayer(Dot11): return

    dst = pkt.addr1 if hasattr(pkt, 'addr1') else "UNKNOWN"
    src = pkt.addr2 if hasattr(pkt, 'addr2') else "UNKNOWN"
    if src is None: src = "UNKNOWN"
        
    pkt_time = float(pkt.time) # CRITICAL FIX: PCAP timeline support
    
    if src in alert_cooldowns and (pkt_time - alert_cooldowns[src] < COOLDOWN_SECONDS):
        return 
            
    attack_detected = None
    severity = "Warning"
    
    if detector.is_pmkid_attack(pkt, src): 
        attack_detected, severity = "PMKID_Extraction", "Critical"
    elif detector.is_eapol_flood(pkt, src): # Passes pkt for timestamp
        attack_detected, severity = "EAPOL_Flood", "Critical"

    if attack_detected:
        alert(attack_type=attack_detected, source_mac=src, destination_mac=dst, severity_level=severity)
        alert_cooldowns[src] = pkt_time
        print(f"[!] {severity}: {attack_detected} detected from {src}")

if __name__ == "__main__":
    if "--offline" in sys.argv:
        pcap_index = sys.argv.index("--offline") + 1
        pcap_file = sys.argv[pcap_index]
        print(f"[*] Extracting PMKID/EAPOL from PCAP: {pcap_file}")
        
        # Reset memory so old live attacks don't bleed into PCAP analysis
        alert_cooldowns.clear() 
        detector.eapol_history.clear()
        
        sniff(offline=pcap_file, prn=handle_packet, store=0)
        print("[*] PCAP Analysis Complete.")
    else:
        if len(sys.argv) > 1:
            MONITOR_INTERFACE = sys.argv[1]
        print(f"[*] Starting Pure PMKIDGUARD IDS on {MONITOR_INTERFACE}...")
        sniff(iface=MONITOR_INTERFACE, prn=handle_packet, store=0)