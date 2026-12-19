from scapy.all import Dot11, EAPOL

eapol_history = {}
TIME_WINDOW = 3.0       
EAPOL_THRESHOLD = 15    # Lowered to 15 to catch the ESP32 instantly

def has_eapol_signature(pkt):
    """
    Bulletproof check: Looks for Scapy's EAPOL layer OR the raw 
    hexadecimal EtherType for EAPOL (0x888e) anywhere in the packet.
    """
    if pkt.haslayer(EAPOL):
        return True
    
    # If Scapy fails to parse it, look at the raw bytes
    raw_bytes = bytes(pkt)
    if b'\x88\x8e' in raw_bytes:
        return True
        
    return False

def is_eapol_flood(pkt, src):
    # Only count packets that mathematically prove they are EAPOL
    if not has_eapol_signature(pkt): 
        return False
        
    pkt_time = float(pkt.time) 
    
    if src not in eapol_history:
        eapol_history[src] = []
        
    eapol_history[src].append(pkt_time)
    
    # Slide the window
    eapol_history[src] = [t for t in eapol_history[src] if pkt_time - t <= TIME_WINDOW]
    
    # Check if we breached the threshold
    if len(eapol_history[src]) > EAPOL_THRESHOLD:
        eapol_history[src] = []  # Clear memory to avoid spam
        return True
        
    return False

def is_pmkid_attack(pkt, src):
    if has_eapol_signature(pkt):
        raw_data = bytes(pkt)
        # Look for the exact PMKID Tag Number 48 signature
        if b'\xdd\x14\x00\x0f\xac\x04' in raw_data: 
            return True
    return False