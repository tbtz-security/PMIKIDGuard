import time

class IntrusionDetector:
    def __init__(self):
        # Flood Detection Settings
        self.flood_history = {}
        self.flood_threshold = 10 
        self.flood_window = 2
        
        # PMKID Detection Settings (THE FIX)
        self.pmkid_history = {}
        self.pmkid_threshold = 2  # More than 2 means attack
        self.pmkid_window = 10    # Within 10 seconds

    def is_eapol_flood(self, src_mac):
        now = time.time()
        if src_mac not in self.flood_history:
            self.flood_history[src_mac] = []
            
        self.flood_history[src_mac].append(now)
        self.flood_history[src_mac] = [t for t in self.flood_history[src_mac] if now - t <= self.flood_window]
        
        if len(self.flood_history[src_mac]) > self.flood_threshold:
            self.flood_history[src_mac] = [] 
            return True
        return False

    def is_pmkid_attack(self, src_mac):
        now = time.time()
        if src_mac not in self.pmkid_history:
            self.pmkid_history[src_mac] = []
            
        self.pmkid_history[src_mac].append(now)
        self.pmkid_history[src_mac] = [t for t in self.pmkid_history[src_mac] if now - t <= self.pmkid_window]
        
        if len(self.pmkid_history[src_mac]) > self.pmkid_threshold:
            self.pmkid_history[src_mac] = [] # Reset to avoid spamming the alert
            return True
        return False