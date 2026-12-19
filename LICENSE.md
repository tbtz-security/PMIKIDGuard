
#  DEFENSE Q & A (VIVA / PROJECT DEFENSE)

### Q1: What problem does this project solve?
**Answer:**
This project addresses the lack of real-time detection mechanisms for PMKID-based Wi-Fi attacks, which are stealthy and often go unnoticed by traditional wireless security tools.

---

### Q2: Did you perform any Wi-Fi attacks?
**Answer:**
No. The project is purely defensive. The ESP32 device was used only to generate test traffic in a controlled lab environment. PMKIDGuard itself does not attack or interfere with any network.

---

### Q3: Why did you choose PMKID attacks?
**Answer:**
PMKID attacks are stealthy, require no deauthentication, and are less researched in detection systems. This makes them a good topic for academic research and innovation.

---

### Q4: How does PMKIDGuard detect an attack?
**Answer:**
It passively monitors EAPOL frames and detects repeated PMKID-related transmissions from the same source within a short time window, which indicates abnormal behavior.

---

### Q5: What makes your project original?
**Answer:**
Most existing tools focus on capturing PMKIDs for attacks. This project focuses on detecting PMKID harvesting behavior, which is rarely implemented in open-source WIDS solutions.

---

### Q6: Is this project legal?
**Answer:**
Yes. All monitoring was done on authorized networks. The system does not inject packets or access protected resources.

---

### Q7: What are the limitations?
**Answer:**
- Works mainly with WPA2
- Threshold-based detection may cause false positives
- Requires monitor-mode capable hardware
- It disconnect the internet of host to work

---

### Q8: What are possible future improvements?
**Answer:**
- Machine learning-based detection
- WPA3 support
- Centralized dashboard for alerts

---