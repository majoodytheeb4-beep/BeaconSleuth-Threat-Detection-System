from scapy.all import IP, UDP, wrpcap
import time
import random

packets = []

base_time = time.time()

# 🔴 Beacon (HIGH)
for i in range(12):
    pkt = IP(src="10.0.0.5", dst="10.0.0.1") / UDP()
    pkt.time = base_time + i * 30  # ثابت
    packets.append(pkt)

# 🟠 Suspicious (MEDIUM)
for i in range(12):
    pkt = IP(src="10.0.0.8", dst="10.0.0.1") / UDP()
    pkt.time = base_time + i * random.uniform(20, 35)
    packets.append(pkt)

# 🟢 Normal (SAFE)
for i in range(12):
    pkt = IP(src="192.168.1.10", dst="10.0.0.1") / UDP()
    pkt.time = base_time + random.uniform(0, 300)
    packets.append(pkt)

# 🔥 زيادة عشوائية
for i in range(10):
    pkt = IP(src="172.16.0.3", dst="10.0.0.1") / UDP()
    pkt.time = base_time + random.uniform(0, 500)
    packets.append(pkt)

wrpcap("demo_beacon.pcap", packets)

print("🔥 Smart PCAP generated!")
