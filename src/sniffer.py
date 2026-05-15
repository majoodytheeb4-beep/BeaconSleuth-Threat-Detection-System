from scapy.all import *
from datetime import datetime

# تخزين الحزم
captured_packets = []

# بورتات مشبوهة
SUSPICIOUS_PORTS = [

    4444,
    1337,
    5555,
    6666,
    31337
]

# معالجة الحزمة
def process_packet(packet):

    try:

        # فقط IP packets
        if packet.haslayer(IP):

            src = packet[IP].src
            dst = packet[IP].dst

            protocol = "UNKNOWN"

            src_port = None
            dst_port = None

            flags = ""

            # TCP
            if packet.haslayer(TCP):

                protocol = "TCP"

                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport

                flags = str(packet[TCP].flags)

            # UDP
            elif packet.haslayer(UDP):

                protocol = "UDP"

                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            # DNS
            dns_query = None

            if packet.haslayer(DNSQR):

                dns_query = (
                    packet[DNSQR]
                    .qname
                    .decode()
                )

            # اكتشاف بورت مشبوه
            suspicious_port = False

            if (
                src_port in SUSPICIOUS_PORTS
                or
                dst_port in SUSPICIOUS_PORTS
            ):

                suspicious_port = True

            # إنشاء البيانات
            packet_data = {

                "src": src,

                "dst": dst,

                "time": datetime.now().timestamp(),

                "length": len(packet),

                "protocol": protocol,

                "src_port": src_port,

                "dst_port": dst_port,

                "flags": flags,

                "dns_query": dns_query,

                "suspicious_port": suspicious_port
            }

            # تخزين الحزمة
            captured_packets.append(packet_data)

            # طباعة التفاصيل
            print(

                f"[{protocol}] "
                f"{src}:{src_port} "
                f"-> "
                f"{dst}:{dst_port}"
            )

            # تنبيه للبورتات المشبوهة
            if suspicious_port:

                print(
                    "[ALERT] Suspicious Port Detected!"
                )

            # تنبيه DNS
            if dns_query:

                print(
                    f"[DNS] {dns_query}"
                )

    except Exception as e:

        print(e)

# بدء الالتقاط
def start_sniffing():

    sniff(

        prn=process_packet,

        store=False
    )
