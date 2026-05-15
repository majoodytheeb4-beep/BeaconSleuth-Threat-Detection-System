# ============================================================
# FILE: src/collector.py
# BeaconSleuth Traffic Collection & Packet Processing Module
# ============================================================

# =========================
# Imports
# =========================

from scapy.all import (

    sniff,
    IP,
    TCP,
    UDP,
    DNS
)

# =========================
# Global Flows
# =========================

flows = {}

# =========================
# Packet Handler
# =========================

def process_packet(pkt):

    try:

        if IP not in pkt:

            return

        src = pkt[IP].src

        dst = pkt[IP].dst

        protocol = "OTHER"

        sport = 0

        dport = 0

        dns_query = "N/A"

        # =========================
        # TCP
        # =========================

        if TCP in pkt:

            protocol = "TCP"

            sport = pkt[TCP].sport

            dport = pkt[TCP].dport

        # =========================
        # UDP
        # =========================

        elif UDP in pkt:

            protocol = "UDP"

            sport = pkt[UDP].sport

            dport = pkt[UDP].dport

        # =========================
        # DNS
        # =========================

        if DNS in pkt:

            try:

                dns_query = pkt[DNS].qd.qname.decode()

            except:

                dns_query = "DNS"

        # =========================
        # Flow Key
        # =========================

        key = (

            src,
            dst,
            sport,
            dport
        )

        # =========================
        # Create Flow
        # =========================

        if key not in flows:

            flows[key] = []

        # =========================
        # Save Packet
        # =========================

        flows[key].append({

            "timestamp":
                float(pkt.time),

            "protocol":
                protocol,

            "src_port":
                sport,

            "dst_port":
                dport,

            "dns_query":
                dns_query,

            # =========================
            # Default Threat Values
            # =========================

            "score":
                0,

            "label":
                "SAFE",

            "country":
                "Unknown",

            "city":
                "Unknown",

            "lat":
                0,

            "lon":
                0,

            "isp":
                "LIVE TRAFFIC"
        })

        print(

            f"[PACKET] "

            f"{src} -> {dst} "

            f"{protocol} "

            f"{sport}->{dport}"
        )

    except Exception as e:

        print(
            "[COLLECTOR ERROR]",
            e
        )

# =========================
# Start Sniffing
# =========================

def start_sniffing():

    print(
        "[+] Live sniffing started..."
    )

    sniff(

        iface="eth0",

        prn=process_packet,

        store=False
    )

# ============================================================
# PCAP Collection Functions
# Used by gui_tool.py and cli_tool.py
# ============================================================

from collections import defaultdict

from scapy.all import rdpcap


def collect_from_pcap(pcap_file):

    packets = rdpcap(pcap_file)

    flows = defaultdict(list)

    for packet in packets:

        try:

            if packet.haslayer("IP"):

                src = packet["IP"].src

                dst = packet["IP"].dst

                proto = packet.payload.name

                flow_key = (src, dst, proto)

                flows[flow_key].append(packet.time)

        except Exception as e:

            print("[PCAP ERROR]", e)

    return flows


def get_flows_for_ip(flows, ip):

    matched = []

    for key, packets in flows.items():

        if ip in key:

            matched.append((key, packets))

    return matched
