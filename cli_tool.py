import argparse
import json

from src.collector import collect_from_pcap
from src.analyzer import analyze_flow, is_beacon

parser = argparse.ArgumentParser()
parser.add_argument("--pcap", required=True)
parser.add_argument("--ip", required=True)

args = parser.parse_args()

flows = collect_from_pcap(args.pcap)

results = []

for key, packets in flows.items():
    if args.ip in key:
        metrics = analyze_flow(packets)
        beacon, score = is_beacon(metrics)

        results.append({
            "flow": key,
            "score": score,
            "beacon": beacon
        })

print(json.dumps(results, indent=4))
