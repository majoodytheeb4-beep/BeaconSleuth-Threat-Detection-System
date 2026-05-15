import tkinter as tk
from tkinter import messagebox
import json

from src.collector import collect_from_pcap, get_flows_for_ip
from src.analyzer import analyze_flow, is_beacon
from src.config import CONFIG
from src.logger import setup_logger, log

setup_logger()

root = tk.Tk()
root.title("BeaconSleuth Scanner")
root.geometry("520x450")
root.configure(bg="#0d1117")

tk.Label(root, text="BeaconSleuth", font=("Helvetica", 18, "bold"),
         fg="white", bg="#0d1117").pack(pady=10)

entry = tk.Entry(root, width=30)
entry.pack()
entry.focus_set()

output = tk.Label(root, text="", bg="#161b22", fg="white", width=50, height=12)
output.pack(pady=20)


def scan():
    ip = entry.get().strip()

    if not ip:
        messagebox.showwarning("Error", "Enter IP first!")
        return

    log(f"Scanning IP: {ip}")

    try:
        flows = collect_from_pcap(CONFIG["PCAP_FILE"])
        ip_flows = get_flows_for_ip(flows, ip)

        if not ip_flows:
            output.config(text="No traffic", fg="gray")
            return

        report_data = []
        text = ""

        for flow_key, packets in ip_flows:

            metrics = analyze_flow(packets)
            beacon, score = is_beacon(metrics)

            src, dst = flow_key[0], flow_key[1]

            label = "SAFE"
            color = "green"

            if beacon and score > 0.8:
                label = "HIGH"
                color = "red"
            elif beacon:
                label = "MEDIUM"
                color = "orange"

            text += f"{label} | {src} → {dst}\n"

            report_data.append({
                "src": src,
                "dst": dst,
                "packets": metrics["count"],
                "mean_iat": float(metrics["mean_iat"]),
                "std_iat": float(metrics["std_iat"]),
                "autocorr": float(metrics["autocorr"]),
                "entropy": float(metrics["entropy"]),
                "score": float(score),
                "label": label
            })

        output.config(text=text, fg=color)

        with open("report.json", "w") as f:
            json.dump(report_data, f, indent=4)

        log("Scan completed")

    except Exception as e:
        log(str(e))
        messagebox.showerror("Error", str(e))


tk.Button(root, text="Scan", command=scan,
          bg="#238636", fg="white").pack()

root.mainloop()
