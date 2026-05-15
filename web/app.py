import sys
import os
import json
import threading
import time

# =========================
# Fix Import Path
# =========================

sys.path.append(
    os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            '..'
        )
    )
)

# =========================
# Flask
# =========================

from flask import (

    Flask,
    render_template,
    request,
    jsonify,
    Response
)

from flask_socketio import (
    SocketIO
)

# =========================
# Collector
# =========================

from src.collector import (

    start_sniffing,
    flows
)

# =========================
# Analyzer
# =========================

from src.analyzer import (
    analyze_flow
)

# =========================
# Threat Intel
# =========================

from src.threat_intel import (
    check_ip_reputation
)

# =========================
# Flask App
# =========================

app = Flask(

    __name__,

    template_folder="templates"
)

app.config["SECRET_KEY"] = "secret"

socketio = SocketIO(

    app,

    cors_allowed_origins="*",

    async_mode="threading"
)

# =========================
# Global Storage
# =========================

exported_results = []

# =========================
# Fake Geo Database
# =========================

GEO_DB = {

    "185.220.101.1": {

        "country": "Germany",

        "city": "Berlin",

        "lat": 52.5200,

        "lon": 13.4050
    },

    "45.227.255.206": {

        "country": "Netherlands",

        "city": "Amsterdam",

        "lat": 52.3676,

        "lon": 4.9041
    },

    "10.0.0.5": {

        "country": "Local Network",

        "city": "Internal",

        "lat": 31.9539,

        "lon": 35.9106
    },

    "10.0.2.15": {

        "country": "Local Network",

        "city": "Internal VM",

        "lat": 31.9539,

        "lon": 35.9106
    },

    "192.168.100.1": {

        "country": "Local Network",

        "city": "Router",

        "lat": 31.9539,

        "lon": 35.9106
    }
}

# =========================
# Background Analysis
# =========================

def background_analysis():

    country_counter = {}

    while True:

        try:

            for key, packets in list(flows.items()):

                try:

                    if not isinstance(key, tuple):

                        continue

                    if len(key) != 4:

                        continue

                    src, dst, sport, dport = key

                except Exception:

                    continue

                # =========================
                # Empty Packet Protection
                # =========================

                if not packets:

                    continue

                # =========================
                # Analyze Flow
                # =========================

                result = analyze_flow(
                    packets
                )

                if not result:

                    continue

                # =========================
                # Metrics
                # =========================

                mean = result.get(

                    "mean_iat",

                    0
                )

                std = result.get(

                    "std_iat",

                    0
                )

                packet_count = result.get(

                    "count",

                    len(packets)
                )

                # =========================
                # Threat Scoring
                # =========================

                score = 0

                reasons = []

                if packet_count > 5:

                    if std < 0.3:

                        score += 40

                        reasons.append(
                            "Consistent beacon intervals"
                        )

                    if mean < 3:

                        score += 35

                        reasons.append(
                            "Rapid packet timing"
                        )

                    if packet_count > 20:

                        score += 25

                        reasons.append(
                            "High packet count"
                        )

                # =========================
                # Threat Labels
                # =========================

                if score >= 70:

                    label = "CRITICAL"

                elif score >= 40:

                    label = "SUSPICIOUS"

                else:

                    label = "SAFE"

                # =========================
                # Geo Information
                # =========================

                geo = GEO_DB.get(

                    src,

                    {

                        "country": "Unknown",

                        "city": "Unknown",

                        "lat": 0,

                        "lon": 0
                    }
                )

                country = geo.get(
                    "country",
                    "Unknown"
                )

                if country not in country_counter:

                    country_counter[country] = 0

                country_counter[country] += 1

                # =========================
                # Build IAT Sequence
                # =========================

                timestamps = [

                    p.get("timestamp", 0)

                    for p in packets
                ]

                iats = []

                for i in range(

                    1,
                    len(timestamps)
                ):

                    diff = round(

                        timestamps[i]
                        -
                        timestamps[i - 1],

                        2
                    )

                    iats.append(diff)

                # =========================
                # Final Data Object
                # =========================

                data = {

                    "src":
                        src,

                    "dst":
                        dst,

                    "score":
                        score,

                    "label":
                        label,

                    "mean":
                        round(mean, 2),

                    "std":
                        round(std, 2),

                    "packets":
                        packet_count,

                    "reasons":
                        reasons,

                    "protocol":
                        packets[-1].get(
                            "protocol",
                            "TCP"
                        ),

                    "src_port":
                        packets[-1].get(
                            "src_port",
                            sport
                        ),

                    "dst_port":
                        packets[-1].get(
                            "dst_port",
                            dport
                        ),

                    "dns_query":
                        packets[-1].get(
                            "dns_query",
                            "N/A"
                        ),

                    "country":
                        geo.get(
                            "country",
                            "Unknown"
                        ),

                    "city":
                        geo.get(
                            "city",
                            "Unknown"
                        ),

                    "lat":
                        geo.get(
                            "lat",
                            0
                        ),

                    "lon":
                        geo.get(
                            "lon",
                            0
                        ),

                    "isp":
                        "LIVE TRAFFIC",

                    "iats":
                        iats[-20:],

                    "country_stats":
                        country_counter
                }

                # =========================
                # Save Results
                # =========================

                exists = any(

                    r.get("src") == src
                    and
                    r.get("dst") == dst

                    for r in exported_results
                )

                if not exists:

                    exported_results.append(
                        data
                    )

                print(
                    "[EMIT]",
                    data
                )

                # =========================
                # Emit To Web Dashboard
                # =========================

                socketio.emit(
                    "new_result",
                    data
                )

            time.sleep(5)

        except Exception as e:

            print(
                "[BACKGROUND ERROR]",
                e
            )

# =========================
# Main Page
# =========================

@app.route("/")
def index():

    return render_template(
        "index.html"
    )

# =========================
# Analyze IP
# =========================

@app.route("/analyze")
def analyze_ip():

    ip = request.args.get("ip")

    intel = check_ip_reputation(ip)

    if not intel:

        return jsonify({

            "error": "Analysis failed"
        })

    abuse_score = intel.get(

        "abuse_score",

        50
    )

    label = intel.get(

        "label",

        "SUSPICIOUS"
    )

    data = {

        "src":
            ip,

        "dst":
            "Threat Intelligence",

        "score":
            abuse_score,

        "label":
            label,

        "mean":
            0,

        "std":
            0,

        "packets":
            intel.get(
                "reports",
                0
            ),

        "reasons": [

            "IP Reputation Analysis"
        ],

        "protocol":
            "N/A",

        "src_port":
            0,

        "dst_port":
            0,

        "dns_query":
            "N/A",

        "country":
            intel.get(
                "country",
                "Unknown"
            ),

        "city":
            intel.get(
                "city",
                "Unknown"
            ),

        "lat":
            intel.get(
                "lat",
                0
            ),

        "lon":
            intel.get(
                "lon",
                0
            ),

        "isp":
            intel.get(
                "isp",
                "Unknown ISP"
            ),
    }

    exported_results.append(data)

    socketio.emit(
        "new_result",
        data
    )

    return jsonify(data)

# =========================
# Export Reports
# =========================

@app.route("/export")
def export_report():

    return Response(

        json.dumps(
            exported_results,
            indent=4
        ),

        mimetype="application/json",

        headers={

            "Content-Disposition":
                "attachment; filename=threat_report.json"
        }
    )

# =========================
# Start System
# =========================

if __name__ == "__main__":

    threading.Thread(

        target=start_sniffing,

        daemon=True
    ).start()

    threading.Thread(

        target=background_analysis,

        daemon=True
    ).start()

    socketio.run(

        app,

        host="0.0.0.0",

        port=5000,

        debug=False
    )
