import statistics

def analyze_flow(packets):

    try:

        if len(packets) < 2:

            return {

                "score": 0,

                "label": "SAFE",

                "mean": 0,

                "std": 0,

                "packets": len(packets),

                "reasons": [

                    "Not enough packets"
                ]
            }

        timestamps = [

            p["timestamp"]

            for p in packets
        ]

        iats = []

        for i in range(

            1,
            len(timestamps)
        ):

            diff = (

                timestamps[i]
                -
                timestamps[i - 1]
            )

            iats.append(diff)

        if not iats:

            return {

                "score": 0,

                "label": "SAFE",

                "mean": 0,

                "std": 0,

                "packets": len(packets),

                "reasons": [

                    "No IAT data"
                ]
            }

        mean_iat = round(

            statistics.mean(iats),

            2
        )

        std_iat = round(

            statistics.stdev(iats),

            2
        ) if len(iats) > 1 else 0

        score = 0

        reasons = []

        # =========================
        # Timing Detection
        # =========================

        if mean_iat < 1:

            score += 40

            reasons.append(
                "Rapid packet timing"
            )

        if std_iat < 0.5:

            score += 35

            reasons.append(
                "Consistent beacon intervals"
            )

        if len(packets) > 20:

            score += 25

            reasons.append(
                "High packet count"
            )

        # =========================
        # Label
        # =========================

        label = "SAFE"

        if score >= 75:

            label = "CRITICAL"

        elif score >= 40:

            label = "SUSPICIOUS"

        return {

            "score":
                score,

            "label":
                label,

            "mean":
                mean_iat,

            "std":
                std_iat,

            "packets":
                len(packets),

            "reasons":
                reasons
        }

    except Exception as e:

        print(
            "[ANALYZER ERROR]",
            e
        )

        return {

            "score": 0,

            "label": "SAFE",

            "mean": 0,

            "std": 0,

            "packets": 0,

            "reasons": [

                "Analyzer exception"
            ]
        }
# ============================================================
# Beacon Detection Function
# Used by gui_tool.py and cli_tool.py
# ============================================================

def is_beacon(metrics):

    score = 0

    if metrics["std_iat"] < 1:

        score += 0.4

    if metrics["count"] > 10:

        score += 0.3

    if metrics["entropy"] < 1:

        score += 0.3

    beacon = score >= 0.5

    return beacon, round(score, 2)
# ============================================================
# Advanced Flow Analyzer
# Used by GUI & CLI Interfaces
# ============================================================

import statistics


def analyze_flow(packets):

    if len(packets) < 2:

        return {

            "count": len(packets),

            "mean_iat": 0,

            "std_iat": 0,

            "autocorr": 0,

            "entropy": 0
        }

    intervals = []

    for i in range(1, len(packets)):

        diff = (

            packets[i]["timestamp"]

            -

            packets[i - 1]["timestamp"]
        )

        intervals.append(diff)

    mean_iat = statistics.mean(intervals)

    std_iat = (

        statistics.stdev(intervals)

        if len(intervals) > 1

        else 0
    )

    entropy = (

        len(set(round(i, 2) for i in intervals))

        / len(intervals)
    )

    autocorr = (

        1 - min(

            std_iat / (mean_iat + 0.0001),

            1
        )
    )

    return {

        "count": len(packets),

        "mean_iat": round(mean_iat, 4),

        "std_iat": round(std_iat, 4),

        "autocorr": round(autocorr, 4),

        "entropy": round(entropy, 4)
    }
