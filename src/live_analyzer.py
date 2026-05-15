import numpy as np

# بورتات مشبوهة
SUSPICIOUS_PORTS = [

    4444,
    5555,
    6666,
    1337,
    31337
]

# دومينات مشبوهة
SUSPICIOUS_DOMAINS = [

    ".xyz",
    ".top",
    ".ru"
]

# حساب الفواصل الزمنية
def calculate_iat(flow_packets):

    timestamps = [

        p["time"]

        for p in flow_packets
    ]

    timestamps.sort()

    intervals = []

    for i in range(
        1,
        len(timestamps)
    ):

        diff = (
            timestamps[i]
            -
            timestamps[i - 1]
        )

        intervals.append(diff)

    return intervals

# تحليل الـ flow
def analyze_flow(flow_packets):

    intervals = calculate_iat(flow_packets)

    # إذا عدد الحزم قليل
    if len(intervals) < 2:

        return None

    # المتوسط
    mean = np.mean(intervals)

    # الانحراف
    std = np.std(intervals)

    score = 0

    reasons = []

    # تحليل timing
    if std < 1:

        score += 30

        reasons.append(
            "Consistent Timing Pattern"
        )

    # اتصالات متقاربة
    if mean < 5:

        score += 20

        reasons.append(
            "Frequent Communication"
        )

    # عدد حزم كبير
    if len(flow_packets) > 20:

        score += 15

        reasons.append(
            "High Packet Count"
        )

    # تحليل البروتوكولات
    for packet in flow_packets:

        # بورتات مشبوهة
        if (

            packet["src_port"]
            in
            SUSPICIOUS_PORTS

            or

            packet["dst_port"]
            in
            SUSPICIOUS_PORTS
        ):

            score += 30

            reasons.append(
                "Suspicious Port Activity"
            )

        # DNS مشبوه
        if packet["dns_query"]:

            for domain in SUSPICIOUS_DOMAINS:

                if domain in packet["dns_query"]:

                    score += 25

                    reasons.append(
                        "Suspicious DNS Query"
                    )

        # TCP Flags
        if packet["flags"] == "S":

            score += 5

    # تحديد المستوى
    label = "SAFE"

    if score >= 70:

        label = "CRITICAL"

    elif score >= 40:

        label = "SUSPICIOUS"

    # منع تجاوز 100
    if score > 100:

        score = 100

    return {

        "mean": round(mean, 2),

        "std": round(std, 2),

        "score": score,

        "label": label,

        "packets": len(flow_packets),

        "reasons": reasons
    }
