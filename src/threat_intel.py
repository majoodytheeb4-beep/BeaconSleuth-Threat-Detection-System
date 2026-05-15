import requests

def check_ip_reputation(ip):

    try:

        url = f"https://ipwho.is/{ip}"

        response = requests.get(

            url,

            timeout=5
        )

        data = response.json()

        print(

            "[IPWHOIS]",

            data
        )

        if not data.get("success"):

            return None

        score = 0

        if data.get("security", {}).get("proxy"):

            score += 40

        if data.get("security", {}).get("vpn"):

            score += 30

        label = "SAFE"

        if score >= 70:

            label = "CRITICAL"

        elif score >= 30:

            label = "SUSPICIOUS"

        return {

            "abuse_score":
                score,

            "reports":
                max(
                    1,
                    score // 10
                ),

            "isp":
                data.get(
                    "connection",
                    {}
                ).get(
                    "isp",
                    "Unknown ISP"
                ),

            "country":
                data.get(
                    "country",
                    "Unknown"
                ),

            "city":
                data.get(
                    "city",
                    "Unknown"
                ),

            "lat":
                data.get(
                    "latitude",
                    0
                ),

            "lon":
                data.get(
                    "longitude",
                    0
                ),

            "label":
                label
        }

    except Exception as e:

        print(

            "[THREAT ERROR]",

            e
        )

        return None
