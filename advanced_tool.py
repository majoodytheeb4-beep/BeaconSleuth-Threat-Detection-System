import psutil
import time
import os

print("⏱️ Advanced Time-Based Detector Started...")
print("Press CTRL + C to stop safely\n")

log_file = "log.txt"
report_file = "report.txt"

# نفتح ملف التقرير ونمسحه كل مرة نبدأ
with open(report_file, "w") as f:
    f.write("Advanced Tool Report\n")
    f.write("===================\n\n")

try:
    with open(log_file, "a") as file:
        while True:
            cpu = psutil.cpu_percent(interval=1)
            current_time = time.time()

            # سجل البيانات
            log_line = f"{current_time},{cpu}\n"
            file.write(log_line)

            print(f"Time: {current_time} | CPU: {cpu}%")

            # كشف spikes
            if cpu > 70:
                alert = f"⚠️ Spike detected at {current_time} | CPU: {cpu}%"
                print(alert)

                # سجلها في تقرير
                with open(report_file, "a") as r:
                    r.write(alert + "\n")

            time.sleep(2)

except KeyboardInterrupt:
    print("\n🛑 Tool stopped safely!")

    # تحليل الـ pattern بعد الإيقاف
    timestamps = []
    cpu_values = []

    with open(log_file) as f:
        for line in f:
            t, c = line.strip().split(",")
            timestamps.append(float(t))
            cpu_values.append(float(c))

    # حساب الفروقات الزمنية
    intervals = [timestamps[i]-timestamps[i-1] for i in range(1,len(timestamps))]

    # كشف نمط ثابت
    if len(intervals) > 5:
        avg = sum(intervals)/len(intervals)
        similar = [i for i in intervals if abs(i-avg) < 0.5]

        with open(report_file, "a") as r:
            r.write("\nPattern Analysis:\n")
            r.write(f"Average interval: {avg:.2f} sec\n")
            r.write(f"Similar intervals: {len(similar)} of {len(intervals)}\n")

            if len(similar) > len(intervals)*0.7:
                r.write("⚠️ Repeating time pattern detected!\n")
            else:
                r.write("✅ No clear pattern\n")

    print(f"\n📄 Report saved in {report_file}")
