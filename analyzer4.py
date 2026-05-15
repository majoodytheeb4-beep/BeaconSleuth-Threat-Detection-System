import time

timestamps = []
cpu_values = []

with open("log.txt") as f:
    for line in f:
        t, cpu = line.strip().split(",")
        timestamps.append(float(t))
        cpu_values.append(float(cpu))

print("🔍 Analyzing patterns...\n")

# نحسب الفروقات الزمنية بين كل قراءة
intervals = []
for i in range(1, len(timestamps)):
    diff = timestamps[i] - timestamps[i-1]
    intervals.append(diff)

# نطبع الفروقات
print("⏱️ Time intervals:")
for i in intervals:
    print(round(i, 2))

# كشف نمط ثابت
if len(intervals) > 5:
    avg = sum(intervals) / len(intervals)
    similar = [i for i in intervals if abs(i - avg) < 0.5]

    if len(similar) > len(intervals) * 0.7:
        print("\n⚠️ Repeating time pattern detected!")
    else:
        print("\n✅ No clear pattern")
