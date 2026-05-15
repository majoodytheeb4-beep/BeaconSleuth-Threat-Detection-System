import psutil
import time

print("⏱️ Time-Based Detector Started...")
print("Press CTRL + C to stop\n")

try:
    with open("log.txt", "a") as file:
        while True:
            cpu = psutil.cpu_percent(interval=1)
            current_time = time.time()

            log_line = f"{current_time},{cpu}\n"
            file.write(log_line)

            print(f"Time: {current_time} | CPU: {cpu}%")

            if cpu > 70:
                print("⚠️ Suspicious activity detected!")

            time.sleep(2)

except KeyboardInterrupt:
    print("\n🛑 Tool stopped safely!")
