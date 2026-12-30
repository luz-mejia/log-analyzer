import csv

failed_by_ip = {}

with open ("logins.csv") as file:
    reader = csv.DictReader(file)
    for row in reader:
        if row["status"] =="fail":
           ip = row["ip"]
           failed_by_ip[ip] = failed_by_ip.get(ip, 0) + 1

print("Failed logins IP:")
for ip, count in failed_by_ip.items():
    print(f" {ip}: {count}")

TRESHOLD = 3

print()
print("Suspicious IPs:")
for ip, count in failed_by_ip.items():
    if count >= TRESHOLD:
        print(f" ALERT: {ip} had {count} failed logins")

odd_hour_logins = []

with open("logins.csv") as file:
    reader = csv.DictReader(file)
    for row in reader:
        hour = int(row["timestamp"][11:13])
        if hour < 6 or hour >=23:
            odd_hour_logins.append(row)

print()
print("Logins at odd hours (11 PM - 6 AM):")
for row in odd_hour_logins:
    print(f"   {row['timestamp']} {row['user']} {row['ip']} {row['status']}")

with open("report.csv", "w", newline="") as report:
    writer =csv.writer(report)
    writer.writerow(["type", "ip", "details"])
    for ip, count in failed_by_ip.items():
        if count >= TRESHOLD:
            writer.writerow(["brute_force", ip, f"{count} failed logins"])
    for row in odd_hour_logins:
        writer.writerow(["odd_hour", row["ip"], f"{row['user']} {row['status']} at {row['timestamp']}"])
print()
print("Report generated in report.csv")
        
        