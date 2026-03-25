import csv
import os
from datetime import datetime

BLOCKLIST_FILE = "logs/blocked_ips.csv"


def initialize_blocklist():
    os.makedirs("logs", exist_ok=True)

    if not os.path.exists(BLOCKLIST_FILE):
        with open(BLOCKLIST_FILE, mode="w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(["timestamp", "src_ip", "reason", "status"])


def load_blocked_ips():
    initialize_blocklist()
    blocked = set()

    with open(BLOCKLIST_FILE, mode="r") as file:
        reader = csv.DictReader(file)
        for row in reader:
            if row["status"] == "BLOCKED":
                blocked.add(row["src_ip"])

    return blocked


def is_blocked(ip):
    if not ip or ip == "N/A":
        return False
    return ip in load_blocked_ips()


def block_ip(ip, reason):
    if not ip or ip == "N/A":
        return False

    blocked_ips = load_blocked_ips()
    if ip in blocked_ips:
        return False

    with open(BLOCKLIST_FILE, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ip,
            reason,
            "BLOCKED"
        ])
    return True