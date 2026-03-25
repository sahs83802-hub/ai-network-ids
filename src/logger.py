import csv
import os
from datetime import datetime

LOG_FILE = "logs/detections.csv"


def initialize_log():
    os.makedirs("logs", exist_ok=True)

    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, mode="w", newline="") as file:
            writer = csv.writer(file)
            writer.writerow([
                "timestamp",
                "prediction",
                "confidence",
                "src_ip",
                "dst_ip",
                "packet_length",
                "action"
            ])


def log_detection(prediction, confidence, src_ip, dst_ip, packet_length, action="ALLOWED"):
    with open(LOG_FILE, mode="a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            prediction,
            confidence,
            src_ip,
            dst_ip,
            packet_length,
            action
        ])