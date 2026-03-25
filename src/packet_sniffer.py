from collections import defaultdict
from scapy.all import sniff
from predictor import IDSPredictor
from feature_extractor import extract_features
from logger import initialize_log, log_detection
from firewall import initialize_blocklist, is_blocked, block_ip

predictor = IDSPredictor()
initialize_log()
initialize_blocklist()

attack_tracker = defaultdict(int)

ATTACK_THRESHOLD = 1
CONFIDENCE_THRESHOLD = 0.50


def process_packet(packet):
    try:
        features = extract_features(packet)
        prediction, confidence = predictor.predict_from_dict(features)

        src_ip = "N/A"
        dst_ip = "N/A"

        if packet.haslayer("IP"):
            src_ip = packet["IP"].src
            dst_ip = packet["IP"].dst

        packet_length = len(packet)

        if is_blocked(src_ip):
            action = "BLOCKED"

            print("=" * 60)
            print("Prediction:", prediction)
            print("Confidence:", confidence)
            print("Source:", src_ip, "->", dst_ip)
            print("Packet length:", packet_length)
            print("Action:", action)

            log_detection(
                prediction=prediction,
                confidence=confidence,
                src_ip=src_ip,
                dst_ip=dst_ip,
                packet_length=packet_length,
                action=action
            )
            return

        action = "ALLOWED"

        if prediction == "ATTACK" and confidence is not None and confidence >= CONFIDENCE_THRESHOLD:
            attack_tracker[src_ip] += 1
            print(f"Attack counter for {src_ip}: {attack_tracker[src_ip]}")

            if attack_tracker[src_ip] >= ATTACK_THRESHOLD:
                was_blocked = block_ip(
                    src_ip,
                    reason=f"Blocked after {attack_tracker[src_ip]} high-confidence ATTACK detections"
                )
                if was_blocked:
                    action = "BLOCKED"

        print("=" * 60)
        print("Prediction:", prediction)
        print("Confidence:", confidence)
        print("Source:", src_ip, "->", dst_ip)
        print("Packet length:", packet_length)
        print("Action:", action)

        log_detection(
            prediction=prediction,
            confidence=confidence,
            src_ip=src_ip,
            dst_ip=dst_ip,
            packet_length=packet_length,
            action=action
        )

    except Exception as e:
        print("Error processing packet:", e)


print("Starting live packet capture...")
sniff(prn=process_packet, store=False, count=50)