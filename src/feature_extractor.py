from scapy.layers.inet import IP, TCP, UDP, ICMP


def extract_features(packet):
    features = {}

    # Default values for all model features
    default_features = {
        "Header_Length": 0,
        "Protocol Type": 0,
        "Time_To_Live": 0,
        "Rate": 0,
        "fin_flag_number": 0,
        "syn_flag_number": 0,
        "rst_flag_number": 0,
        "psh_flag_number": 0,
        "ack_flag_number": 0,
        "ece_flag_number": 0,
        "cwr_flag_number": 0,
        "ack_count": 0,
        "syn_count": 0,
        "fin_count": 0,
        "rst_count": 0,
        "HTTP": 0,
        "HTTPS": 0,
        "DNS": 0,
        "Telnet": 0,
        "SMTP": 0,
        "SSH": 0,
        "IRC": 0,
        "TCP": 0,
        "UDP": 0,
        "DHCP": 0,
        "ARP": 0,
        "ICMP": 0,
        "IGMP": 0,
        "IPv": 0,
        "LLC": 0,
        "Tot sum": 0,
        "Min": 0,
        "Max": 0,
        "AVG": 0,
        "Std": 0,
        "Tot size": 0,
        "IAT": 0,
        "Number": 1,
        "Variance": 0
    }

    features.update(default_features)

    packet_len = len(packet)
    features["Tot sum"] = packet_len
    features["Tot size"] = packet_len
    features["Min"] = packet_len
    features["Max"] = packet_len
    features["AVG"] = packet_len
    features["Header_Length"] = packet_len

    if IP in packet:
        features["IPv"] = 4
        features["Time_To_Live"] = int(packet[IP].ttl)

    if TCP in packet:
        features["Protocol Type"] = 6
        features["TCP"] = 1

        sport = int(packet[TCP].sport)
        dport = int(packet[TCP].dport)
        flags = packet[TCP].flags

        if sport == 80 or dport == 80:
            features["HTTP"] = 1
        if sport == 443 or dport == 443:
            features["HTTPS"] = 1
        if sport == 53 or dport == 53:
            features["DNS"] = 1
        if sport == 23 or dport == 23:
            features["Telnet"] = 1
        if sport == 25 or dport == 25:
            features["SMTP"] = 1
        if sport == 22 or dport == 22:
            features["SSH"] = 1
        if sport == 194 or dport == 194:
            features["IRC"] = 1

        features["fin_flag_number"] = 1 if flags.F else 0
        features["syn_flag_number"] = 1 if flags.S else 0
        features["rst_flag_number"] = 1 if flags.R else 0
        features["psh_flag_number"] = 1 if flags.P else 0
        features["ack_flag_number"] = 1 if flags.A else 0
        features["ece_flag_number"] = 1 if flags.E else 0
        features["cwr_flag_number"] = 1 if flags.C else 0

        features["ack_count"] = features["ack_flag_number"]
        features["syn_count"] = features["syn_flag_number"]
        features["fin_count"] = features["fin_flag_number"]
        features["rst_count"] = features["rst_flag_number"]

    elif UDP in packet:
        features["Protocol Type"] = 17
        features["UDP"] = 1

        sport = int(packet[UDP].sport)
        dport = int(packet[UDP].dport)

        if sport == 53 or dport == 53:
            features["DNS"] = 1
        if sport == 67 or dport == 67 or sport == 68 or dport == 68:
            features["DHCP"] = 1

    elif ICMP in packet:
        features["Protocol Type"] = 1
        features["ICMP"] = 1

    return features