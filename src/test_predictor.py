from predictor import IDSPredictor

predictor = IDSPredictor()

sample_input = {
    "Header_Length": 100,
    "Protocol Type": 6,
    "Time_To_Live": 64,
    "Rate": 10,
    "fin_flag_number": 0,
    "syn_flag_number": 1,
    "rst_flag_number": 0,
    "psh_flag_number": 0,
    "ack_flag_number": 1,
    "ece_flag_number": 0,
    "cwr_flag_number": 0,
    "ack_count": 1,
    "syn_count": 1,
    "fin_count": 0,
    "rst_count": 0,
    "HTTP": 0,
    "HTTPS": 1,
    "DNS": 0,
    "Telnet": 0,
    "SMTP": 0,
    "SSH": 0,
    "IRC": 0,
    "TCP": 1,
    "UDP": 0,
    "DHCP": 0,
    "ARP": 0,
    "ICMP": 0,
    "IGMP": 0,
    "IPv": 4,
    "LLC": 1,
    "Tot sum": 200,
    "Min": 40,
    "Max": 120,
    "AVG": 70,
    "Std": 15,
    "Tot size": 200,
    "IAT": 5,
    "Number": 2,
    "Variance": 225
}

prediction, confidence = predictor.predict_from_dict(sample_input)

print("Prediction:", prediction)
print("Confidence:", confidence)