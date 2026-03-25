# AI Network Intrusion Detection System

## Project Overview
This project is a real-time AI-powered Network Intrusion Detection System (IDS) built using Python, Scapy, Random Forest, and Streamlit. It captures live network packets, extracts traffic features, predicts whether traffic is benign or malicious, logs detections, and visualizes results on a live dashboard.

## Features
- Real-time packet capture using Scapy
- Feature extraction from live network packets
- Machine learning-based traffic classification
- Random Forest intrusion detection model
- Detection logging to CSV
- Streamlit dashboard for monitoring
- Attack count and source IP analysis
- Confidence visualization
- Exportable detection reports

## Technologies Used
- Python
- Scapy
- pandas
- NumPy
- scikit-learn
- Streamlit
- joblib
- matplotlib

## Dataset
The machine learning model was trained on a modern intrusion detection dataset:
- CICIoT2023 / merged CSV-based network intrusion dataset

The dataset contains benign and malicious traffic records used to train the IDS model to classify traffic as:
- BENIGN
- ATTACK

## Model
The current version uses a:
- RandomForestClassifier

The model is trained using numeric traffic features and saved as:

models/ids_model.pkl

## Project Structure

ai-network-ids
│
├── data
├── models
├── logs
├── src
│   ├── train_model.py
│   ├── predictor.py
│   ├── feature_extractor.py
│   ├── packet_sniffer.py
│   └── logger.py
│
├── dashboard
│   └── app.py
│
├── requirements.txt
├── README.md
└── architecture.md

## How to Run

### 1. Create virtual environment
python3 -m venv venv  
source venv/bin/activate

### 2. Install dependencies
pip install -r requirements.txt

### 3. Train the model
python src/train_model.py

### 4. Run packet capture
sudo python src/packet_sniffer.py

### 5. Run dashboard
streamlit run dashboard/app.py

## Dashboard Metrics
The dashboard shows:
- Total packets
- Attack packets
- Benign packets
- Unique source IPs
- Top attacking source IPs
- Attack confidence trend
- Packet length trend
- Recent detections
- Downloadable detection report

## Resume Bullet

Developed a real-time AI-powered Network Intrusion Detection System using Python, Scapy, Random Forest, and Streamlit to detect malicious network traffic, log live packet activity, and visualize attack patterns through an interactive dashboard.

## Future Improvements
- Flow-based traffic aggregation
- Auto-blocking malicious IPs
- Threat intelligence integration
- Database logging
- Cloud deployment
- Docker containerization