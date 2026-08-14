# Network Traffic Analyzer

A safe, educational cybersecurity project that captures and analyzes network traffic, detects simple anomalies, stores traffic records in SQLite, and displays an interactive Streamlit dashboard.

## Features
- Packet capture using Scapy
- Safe simulation mode for demonstrations without live capture
- Traffic monitoring and protocol statistics
- Suspicious activity detection:
  - traffic spikes
  - repeated source access attempts
  - unusual destination ports
  - configurable private/unknown source checks
- SQLite storage
- Interactive Streamlit dashboard
- CSV and PDF security report generation

## Project workflow
Packet Capture -> Traffic Monitoring -> Data Processing -> Suspicious Activity Detection -> Dashboard -> Report Generation

## Installation
```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate

pip install -r requirements.txt
```

## Run dashboard
```bash
streamlit run app.py
```

For live packet capture, run the terminal with appropriate privileges for your OS. The project also contains simulation mode so the complete dashboard can be demonstrated safely on your own machine.

## Important safety note
Use live capture only on networks/devices you own or are explicitly authorized to monitor. Do not use this project for unauthorized access, penetration testing, malware, or offensive security activity.
