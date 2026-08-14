# Network Traffic Analyzer
## Cyber Security Capstone Project

### 1. Abstract
The Network Traffic Analyzer is a Python-based cybersecurity application designed to monitor, capture, and analyze network traffic. It stores packet information, summarizes protocols and traffic volume, identifies selected suspicious patterns, and presents results through an interactive Streamlit dashboard.

### 2. Introduction
Network monitoring is an important part of cybersecurity because traffic patterns can provide useful information about system activity. This project provides practical exposure to packet analysis, traffic monitoring, anomaly identification, visualization, and security reporting.

### 3. Objectives
- Capture network packet information.
- Monitor incoming and outgoing traffic.
- Analyze traffic patterns and protocol usage.
- Identify selected suspicious activities.
- Visualize traffic statistics.
- Store records using SQLite.
- Generate traffic and security reports.

### 4. Technology Stack
Python, Scapy, Pandas, Plotly, Streamlit, SQLite, ReportLab.

### 5. System Modules
1. Network Packet Capture
2. Traffic Monitoring System
3. Suspicious Activity Detection
4. Dashboard and Visualization
5. Report Generation

### 6. Methodology
The system follows the workflow:
Packet Capture -> Traffic Monitoring -> Data Processing -> Suspicious Activity Detection -> Dashboard Visualization -> Report Generation.

### 7. Suspicious Activity Rules
The educational implementation flags repeated source/destination communication, selected unusual destination ports, and high-volume sources. These are simple heuristic rules and are not intended to replace professional IDS/IPS systems.

### 8. Database Design
The SQLite database contains:
- packets: timestamp, source IP, destination IP, protocol, ports, packet length, interface and source.
- alerts: timestamp, alert type, severity, source, destination and description.

### 9. Testing
Simulation Mode is provided to generate synthetic traffic patterns. This allows the complete project to be demonstrated without monitoring a real network. Live capture can be tested only on an authorized network.

### 10. Results
The dashboard displays packet count, total bytes, protocol distribution, top source IPs, packet-size trends, suspicious activity alerts, and recent packet records. CSV and PDF reports can be generated from stored data.

### 11. Limitations
The project uses basic heuristic detection rather than advanced machine learning or a production IDS. Live packet capture may require operating-system permissions. The simulator is synthetic and does not represent real-world traffic exactly.

### 12. Future Scope
- Machine-learning anomaly detection
- Authentication and role-based dashboard access
- More detailed protocol parsing
- Historical trend analysis
- Email/webhook alerting
- Cloud deployment
- More advanced reporting

### 13. Safety
This project is intended for educational monitoring of networks and devices for which the user has authorization. It should not be used for unauthorized access, penetration testing, malware development, or offensive security activities.
