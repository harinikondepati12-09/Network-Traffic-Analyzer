# Network Traffic Analyzer

## Cyber Security Capstone Project

The Network Traffic Analyzer is an educational cybersecurity application developed to capture or safely simulate network packets, analyze traffic records, identify selected suspicious activity patterns, visualize network statistics, and generate CSV and PDF security reports.

The project provides an end-to-end demonstration of a basic network-monitoring workflow using Python, Streamlit, Pandas, Plotly, SQLite, Scapy, and ReportLab.

---

## Project Overview

Network traffic contains useful information about how devices communicate, which protocols are being used, how much data is transferred, and whether communication patterns appear unusual.

This project provides a simple interactive dashboard for monitoring and analyzing such traffic. It supports Simulation Mode so that the complete workflow can be demonstrated safely without requiring access to a live network.

The system collects or generates packet records, processes the data, applies basic suspicious-activity detection rules, stores the results in SQLite, displays the analysis through a Streamlit dashboard, and generates CSV and PDF reports.

---

## Objectives

The main objectives of the project are:

- Capture or safely simulate network packets.
- Monitor incoming and outgoing traffic records.
- Analyze packet protocols, addresses, ports, and packet lengths.
- Identify selected suspicious traffic patterns using educational heuristics.
- Display traffic statistics and visualizations through an interactive dashboard.
- Store packet and alert records using SQLite.
- Generate CSV and PDF reports.
- Provide a safe and repeatable environment for cybersecurity learning.

---

## Technologies Used

| Technology | Purpose |
|------------|---------|
| Python | Core application development |
| Streamlit | Interactive dashboard |
| Pandas | Data processing and analysis |
| Plotly | Data visualization |
| SQLite | Local database storage |
| Scapy | Authorized packet capture |
| ReportLab | PDF report generation |
| CSV | Traffic-analysis report format |
| Visual Studio Code | Development environment |

---

## Main Features

- Safe Simulation Mode
- Packet count monitoring
- Total-byte monitoring
- Protocol distribution visualization
- Top source-IP analysis
- Packet length analysis
- Suspicious activity detection
- Severity classification
- Recent packet records
- SQLite-based storage
- CSV report generation
- PDF security-analysis report generation
- Interactive Streamlit dashboard

---

## Project Architecture

The application follows a modular pipeline:

```text
Packet Capture / Simulation
            |
            v
      Data Processing
            |
            v
     Traffic Analysis
            |
            v
Suspicious Activity Detection
            |
            v
       SQLite Storage
            |
            v
    Streamlit Dashboard
            |
            v
      CSV / PDF Reports
