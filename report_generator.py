from pathlib import Path
import pandas as pd
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.enums import TA_CENTER
from config import REPORT_DIR

def save_csv(df, filename="traffic_report.csv"):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / filename
    df.to_csv(path, index=False)
    return path

def save_pdf(df, alerts, filename="security_analysis_report.pdf"):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / filename
    doc = SimpleDocTemplate(str(path), pagesize=A4)
    styles = getSampleStyleSheet()
    title = styles["Title"]
    title.alignment = TA_CENTER
    story = [
        Paragraph("Network Traffic Analyzer - Security Analysis Report", title),
        Spacer(1, 12),
        Paragraph(f"Packets analyzed: {len(df)}", styles["BodyText"]),
        Paragraph(f"Total bytes: {int(pd.to_numeric(df['length'], errors='coerce').fillna(0).sum()) if not df.empty else 0}", styles["BodyText"]),
        Paragraph(f"Alerts generated: {len(alerts)}", styles["BodyText"]),
        Spacer(1, 12)
    ]

    if not df.empty:
        protocol = df["protocol"].value_counts().reset_index()
        protocol.columns = ["Protocol", "Count"]
        data = [["Protocol", "Count"]] + protocol.values.tolist()
        table = Table(data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#1f4e78")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("GRID", (0,0), (-1,-1), 0.5, colors.grey),
            ("ALIGN", (1,1), (-1,-1), "RIGHT"),
        ]))
        story += [Paragraph("Protocol Distribution", styles["Heading2"]), table, Spacer(1, 12)]

    if alerts:
        alert_data = [["Time", "Type", "Severity", "Source", "Destination"]]
        for a in alerts[:30]:
            alert_data.append([
                str(a["timestamp"]), a["alert_type"], a["severity"],
                str(a["src_ip"]), str(a["dst_ip"])
            ])
        table = Table(alert_data, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#9c0006")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("GRID", (0,0), (-1,-1), 0.4, colors.grey),
            ("FONTSIZE", (0,0), (-1,-1), 7),
        ]))
        story += [Paragraph("Suspicious Activity", styles["Heading2"]), table]

    doc.build(story)
    return path
