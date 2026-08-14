from simulator import generate_sample_packets
from database import init_db, insert_packets, insert_alerts
from analyzer import detect_alerts
import pandas as pd

init_db()
records = generate_sample_packets(250)
insert_packets(records)
alerts = detect_alerts(pd.DataFrame(records))
insert_alerts(alerts)

print(f"Inserted {len(records)} simulated packets.")
print(f"Generated {len(alerts)} alerts.")
print("Now run: streamlit run app.py")
