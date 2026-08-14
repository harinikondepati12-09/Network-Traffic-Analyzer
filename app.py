import streamlit as st
import pandas as pd
import plotly.express as px

from database import init_db, insert_packets, insert_alerts, load_packets, load_alerts, clear_database
from simulator import generate_sample_packets
from packet_capture import capture_packets
from analyzer import analyze_packets, detect_alerts
from report_generator import save_csv, save_pdf

st.set_page_config(page_title="Network Traffic Analyzer", page_icon="🛡️", layout="wide")
init_db()

st.title("🛡️ Network Traffic Analyzer")
st.caption("Educational cybersecurity dashboard for authorized network monitoring.")

with st.sidebar:
    st.header("Controls")
    mode = st.selectbox("Data source", ["Simulation Mode", "Live Packet Capture"])
    count = st.slider("Packet count", 25, 500, 150, 25)

    if st.button("Collect Traffic", type="primary"):
        try:
            if mode == "Simulation Mode":
                records = generate_sample_packets(count)
            else:
                with st.spinner("Capturing packets..."):
                    records = capture_packets(count=count, timeout=30)
            insert_packets(records)
            alerts = detect_alerts(pd.DataFrame(records))
            insert_alerts(alerts)
            st.success(f"Collected {len(records)} packets and generated {len(alerts)} alerts.")
        except PermissionError:
            st.error("Live capture requires appropriate OS/network permissions. Try Simulation Mode for the demo.")
        except Exception as e:
            st.error(f"Capture failed: {e}")

    if st.button("Clear Stored Data"):
        clear_database()
        st.success("Database cleared.")

df = load_packets(5000)
alerts_df = load_alerts(1000)
alerts = alerts_df.to_dict("records") if not alerts_df.empty else []
summary = analyze_packets(df)

c1, c2, c3, c4 = st.columns(4)
c1.metric("Packets", f"{summary['total_packets']:,}")
c2.metric("Total Bytes", f"{summary['total_bytes']:,}")
c3.metric("Protocols", len(summary["protocol_counts"]))
c4.metric("Alerts", len(alerts))

if df.empty:
    st.info("No traffic data yet. Select Simulation Mode and click 'Collect Traffic'.")
    st.stop()

st.subheader("Traffic Overview")

col1, col2 = st.columns(2)

with col1:
    proto = df["protocol"].value_counts().reset_index()
    proto.columns = ["Protocol", "Packets"]
    fig = px.pie(proto, names="Protocol", values="Packets", title="Protocol Distribution")
    st.plotly_chart(fig, use_container_width=True)

with col2:
    src = df["src_ip"].value_counts().head(10).reset_index()
    src.columns = ["Source IP", "Packets"]
    fig = px.bar(src, x="Source IP", y="Packets", title="Top Source IPs")
    st.plotly_chart(fig, use_container_width=True)

st.subheader("Packet Length Analysis")
plot_df = df.copy()
plot_df["Packet Number"] = range(1, len(plot_df) + 1)
fig = px.line(plot_df.tail(300), x="Packet Number", y="length", color="protocol",
              title="Recent Packet Sizes")
st.plotly_chart(fig, use_container_width=True)

st.subheader("Suspicious Activity")
if alerts_df.empty:
    st.success("No suspicious activity detected in the stored sample.")
else:
    st.dataframe(alerts_df, use_container_width=True, hide_index=True)

st.subheader("Recent Packets")
st.dataframe(df.head(100), use_container_width=True, hide_index=True)

st.subheader("Generate Reports")
col1, col2 = st.columns(2)
with col1:
    if st.button("Generate CSV Report"):
        path = save_csv(df)
        st.success(f"CSV saved: {path}")
        st.download_button("Download CSV", path.read_bytes(), file_name=path.name, mime="text/csv")
with col2:
    if st.button("Generate PDF Report"):
        path = save_pdf(df, alerts)
        st.success(f"PDF saved: {path}")
        st.download_button("Download PDF", path.read_bytes(), file_name=path.name, mime="application/pdf")
