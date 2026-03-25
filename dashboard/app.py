import os
import sys
import time
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

import pandas as pd
import streamlit as st
import pydeck as pdk

from src.geo_lookup import lookup_ip_geolocation

LOG_FILE = "logs/detections.csv"
BLOCKLIST_FILE = "logs/blocked_ips.csv"
REFRESH_SECONDS = 5

st.set_page_config(
    page_title="AI Network IDS Dashboard",
    layout="wide"
)

# -------------------------
st.markdown("""
<style>

/* ---------- Light Mode ---------- */

@media (prefers-color-scheme: light) {

    h1, h2, h3 {
        color: #0f172a !important;
        font-weight: 700;
    }

    p, div, span, label {
        color: #334155 !important;
    }

    .metric-card {
        background: white;
        border: 1px solid #e2e8f0;
        color: #0f172a;
    }

    .section-card {
        background: #ffffff;
        border: 1px solid #e2e8f0;
    }

}

/* ---------- Dark Mode ---------- */

@media (prefers-color-scheme: dark) {

    h1, h2, h3 {
        color: #e2e8f0 !important;
        font-weight: 700;
    }

    p, div, span, label {
        color: #cbd5e1 !important;
    }

    .metric-card {
        background: linear-gradient(135deg,#111827,#1e293b);
        border: 1px solid #334155;
    }

    .section-card {
        background: #111827;
        border: 1px solid #334155;
    }

}

.block-container {
    padding-top: 1rem;
}

</style>
""", unsafe_allow_html=True)
# -------------------------
# HELPERS
# -------------------------
def load_detections():
    if not os.path.exists(LOG_FILE):
        return None

    try:
        df = pd.read_csv(LOG_FILE, on_bad_lines="skip")
    except Exception as e:
        st.error(f"Error reading detection log: {e}")
        return None

    if df.empty:
        return df

    expected_columns = [
        "timestamp", "prediction", "confidence",
        "src_ip", "dst_ip", "packet_length", "action"
    ]

    for col in expected_columns:
        if col not in df.columns:
            if col == "action":
                df[col] = "ALLOWED"
            else:
                df[col] = None

    df["confidence"] = pd.to_numeric(df["confidence"], errors="coerce")
    df["packet_length"] = pd.to_numeric(df["packet_length"], errors="coerce")
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    return df


def load_blocked_ips():
    if not os.path.exists(BLOCKLIST_FILE):
        return pd.DataFrame(columns=["timestamp", "src_ip", "reason", "status"])

    try:
        blocked_df = pd.read_csv(BLOCKLIST_FILE, on_bad_lines="skip")
    except Exception:
        blocked_df = pd.DataFrame(columns=["timestamp", "src_ip", "reason", "status"])

    if blocked_df.empty:
        return blocked_df

    if "timestamp" in blocked_df.columns:
        blocked_df["timestamp"] = pd.to_datetime(blocked_df["timestamp"], errors="coerce")

    return blocked_df


@st.cache_data(show_spinner=False)
def build_attack_map_data(attack_df: pd.DataFrame):
    if attack_df.empty:
        return pd.DataFrame()

    ip_counts = attack_df["src_ip"].value_counts().reset_index()
    ip_counts.columns = ["src_ip", "attack_count"]

    rows = []
    for _, row in ip_counts.iterrows():
        ip = row["src_ip"]
        geo = lookup_ip_geolocation(ip)
        if geo is not None:
            rows.append({
                "src_ip": ip,
                "attack_count": int(row["attack_count"]),
                "country": geo["country"],
                "region": geo["region"],
                "city": geo["city"],
                "lat": geo["lat"],
                "lon": geo["lon"],
            })

    if not rows:
        return pd.DataFrame()

    return pd.DataFrame(rows)


def severity_label(conf):
    if pd.isna(conf):
        return "Unknown"
    if conf >= 0.85:
        return "Critical"
    if conf >= 0.70:
        return "High"
    if conf >= 0.50:
        return "Medium"
    return "Low"


# -------------------------
# HEADER
# -------------------------
st.markdown("<h1>AI-Powered Network Intrusion Detection Dashboard</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='small-note'>Live SOC-style monitoring of network traffic, attack intelligence, confidence scores, blocked IPs, and global attack origins.</p>",
    unsafe_allow_html=True
)

top_left, top_right = st.columns([1, 1])

with top_left:
    if st.button("Refresh Now"):
        st.rerun()

with top_right:
    auto_refresh = st.toggle("Enable Auto Refresh", value=True)

# -------------------------
# LOAD DATA
# -------------------------
df = load_detections()
blocked_df = load_blocked_ips()

if df is None:
    st.warning("No detections file found yet. Run packet_sniffer.py first.")
    st.stop()

if df.empty:
    st.warning("Detection log exists, but no packet detections are available yet.")
    st.stop()

# -------------------------
# SIDEBAR FILTERS
# -------------------------
st.sidebar.title("Filters")

prediction_options = sorted([p for p in df["prediction"].dropna().unique().tolist()])
selected_predictions = st.sidebar.multiselect(
    "Prediction Type",
    options=prediction_options,
    default=prediction_options
)

action_options = sorted([a for a in df["action"].dropna().unique().tolist()])
selected_actions = st.sidebar.multiselect(
    "Action Type",
    options=action_options,
    default=action_options
)

min_confidence = st.sidebar.slider(
    "Minimum Confidence",
    min_value=0.0,
    max_value=1.0,
    value=0.0,
    step=0.01
)

show_last_n = st.sidebar.selectbox(
    "Show Last N Records",
    options=[25, 50, 100, 250, 500, 1000],
    index=2
)
selected_target_ip = st.sidebar.text_input(
    "Search Target IP (dst_ip)",
    value=""
)


st.sidebar.markdown("---")
st.sidebar.subheader("Map Target")
target_lat = st.sidebar.number_input("Target Latitude", value=41.0998, format="%.4f")
target_lon = st.sidebar.number_input("Target Longitude", value=-80.6495, format="%.4f")
target_label = st.sidebar.text_input("Target Label", value="Your Network / SOC")

filtered_df = df.copy()

if selected_predictions:
    filtered_df = filtered_df[filtered_df["prediction"].isin(selected_predictions)]

if selected_actions:
    filtered_df = filtered_df[filtered_df["action"].isin(selected_actions)]

filtered_df = filtered_df[
    (filtered_df["confidence"].isna()) | (filtered_df["confidence"] >= min_confidence)
]

if selected_target_ip.strip():
    filtered_df = filtered_df[
        filtered_df["dst_ip"].astype(str).str.strip() == selected_target_ip.strip()
    ]

filtered_df = filtered_df.tail(show_last_n).copy()

filtered_df["severity"] = filtered_df["confidence"].apply(severity_label)

# -------------------------
# -------------------------
# KPI METRICS
# -------------------------
total_packets = len(filtered_df)
attack_packets = len(filtered_df[filtered_df["prediction"] == "ATTACK"])
benign_packets = len(filtered_df[filtered_df["prediction"] == "BENIGN"])
blocked_events = len(filtered_df[filtered_df["action"] == "BLOCKED"])
unique_src_ips = filtered_df["src_ip"].nunique()
high_conf_attacks = len(
    filtered_df[
        (filtered_df["prediction"] == "ATTACK") &
        (filtered_df["confidence"] >= 0.80)
    ]
)

st.markdown("### Network Overview")
k1, k2, k3, k4, k5, k6 = st.columns(6, gap="small")

with k1:
    st.metric("Total Packets", total_packets)

with k2:
    st.metric("Attack Packets", attack_packets)

with k3:
    st.metric("Benign Packets", benign_packets)

with k4:
    st.metric("Blocked Events", blocked_events)

with k5:
    st.metric("Unique Source IPs", unique_src_ips)

with k6:
    st.metric("High-Confidence Attacks", high_conf_attacks)
# -------------------------
# -------------------------
# DAILY ATTACK ANALYTICS
# -------------------------
st.subheader("Daily Attack Analytics")

attack_events = filtered_df[filtered_df["prediction"] == "ATTACK"].copy()

if not attack_events.empty:
    attack_events["date"] = attack_events["timestamp"].dt.date

    daily_attack_summary = (
        attack_events
        .groupby(["date", "dst_ip"], dropna=False)
        .agg(
            total_attacks=("prediction", "count"),
            unique_attackers=("src_ip", "nunique"),
            blocked_events=("action", lambda x: (x == "BLOCKED").sum())
        )
        .reset_index()
        .sort_values(["date", "total_attacks"], ascending=[False, False])
    )

    daily_attack_trend = (
        attack_events
        .groupby("date")
        .size()
        .reset_index(name="attack_count")
    )

    da1, da2 = st.columns([1.35, 1], gap="large")

    with da1:
        st.markdown("#### Daily Attack Summary by Target IP")
        st.dataframe(
            daily_attack_summary.head(10),
            use_container_width=True,
            height=320
        )

    with da2:
        st.markdown("#### Daily Attack Trend")
        if not daily_attack_trend.empty:
            trend_chart = daily_attack_trend.set_index("date")
            st.line_chart(trend_chart, height=320)
        else:
            st.info("No daily attack trend data available.")
else:
    st.info("No attack events available for daily analytics.")
# -------------------------
# MAP + THREAT SUMMARY
# -------------------------
left_map, right_summary = st.columns([2.2, 1])

with left_map:
    st.subheader("Live World Attack Map")

    attack_df = filtered_df[filtered_df["prediction"] == "ATTACK"]
    map_df = build_attack_map_data(attack_df)

    if not map_df.empty:
        map_df["target_lat"] = target_lat
        map_df["target_lon"] = target_lon
        map_df["radius"] = map_df["attack_count"].apply(lambda x: max(50000, x * 50000))
        map_df["line_width"] = map_df["attack_count"].apply(lambda x: max(1, x))

        scatter_layer = pdk.Layer(
            "ScatterplotLayer",
            data=map_df,
            get_position=["lon", "lat"],
            get_radius="radius",
            get_fill_color=[0, 255, 180, 180],
            pickable=True,
            auto_highlight=True,
        )

        arc_layer = pdk.Layer(
            "ArcLayer",
            data=map_df,
            get_source_position=["lon", "lat"],
            get_target_position=["target_lon", "target_lat"],
            get_source_color=[0, 200, 255, 160],
            get_target_color=[255, 80, 80, 180],
            pickable=True,
            auto_highlight=True,
            width_scale=1,
            get_width="line_width",
        )

        target_df = pd.DataFrame([{
            "label": target_label,
            "lat": target_lat,
            "lon": target_lon
        }])

        target_layer = pdk.Layer(
            "ScatterplotLayer",
            data=target_df,
            get_position=["lon", "lat"],
            get_radius=120000,
            get_fill_color=[255, 60, 60, 220],
            pickable=True
        )

        tooltip = {
            "html": """
            <b>Source IP:</b> {src_ip}<br/>
            <b>Country:</b> {country}<br/>
            <b>Region:</b> {region}<br/>
            <b>City:</b> {city}<br/>
            <b>Attack Count:</b> {attack_count}
            """,
            "style": {
                "backgroundColor": "rgba(10,10,20,0.9)",
                "color": "white"
            }
        }

        st.pydeck_chart(
            pdk.Deck(
                initial_view_state=pdk.ViewState(
                    latitude=20,
                    longitude=0,
                    zoom=1.2,
                    pitch=25,
                ),
                layers=[arc_layer, scatter_layer, target_layer],
                tooltip=tooltip,
            )
        )
    else:
        st.info("No public attack IPs available to map yet. Private/local IPs cannot be geolocated.")

with right_summary:
    st.subheader("Threat Summary")

    avg_conf = filtered_df["confidence"].dropna().mean()
    max_conf = filtered_df["confidence"].dropna().max()
    avg_packet_len = filtered_df["packet_length"].dropna().mean()

    st.metric("Average Confidence", f"{avg_conf:.2f}" if pd.notna(avg_conf) else "N/A")
    st.metric("Max Confidence", f"{max_conf:.2f}" if pd.notna(max_conf) else "N/A")
    st.metric("Average Packet Length", f"{avg_packet_len:.1f}" if pd.notna(avg_packet_len) else "N/A")

    if not blocked_df.empty:
        latest_block = blocked_df.sort_values("timestamp", ascending=False).head(1)
        latest_ip = latest_block["src_ip"].iloc[0]
        latest_time = latest_block["timestamp"].iloc[0]
        st.markdown("### Latest Blocked IP")
        st.write(f"**IP:** {latest_ip}")
        st.write(f"**Time:** {latest_time}")
    else:
        st.markdown("### Latest Blocked IP")
        st.write("No blocked IPs yet.")

        # -------------------------
# TARGET IP INTELLIGENCE
# -------------------------
st.subheader("Target IP Intelligence")

ti1, ti2 = st.columns(2)

with ti1:
    st.markdown("### Top Attacking Source IPs for Selected Target")

    if not attack_events.empty:
        top_target_attackers = (
            attack_events["src_ip"]
            .value_counts()
            .head(10)
            .reset_index()
        )
        top_target_attackers.columns = ["Source IP", "Attack Count"]

        st.dataframe(top_target_attackers, use_container_width=True)
    else:
        st.info("No source IP attack data available.")

with ti2:
    st.markdown("### Top Destination IPs Under Attack")

    if not attack_events.empty:
        top_targets = (
            attack_events["dst_ip"]
            .value_counts()
            .head(10)
            .reset_index()
        )
        top_targets.columns = ["Target IP", "Attack Count"]

        st.dataframe(top_targets, use_container_width=True)
    else:
        st.info("No target IP attack data available.")

# -------------------------
# ATTACK COUNTRY SUMMARY
# -------------------------
st.subheader("Attack Country Summary")

if not attack_df.empty:
    geo_rows = []
    unique_attack_ips = attack_df["src_ip"].dropna().unique().tolist()

    for ip in unique_attack_ips:
        geo = lookup_ip_geolocation(ip)
        if geo is not None:
            ip_attack_count = len(attack_df[attack_df["src_ip"] == ip])
            geo_rows.append({
                "src_ip": ip,
                "country": geo.get("country", "Unknown"),
                "region": geo.get("region", "Unknown"),
                "city": geo.get("city", "Unknown"),
                "attack_count": ip_attack_count
            })

    if geo_rows:
        country_df = pd.DataFrame(geo_rows)

        country_summary = (
            country_df.groupby("country")
            .agg(
                total_attacks=("attack_count", "sum"),
                unique_attackers=("src_ip", "nunique")
            )
            .reset_index()
            .sort_values("total_attacks", ascending=False)
        )

        csum1, csum2 = st.columns(2)

        with csum1:
            st.markdown("### Top Attacking Countries")
            st.dataframe(country_summary, use_container_width=True)

        with csum2:
            st.markdown("### Attack Distribution by Country")
            if not country_summary.empty:
                country_chart = country_summary.set_index("country")["total_attacks"]
                st.bar_chart(country_chart)
    else:
        st.info("No public attack IP country data available.")
else:
    st.info("No attack data available for country summary.")

# -------------------------
# CHARTS
# -------------------------
c1, c2 = st.columns(2)

with c1:
    st.subheader("Prediction Distribution")
    pred_counts = filtered_df["prediction"].value_counts()
    if not pred_counts.empty:
        st.bar_chart(pred_counts)
    else:
        st.info("No prediction data.")

with c2:
    st.subheader("Action Distribution")
    action_counts = filtered_df["action"].value_counts()
    if not action_counts.empty:
        st.bar_chart(action_counts)
    else:
        st.info("No action data.")

c3, c4 = st.columns(2)

with c3:
    st.subheader("Top Attacking Source IPs")
    attack_only = filtered_df[filtered_df["prediction"] == "ATTACK"]
    if not attack_only.empty:
        top_attack_ips = attack_only["src_ip"].value_counts().head(10)
        st.bar_chart(top_attack_ips)
    else:
        st.info("No attack traffic available.")

with c4:
    st.subheader("Attack Confidence Trend")
    conf_df = attack_only[["confidence"]].dropna().reset_index(drop=True)
    if not conf_df.empty:
        st.line_chart(conf_df)
    else:
        st.info("No confidence values available.")

c5, c6 = st.columns(2)

with c5:
    st.subheader("Packet Length Trend")
    packet_len_df = filtered_df["packet_length"].dropna().reset_index(drop=True)
    if not packet_len_df.empty:
        st.line_chart(packet_len_df)
    else:
        st.info("No packet length data.")

with c6:
    st.subheader("Most Frequent Destination IPs")
    dst_counts = filtered_df["dst_ip"].value_counts().head(10)
    if not dst_counts.empty:
        st.bar_chart(dst_counts)
    else:
        st.info("No destination IP data.")

# -------------------------
# TABLES
# -------------------------
t1, t2 = st.columns(2)

with t1:
    st.subheader("Top Threat Sources")
    if not attack_only.empty:
        threat_table = attack_only.groupby("src_ip").agg(
            attack_count=("src_ip", "count"),
            avg_confidence=("confidence", "mean"),
            max_confidence=("confidence", "max"),
            latest_seen=("timestamp", "max")
        ).reset_index().sort_values("attack_count", ascending=False)

        st.dataframe(threat_table.head(10), use_container_width=True)
    else:
        st.info("No threat source data available.")

with t2:
    st.subheader("Blocked / Quarantined IPs")
    if not blocked_df.empty:
        st.dataframe(
            blocked_df.sort_values("timestamp", ascending=False),
            use_container_width=True
        )
    else:
        st.info("No blocked IPs yet.")

st.subheader("Recent Detections")
recent_cols = ["timestamp", "prediction", "severity", "confidence", "src_ip", "dst_ip", "packet_length", "action"]
existing_recent_cols = [c for c in recent_cols if c in filtered_df.columns]
st.dataframe(
    filtered_df.sort_values(by="timestamp", ascending=False)[existing_recent_cols].head(20),
    use_container_width=True
)

# -------------------------
# EXPORTS
# -------------------------
st.subheader("Export Reports")
e1, e2 = st.columns(2)

with e1:
    csv_data = filtered_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Download Filtered Detection Logs",
        data=csv_data,
        file_name="filtered_detections_report.csv",
        mime="text/csv"
    )

with e2:
    blocked_csv = blocked_df.to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Download Blocked IP Report",
        data=blocked_csv,
        file_name="blocked_ips_report.csv",
        mime="text/csv"
    )

# -------------------------
# AUTO REFRESH
# -------------------------
if auto_refresh:
    time.sleep(REFRESH_SECONDS)
    st.rerun()