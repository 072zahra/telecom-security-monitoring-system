
import streamlit as st
import pandas as pd
import plotly.express as px

from modules.risk_engine import calculate_risk

st.set_page_config(
    page_title="Telecom SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Telecom Security Operations Center Dashboard")

# -----------------------------
# Load Alerts
# -----------------------------

alerts = pd.read_csv("alerts.csv")

total_alerts = len(alerts)
high_alerts = len(alerts[alerts["Risk"] == "High"])
medium_alerts = len(alerts[alerts["Risk"] == "Medium"])
low_alerts = len(alerts[alerts["Risk"] == "Low"])

score, level = calculate_risk()

# -----------------------------
# Summary Cards
# -----------------------------

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Alerts", total_alerts)
col2.metric("High", high_alerts)
col3.metric("Medium", medium_alerts)
col4.metric("Low", low_alerts)

st.markdown("---")

st.subheader("Overall Security Status")

st.metric("Risk Level", level)

st.metric("Risk Score", score)

# -----------------------------
# Alerts by Module
# -----------------------------

st.subheader("Alerts by Module")

module_chart = alerts["Module"].value_counts().reset_index()

module_chart.columns = ["Module", "Alerts"]

fig = px.bar(
    module_chart,
    x="Module",
    y="Alerts",
    text="Alerts",
    title="Alerts Detected by Each Module"
)

st.plotly_chart(fig, use_container_width=True)

# -----------------------------
# Alerts by Risk
# -----------------------------

st.subheader("Risk Distribution")

risk_chart = alerts["Risk"].value_counts().reset_index()

risk_chart.columns = ["Risk", "Count"]

pie = px.pie(
    risk_chart,
    values="Count",
    names="Risk",
    title="Risk Distribution"
)

st.plotly_chart(pie, use_container_width=True)

# -----------------------------
# Complete Alert Table
# -----------------------------

st.subheader("Detected Alerts")

st.dataframe(alerts, use_container_width=True)

# -----------------------------
# Search Alerts
# -----------------------------

st.subheader("Search Alerts")

keyword = st.text_input("Enter keyword")

if keyword:

    filtered = alerts[
        alerts.apply(
            lambda row:
            row.astype(str).str.contains(keyword, case=False).any(),
            axis=1
        )
    ]

    st.dataframe(filtered, use_container_width=True)
