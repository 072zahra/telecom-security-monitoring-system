import streamlit as st
import pandas as pd
import plotly.express as px

from modules.risk_engine import calculate_risk


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Telecom SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# TITLE
# ============================================================

st.title("🛡️ Telecom Security Operations Center")

st.markdown(
    "### Telecom + Web Application Security Monitoring Dashboard"
)

st.markdown("---")


# ============================================================
# LOAD ALERTS
# ============================================================

try:

    alerts = pd.read_csv("alerts.csv")

except FileNotFoundError:

    st.error(
        "alerts.csv not found. Please run main.py first."
    )

    st.stop()


# ============================================================
# BASIC STATISTICS
# ============================================================

total_alerts = len(alerts)

high_alerts = len(
    alerts[
        alerts["Risk"].astype(str).str.lower() == "high"
    ]
)

medium_alerts = len(
    alerts[
        alerts["Risk"].astype(str).str.lower() == "medium"
    ]
)

low_alerts = len(
    alerts[
        alerts["Risk"].astype(str).str.lower() == "low"
    ]
)


# ============================================================
# RISK ENGINE
# ============================================================

score, level = calculate_risk()


# ============================================================
# UNIQUE THREATS
# ============================================================

unique_threats = alerts["Threat"].nunique()


# ============================================================
# WEB SECURITY ALERTS
# ============================================================

web_alerts = alerts[
    alerts["Module"].astype(str).str.lower()
    == "web security"
]

web_alert_count = len(web_alerts)


# ============================================================
# TELECOM SECURITY ALERTS
# ============================================================

telecom_alerts = alerts[
    alerts["Module"].astype(str).str.lower()
    != "web security"
]

telecom_alert_count = len(telecom_alerts)


# ============================================================
# SUMMARY CARDS
# ============================================================

st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "Total Alerts",
    total_alerts
)

col2.metric(
    "Risk Score",
    score
)

col3.metric(
    "Risk Level",
    level
)

col4.metric(
    "Unique Threats",
    unique_threats
)


# ============================================================
# SECONDARY SUMMARY
# ============================================================

col1, col2, col3, col4 = st.columns(4)

col1.metric(
    "High Alerts",
    high_alerts
)

col2.metric(
    "Medium Alerts",
    medium_alerts
)

col3.metric(
    "Telecom Alerts",
    telecom_alert_count
)

col4.metric(
    "Web Security Alerts",
    web_alert_count
)


st.markdown("---")


# ============================================================
# OVERALL SECURITY STATUS
# ============================================================

st.subheader("Overall Security Status")

if level == "CRITICAL":

    st.error(
        f"🚨 CRITICAL SECURITY RISK — Score: {score}"
    )

elif level == "HIGH":

    st.warning(
        f"⚠️ HIGH SECURITY RISK — Score: {score}"
    )

elif level == "MEDIUM":

    st.warning(
        f"⚠️ MEDIUM SECURITY RISK — Score: {score}"
    )

else:

    st.success(
        f"✅ LOW SECURITY RISK — Score: {score}"
    )


# ============================================================
# ALERTS BY MODULE
# ============================================================

st.subheader("Alerts by Security Module")

module_chart = (
    alerts["Module"]
    .value_counts()
    .reset_index()
)

module_chart.columns = [
    "Module",
    "Alerts"
]


fig_module = px.bar(
    module_chart,
    x="Module",
    y="Alerts",
    text="Alerts",
    title="Security Alerts Detected by Module"
)

st.plotly_chart(
    fig_module,
    use_container_width=True
)


# ============================================================
# THREAT TYPES
# ============================================================

st.subheader("Threat Distribution")

threat_chart = (
    alerts["Threat"]
    .value_counts()
    .reset_index()
)

threat_chart.columns = [
    "Threat",
    "Count"
]


fig_threat = px.bar(
    threat_chart,
    x="Threat",
    y="Count",
    text="Count",
    title="Detected Threat Types"
)

fig_threat.update_layout(
    xaxis_tickangle=-45
)

st.plotly_chart(
    fig_threat,
    use_container_width=True
)


# ============================================================
# RISK DISTRIBUTION
# ============================================================

st.subheader("Risk Distribution")

risk_chart = (
    alerts["Risk"]
    .astype(str)
    .str.title()
    .value_counts()
    .reset_index()
)

risk_chart.columns = [
    "Risk",
    "Count"
]


pie = px.pie(
    risk_chart,
    values="Count",
    names="Risk",
    title="Security Alert Risk Distribution"
)

st.plotly_chart(
    pie,
    use_container_width=True
)


# ============================================================
# WEB SECURITY SECTION
# ============================================================

st.markdown("---")

st.header("🌐 Web Application Security")


if web_alerts.empty:

    st.success(
        "No web-security alerts detected."
    )

else:

    st.warning(
        f"{web_alert_count} web-security findings detected."
    )

    web_threat_chart = (
        web_alerts["Threat"]
        .value_counts()
        .reset_index()
    )

    web_threat_chart.columns = [
        "Threat",
        "Count"
    ]

    web_fig = px.bar(
        web_threat_chart,
        x="Threat",
        y="Count",
        text="Count",
        title="Web Security Threats"
    )

    web_fig.update_layout(
        xaxis_tickangle=-45
    )

    st.plotly_chart(
        web_fig,
        use_container_width=True
    )


# ============================================================
# TELECOM SECURITY SECTION
# ============================================================

st.markdown("---")

st.header("📡 Telecom Security")


if telecom_alerts.empty:

    st.success(
        "No telecom-security alerts detected."
    )

else:

    telecom_threat_chart = (
        telecom_alerts["Threat"]
        .value_counts()
        .reset_index()
    )

    telecom_threat_chart.columns = [
        "Threat",
        "Count"
    ]

    telecom_fig = px.bar(
        telecom_threat_chart,
        x="Threat",
        y="Count",
        text="Count",
        title="Telecom Security Threats"
    )

    telecom_fig.update_layout(
        xaxis_tickangle=-45
    )

    st.plotly_chart(
        telecom_fig,
        use_container_width=True
    )


# ============================================================
# WEB SECURITY THREAT DETAILS
# ============================================================

st.subheader("Web Security Findings")

if web_alerts.empty:

    st.info(
        "No web-security findings available."
    )

else:

    web_display = web_alerts[
        [
            "Time",
            "Threat",
            "Risk",
            "Description"
        ]
    ]

    st.dataframe(
        web_display,
        use_container_width=True,
        hide_index=True
    )


# ============================================================
# COMPLETE ALERT TABLE
# ============================================================

st.markdown("---")

st.subheader("All Detected Security Alerts")

st.dataframe(
    alerts,
    use_container_width=True,
    hide_index=True
)


# ============================================================
# SEARCH
# ============================================================

st.subheader("🔎 Search Security Alerts")

keyword = st.text_input(
    "Enter keyword to search alerts"
)


if keyword:

    filtered = alerts[
        alerts.apply(
            lambda row:
            row.astype(str)
            .str.contains(
                keyword,
                case=False,
                na=False
            )
            .any(),
            axis=1
        )
    ]

    st.write(
        f"Found {len(filtered)} matching alert(s)."
    )

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )