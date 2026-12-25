
import streamlit as st
import pandas as pd
from pathlib import Path
from log_analyzer import analyze_file
from database import get_alerts

st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Security Log Analyzer")
st.caption("Automated Threat Detection and Security Monitoring System")

st.divider()

dataset = Path(__file__).parent / "data" / "security_logs.csv"

st.sidebar.header("Analysis Controls")
st.sidebar.write("Analyze your security log dataset.")

if st.sidebar.button("Run Security Analysis", type="primary"):
    try:
        events, alerts, malformed = analyze_file(dataset)

        st.session_state["events"] = events
        st.session_state["alerts"] = alerts
        st.session_state["malformed"] = malformed
        st.session_state["analyzed"] = True

        st.sidebar.success("Analysis completed!")

    except Exception as error:
        st.sidebar.error(f"Analysis failed: {error}")

if st.session_state.get("analyzed", False):

    events = st.session_state["events"]
    alerts = st.session_state["alerts"]
    malformed = st.session_state["malformed"]

    st.subheader("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Events", len(events))
    col2.metric("Security Alerts", len(alerts))
    col3.metric("Malformed Records", len(malformed))
    col4.metric(
        "High/Critical Alerts",
        sum(a["severity"] in ["High", "Critical"] for a in alerts)
    )

    st.divider()

    st.subheader("Detected Security Alerts")

    if alerts:
        alert_df = pd.DataFrame(alerts)
        st.dataframe(alert_df, use_container_width=True)

        st.subheader("Alert Severity Distribution")
        severity_counts = alert_df["severity"].value_counts()
        st.bar_chart(severity_counts)

        st.subheader("Detection Rule Distribution")
        rule_counts = alert_df["rule_name"].value_counts()
        st.bar_chart(rule_counts)

    else:
        st.success("No security alerts detected.")

    st.divider()

    st.subheader("Security Event Records")

    if events:
        event_df = pd.DataFrame(events)
        event_df["timestamp"] = event_df["timestamp"].astype(str)
        st.dataframe(event_df, use_container_width=True)

    st.subheader("Malformed Records")

    if malformed:
        st.dataframe(
            pd.DataFrame(malformed),
            use_container_width=True
        )
    else:
        st.success("No malformed records found.")

    st.divider()

    st.subheader("Database Records")

    database_alerts = get_alerts()

    if database_alerts:
        st.write(f"Stored alert records: {len(database_alerts)}")
        st.dataframe(
            pd.DataFrame(database_alerts),
            use_container_width=True
        )
    else:
        st.info("No alerts stored yet.")

    st.subheader("Download Results")

    if alerts:
        csv_data = pd.DataFrame(alerts).to_csv(index=False)
        st.download_button(
            "Download Alerts CSV",
            csv_data,
            "security_alerts.csv",
            "text/csv"
        )

        json_data = pd.DataFrame(alerts).to_json(
            orient="records",
            indent=4
        )
        st.download_button(
            "Download Alerts JSON",
            json_data,
            "security_alerts.json",
            "application/json"
        )

else:
    st.info("Click 'Run Security Analysis' in the left sidebar to begin.")

    st.markdown("""
    ### Detection Capabilities

    - R1: Repeated Failed Login Detection
    - R2: Successful Login After Repeated Failures
    - R3: Privileged Account Activity
    - R4: Unusual Activity Volume

    **Data source:** Synthetic security log dataset.
    """)
