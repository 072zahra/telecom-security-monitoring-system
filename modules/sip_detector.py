
import pandas as pd
import os

SIP_LOG = "data/sip_logs.csv"
ALERT_LOG = "alerts.csv"


def detect_sip_attacks():

    # Read SIP logs
    df = pd.read_csv(SIP_LOG)

    # Count SIP requests from each IP
    grouped = df.groupby("Source_IP").size().reset_index(name="Requests")

    alerts = []

    for _, row in grouped.iterrows():

        if row["Requests"] >= 5:

            alert = {
                "Time": "Now",
                "Module": "SIP",
                "Threat": "SIP Flood Attack",
                "Risk": "High",
                "Description": f"IP {row['Source_IP']} sent {row['Requests']} SIP requests."
            }

            alerts.append(alert)

    # Detect REGISTER Flood
    register = df[df["Method"] == "REGISTER"]

    grouped_register = register.groupby("Source_IP").size().reset_index(name="Requests")

    for _, row in grouped_register.iterrows():

        if row["Requests"] >= 3:

            alert = {
                "Time": "Now",
                "Module": "SIP",
                "Threat": "REGISTER Flood",
                "Risk": "Medium",
                "Description": f"IP {row['Source_IP']} sent {row['Requests']} REGISTER requests."
            }

            alerts.append(alert)

    # Save alerts
    if alerts:

        alert_df = pd.DataFrame(alerts)

        if os.path.exists(ALERT_LOG):

            existing = pd.read_csv(ALERT_LOG)
            updated = pd.concat([existing, alert_df], ignore_index=True)

        else:
            updated = alert_df

        updated.to_csv(ALERT_LOG, index=False)

    return alerts


if __name__ == "__main__":

    alerts = detect_sip_attacks()

    if alerts:

        print("\n========== SIP ALERTS ==========\n")

        for alert in alerts:
            print(alert)

    else:
        print("No SIP attacks detected.")
