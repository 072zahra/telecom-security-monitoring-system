
import pandas as pd
import os

SMPP_LOG = "data/smpp_logs.csv"
ALERT_LOG = "alerts.csv"


def detect_smpp_attacks():

    # Read SMPP logs
    df = pd.read_csv(SMPP_LOG)

    alerts = []

    for _, row in df.iterrows():

        # Rule 1: Bulk SMS Detection
        if row["Count"] >= 200:

            alerts.append({
                "Time": row["Time"],
                "Module": "SMPP",
                "Threat": "Bulk SMS Spam",
                "Risk": "High",
                "Description":
                    f"Sender {row['Sender']} sent {row['Count']} SMS messages."
            })

        # Rule 2: Unknown Sender Detection
        if str(row["Sender"]).lower() == "unknown":

            alerts.append({
                "Time": row["Time"],
                "Module": "SMPP",
                "Threat": "Unknown Sender",
                "Risk": "Medium",
                "Description":
                    f"Unknown sender attempted to send SMS to {row['Receiver']}."
            })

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

    results = detect_smpp_attacks()

    if results:

        print("\n========== SMPP ALERTS ==========\n")

        for alert in results:
            print(alert)

    else:
        print("No SMPP attacks detected.")
