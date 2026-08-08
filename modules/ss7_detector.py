
import pandas as pd
import os

SS7_LOG = "data/ss7_logs.csv"
ALERT_LOG = "alerts.csv"


def detect_ss7_attacks():

    # Read SS7 logs
    df = pd.read_csv(SS7_LOG)

    alerts = []

    # Rule 1: Detect multiple ProvideSubscriberInfo requests
    subscriber_info = df[df["Event"] == "ProvideSubscriberInfo"]

    grouped = subscriber_info.groupby("Subscriber").size().reset_index(name="Requests")

    for _, row in grouped.iterrows():

        if row["Requests"] >= 2:

            alerts.append({
                "Time": "Now",
                "Module": "SS7",
                "Threat": "Subscriber Tracking",
                "Risk": "High",
                "Description": f"Subscriber {row['Subscriber']} received {row['Requests']} ProvideSubscriberInfo requests."
            })

    # Rule 2: Detect UpdateLocation requests
    update_location = df[df["Event"] == "UpdateLocation"]

    for _, row in update_location.iterrows():

        alerts.append({
            "Time": row["Time"],
            "Module": "SS7",
            "Threat": "Location Update",
            "Risk": "Medium",
            "Description": f"UpdateLocation event detected for subscriber {row['Subscriber']}."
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

    results = detect_ss7_attacks()

    if results:

        print("\n========== SS7 ALERTS ==========\n")

        for alert in results:
            print(alert)

    else:
        print("No SS7 attacks detected.")
