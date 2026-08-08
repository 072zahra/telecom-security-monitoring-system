
import pandas as pd
import os

ALERT_FILE = "alerts.csv"


def save_alert(alert):

    # Convert alert dictionary to DataFrame
    new_alert = pd.DataFrame([alert])

    # If alerts.csv exists, append the new alert
    if os.path.exists(ALERT_FILE):

        existing = pd.read_csv(ALERT_FILE)
        updated = pd.concat([existing, new_alert], ignore_index=True)

    else:
        updated = new_alert

    updated.to_csv(ALERT_FILE, index=False)


def save_multiple_alerts(alerts):

    for alert in alerts:
        save_alert(alert)


def display_alerts():

    if os.path.exists(ALERT_FILE):

        alerts = pd.read_csv(ALERT_FILE)

        print("\n========== SECURITY ALERTS ==========\n")
        print(alerts)

    else:
        print("No alerts found.")
