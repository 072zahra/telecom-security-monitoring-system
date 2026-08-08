
import pandas as pd
import os

LOGIN_LOG = "data/login_logs.csv"
ALERT_LOG = "alerts.csv"


def detect_login_attacks():

    # Read login logs
    df = pd.read_csv(LOGIN_LOG)

    # Keep only failed login attempts
    failed = df[df["Status"] == "Failed"]

    # Count failed attempts by User and IP
    grouped = failed.groupby(["User", "IP"]).size().reset_index(name="Attempts")

    alerts = []

    for _, row in grouped.iterrows():

        if row["Attempts"] >= 5:

            alert = {
                "Time": "Now",
                "Module": "Login",
                "Threat": "Brute Force Attack",
                "Risk": "High",
                "Description":
                    f"User {row['User']} from IP {row['IP']} had {row['Attempts']} failed login attempts."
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

    results = detect_login_attacks()

    if results:

        print("\n========== LOGIN ALERTS ==========\n")

        for alert in results:
            print(alert)

    else:
        print("No login attacks detected.")
