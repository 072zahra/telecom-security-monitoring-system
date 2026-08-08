
import pandas as pd

ALERT_FILE = "alerts.csv"

# Assign score to each threat
RISK_SCORES = {
    "Brute Force Attack": 40,
    "SIP Flood Attack": 80,
    "REGISTER Flood": 60,
    "Subscriber Tracking": 90,
    "Location Update": 50,
    "Bulk SMS Spam": 70,
    "Unknown Sender": 30
}


def calculate_risk():

    try:
        alerts = pd.read_csv(ALERT_FILE)

    except FileNotFoundError:
        print("alerts.csv not found.")
        return

    if alerts.empty:
        print("No alerts available.")
        return

    total_score = 0

    print("\n========== ALERT SCORES ==========\n")

    for _, row in alerts.iterrows():

        threat = row["Threat"]

        score = RISK_SCORES.get(threat, 10)

        total_score += score

        print(f"{threat:<25} Score = {score}")

    print("\n----------------------------")
    print(f"Total Risk Score : {total_score}")

    # Determine Risk Level
    if total_score < 50:
        level = "LOW"

    elif total_score < 150:
        level = "MEDIUM"

    elif total_score < 300:
        level = "HIGH"

    else:
        level = "CRITICAL"

    print(f"Overall Risk Level : {level}")

    return total_score, level


if __name__ == "__main__":
    calculate_risk()
