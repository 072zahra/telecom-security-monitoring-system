import pandas as pd

ALERT_FILE = "alerts.csv"


RISK_SCORES = {

    # Telecom Security
    "Brute Force Attack": 40,
    "SIP Flood Attack": 80,
    "REGISTER Flood": 60,
    "Subscriber Tracking": 90,
    "Location Update": 50,
    "Bulk SMS Spam": 70,
    "Unknown Sender": 30,

    # Web Security
    "SQL Injection": 90,
    "Cross-Site Scripting (XSS)": 80,
    "Unauthorized Access Attempt": 70,
    "Suspicious Input Validation": 60,
    "Missing Security Headers": 40
}


def calculate_risk():

    try:
        alerts = pd.read_csv(ALERT_FILE)

    except FileNotFoundError:
        print("alerts.csv not found.")
        return 0, "LOW"

    if alerts.empty:
        print("No alerts available.")
        return 0, "LOW"

    print("\n========== ALERT SCORES ==========\n")

    # Raw score
    raw_score = 0

    for _, row in alerts.iterrows():

        threat = str(row["Threat"])

        score = RISK_SCORES.get(threat, 10)

        raw_score += score

        print(
            f"{threat:<35} Score = {score}"
        )

    # ------------------------------------------------
    # Count unique threat types
    # ------------------------------------------------

    unique_threats = alerts["Threat"].nunique()

    # ------------------------------------------------
    # Calculate adjusted score
    # ------------------------------------------------

    # Repeated identical alerts are given reduced weight.
    threat_counts = alerts["Threat"].value_counts()

    adjusted_score = 0

    for threat, count in threat_counts.items():

        base_score = RISK_SCORES.get(
            threat,
            10
        )

        # First occurrence gets full score.
        adjusted_score += base_score

        # Additional occurrences contribute 25%.
        if count > 1:

            adjusted_score += (
                (count - 1) * base_score * 0.25
            )

    adjusted_score = round(adjusted_score)

    print("\n----------------------------")

    print(
        f"Raw Risk Score      : {raw_score}"
    )

    print(
        f"Adjusted Risk Score : {adjusted_score}"
    )

    print(
        f"Unique Threat Types : {unique_threats}"
    )

    # ------------------------------------------------
    # Determine Risk Level
    # ------------------------------------------------

    if adjusted_score < 50:

        level = "LOW"

    elif adjusted_score < 150:

        level = "MEDIUM"

    elif adjusted_score < 300:

        level = "HIGH"

    else:

        level = "CRITICAL"

    print(
        f"Overall Risk Level   : {level}"
    )

    return adjusted_score, level


if __name__ == "__main__":
    calculate_risk()