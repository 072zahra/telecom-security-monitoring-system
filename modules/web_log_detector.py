from modules.sql_injection_detector import detect_sql_injection
from modules.xss_detector import detect_xss
from modules.access_control_detector import detect_access_control
from modules.input_validation_detector import detect_input_validation
from modules.security_headers_detector import detect_security_headers

import pandas as pd
from datetime import datetime


ALERT_FILE = "alerts.csv"


def save_web_alerts(alerts):
    """
    Save web-security alerts into the common alerts.csv file.
    """

    if not alerts:
        return

    rows = []

    for alert in alerts:

        rows.append({
            "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "Module": "Web Security",
            "Threat": alert.get("threat", "Unknown"),
            "Risk": alert.get("risk", 0),
            "Description": alert.get(
                "description",
                "Web security alert"
            )
        })

    new_alerts = pd.DataFrame(rows)

    try:

        existing_alerts = pd.read_csv(
            ALERT_FILE
        )

        combined = pd.concat(
            [existing_alerts, new_alerts],
            ignore_index=True
        )

    except FileNotFoundError:

        combined = new_alerts

    combined.to_csv(
        ALERT_FILE,
        index=False
    )


def detect_web_attacks(logs):
    """
    Run all web-security detectors.
    """

    alerts = []

    alerts.extend(
        detect_sql_injection(logs)
    )

    alerts.extend(
        detect_xss(logs)
    )

    alerts.extend(
        detect_access_control(logs)
    )

    alerts.extend(
        detect_input_validation(logs)
    )

    alerts.extend(
        detect_security_headers(logs)
    )

    # Save the detected web alerts
    save_web_alerts(alerts)

    return alerts