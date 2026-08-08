
from modules.login_detector import detect_login_attacks
from modules.sip_detector import detect_sip_attacks
from modules.ss7_detector import detect_ss7_attacks
from modules.smpp_detector import detect_smpp_attacks
from modules.risk_engine import calculate_risk
from modules.report_generator import generate_report

import pandas as pd
import os


ALERT_FILE = "alerts.csv"


def reset_alerts():
    """
    Clears previous alerts before each run.
    """

    columns = [
        "Time",
        "Module",
        "Threat",
        "Risk",
        "Description"
    ]

    pd.DataFrame(columns=columns).to_csv(ALERT_FILE, index=False)


def main():

    print("=" * 60)
    print(" TELECOM SECURITY MONITORING SYSTEM ")
    print("=" * 60)

    # ---------------------------------
    # Reset previous alerts
    # ---------------------------------

    reset_alerts()

    print("\nAnalyzing Login Logs...")
    login_alerts = detect_login_attacks()

    print(f"Detected {len(login_alerts)} Login Alert(s)")

    print("\nAnalyzing SIP Logs...")
    sip_alerts = detect_sip_attacks()

    print(f"Detected {len(sip_alerts)} SIP Alert(s)")

    print("\nAnalyzing SS7 Logs...")
    ss7_alerts = detect_ss7_attacks()

    print(f"Detected {len(ss7_alerts)} SS7 Alert(s)")

    print("\nAnalyzing SMPP Logs...")
    smpp_alerts = detect_smpp_attacks()

    print(f"Detected {len(smpp_alerts)} SMPP Alert(s)")

    print("\n" + "=" * 60)

    print("Calculating Overall Risk...")

    score, level = calculate_risk()

    print("=" * 60)

    print("Generating Security Report...")

    generate_report()

    print("=" * 60)

    print("SYSTEM ANALYSIS COMPLETE")

    print(f"Overall Risk Score : {score}")

    print(f"Overall Risk Level : {level}")

    print("=" * 60)

    print("\nOpen the dashboard using:")

    print("streamlit run dashboard.py")


if __name__ == "__main__":
    main()
