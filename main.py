from modules.login_detector import detect_login_attacks
from modules.sip_detector import detect_sip_attacks
from modules.ss7_detector import detect_ss7_attacks
from modules.smpp_detector import detect_smpp_attacks
from modules.web_log_detector import detect_web_attacks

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

    pd.DataFrame(columns=columns).to_csv(
        ALERT_FILE,
        index=False
    )


def load_web_logs():
    """
    Load web security logs.

    The project can use data/web_logs.csv if it exists.
    """

    web_file = "data/web_logs.csv"

    if not os.path.exists(web_file):
        print("\nNo web_logs.csv found.")
        print("Web security analysis skipped.")
        return []

    try:
        df = pd.read_csv(web_file)

        logs = df.to_dict("records")

        return logs

    except Exception as e:
        print(f"\nError loading web logs: {e}")
        return []


def main():

    print("=" * 60)
    print(" TELECOM SECURITY MONITORING SYSTEM ")
    print(" TELECOM + WEB SECURITY MONITORING ")
    print("=" * 60)

    # ---------------------------------
    # Reset previous alerts
    # ---------------------------------

    reset_alerts()

    # ---------------------------------
    # LOGIN SECURITY
    # ---------------------------------

    print("\nAnalyzing Login Logs...")

    login_alerts = detect_login_attacks()

    print(
        f"Detected {len(login_alerts)} Login Alert(s)"
    )

    # ---------------------------------
    # SIP SECURITY
    # ---------------------------------

    print("\nAnalyzing SIP Logs...")

    sip_alerts = detect_sip_attacks()

    print(
        f"Detected {len(sip_alerts)} SIP Alert(s)"
    )

    # ---------------------------------
    # SS7 SECURITY
    # ---------------------------------

    print("\nAnalyzing SS7 Logs...")

    ss7_alerts = detect_ss7_attacks()

    print(
        f"Detected {len(ss7_alerts)} SS7 Alert(s)"
    )

    # ---------------------------------
    # SMPP SECURITY
    # ---------------------------------

    print("\nAnalyzing SMPP Logs...")

    smpp_alerts = detect_smpp_attacks()

    print(
        f"Detected {len(smpp_alerts)} SMPP Alert(s)"
    )

    # ---------------------------------
    # WEB SECURITY
    # ---------------------------------

    print("\nAnalyzing Web Security Logs...")

    web_logs = load_web_logs()

    web_alerts = detect_web_attacks(
        web_logs
    )

    print(
        f"Detected {len(web_alerts)} Web Security Alert(s)"
    )

    # ---------------------------------
    # RISK CALCULATION
    # ---------------------------------

    print("\n" + "=" * 60)

    print("Calculating Overall Risk...")

    score, level = calculate_risk()

    print("=" * 60)

    # ---------------------------------
    # REPORT GENERATION
    # ---------------------------------

    print("Generating Security Report...")

    generate_report()

    print("=" * 60)

    print("SYSTEM ANALYSIS COMPLETE")

    print(
        f"Overall Risk Score : {score}"
    )

    print(
        f"Overall Risk Level : {level}"
    )

    print("=" * 60)

    print("\nOpen the dashboard using:")

    print("streamlit run dashboard.py")


if __name__ == "__main__":
    main()