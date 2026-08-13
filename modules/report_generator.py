from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph,
    Spacer,
    PageBreak
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER

import pandas as pd
import datetime
import os

from modules.risk_engine import calculate_risk


ALERT_FILE = "alerts.csv"
REPORT_FOLDER = "reports"


# ============================================================
# RISK SCORES
# ============================================================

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


# ============================================================
# GENERATE REPORT
# ============================================================

def generate_report():

    # --------------------------------------------------------
    # Create reports folder
    # --------------------------------------------------------

    if not os.path.exists(REPORT_FOLDER):
        os.makedirs(REPORT_FOLDER)

    report_name = os.path.join(
        REPORT_FOLDER,
        "Security_Report.pdf"
    )

    # --------------------------------------------------------
    # Read alerts
    # --------------------------------------------------------

    try:

        alerts = pd.read_csv(ALERT_FILE)

    except FileNotFoundError:

        print("alerts.csv not found.")

        return

    if alerts.empty:

        print("No security alerts available.")

        return

    # --------------------------------------------------------
    # Calculate adjusted risk
    # --------------------------------------------------------

    adjusted_score, level = calculate_risk()

    # --------------------------------------------------------
    # Calculate raw risk score
    # --------------------------------------------------------

    raw_score = 0

    for threat in alerts["Threat"]:

        raw_score += RISK_SCORES.get(
            str(threat),
            10
        )

    # --------------------------------------------------------
    # Statistics
    # --------------------------------------------------------

    total_alerts = len(alerts)

    unique_threats = alerts["Threat"].nunique()

    web_alerts = alerts[
        alerts["Module"].astype(str).str.lower()
        == "web security"
    ]

    telecom_alerts = alerts[
        alerts["Module"].astype(str).str.lower()
        != "web security"
    ]

    web_count = len(web_alerts)

    telecom_count = len(telecom_alerts)

    # --------------------------------------------------------
    # PDF document
    # --------------------------------------------------------

    doc = SimpleDocTemplate(
        report_name,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=35
    )

    styles = getSampleStyleSheet()

    # --------------------------------------------------------
    # Custom styles
    # --------------------------------------------------------

    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        fontSize=20,
        leading=24,
        alignment=TA_CENTER,
        spaceAfter=10
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        alignment=TA_CENTER,
        textColor=colors.grey
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        spaceBefore=12,
        spaceAfter=8
    )

    normal_style = ParagraphStyle(
        "NormalText",
        parent=styles["Normal"],
        fontSize=9,
        leading=13
    )

    small_style = ParagraphStyle(
        "SmallText",
        parent=styles["Normal"],
        fontSize=7,
        leading=9
    )

    elements = []

    # ========================================================
    # TITLE PAGE
    # ========================================================

    elements.append(
        Paragraph(
            "TELECOM SECURITY OPERATIONS CENTER",
            title_style
        )
    )

    elements.append(
        Paragraph(
            "Telecom + Web Application Security Monitoring Report",
            subtitle_style
        )
    )

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            f"<b>Report Generated:</b> "
            f"{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            normal_style
        )
    )

    elements.append(Spacer(1, 15))

    # ========================================================
    # EXECUTIVE SUMMARY
    # ========================================================

    elements.append(
        Paragraph(
            "Executive Summary",
            heading_style
        )
    )

    summary_text = (
        "The Telecom Security Operations Center monitored "
        "telecommunication and web application security events. "
        "The system analyzed login activity, SIP traffic, SS7 "
        "signaling, SMPP messaging activity, and web application "
        "requests. Detected events were recorded and evaluated "
        "using the project risk engine."
    )

    elements.append(
        Paragraph(
            summary_text,
            normal_style
        )
    )

    elements.append(Spacer(1, 12))

    # ========================================================
    # SECURITY SUMMARY TABLE
    # ========================================================

    summary_data = [

        ["Security Metric", "Value"],

        ["Total Alerts", str(total_alerts)],

        ["Unique Threat Types", str(unique_threats)],

        ["Telecom Security Alerts", str(telecom_count)],

        ["Web Security Alerts", str(web_count)],

        ["Raw Risk Score", str(raw_score)],

        ["Adjusted Risk Score", str(adjusted_score)],

        ["Overall Risk Level", str(level)]

    ]

    summary_table = Table(
        summary_data,
        colWidths=[250, 150]
    )

    summary_table.setStyle(
        TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.darkblue
            ),

            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),

            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),

            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),

            (
                "BACKGROUND",
                (0, 1),
                (-1, -1),
                colors.whitesmoke
            ),

            (
                "FONTNAME",
                (0, 1),
                (0, -1),
                "Helvetica-Bold"
            ),

            (
                "ALIGN",
                (1, 1),
                (1, -1),
                "CENTER"
            ),

            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                7
            ),

            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                7
            )

        ])
    )

    elements.append(summary_table)

    elements.append(Spacer(1, 20))

    # ========================================================
    # RISK INTERPRETATION
    # ========================================================

    elements.append(
        Paragraph(
            "Risk Assessment",
            heading_style
        )
    )

    risk_text = (
        f"The system produced a raw risk score of "
        f"<b>{raw_score}</b>. After applying the adjusted "
        f"risk calculation, the final risk score was "
        f"<b>{adjusted_score}</b>. The resulting security "
        f"level is <b>{level}</b>."
    )

    elements.append(
        Paragraph(
            risk_text,
            normal_style
        )
    )

    elements.append(Spacer(1, 15))

    # ========================================================
    # THREAT SUMMARY
    # ========================================================

    elements.append(
        Paragraph(
            "Threat Summary",
            heading_style
        )
    )

    threat_counts = (
        alerts["Threat"]
        .value_counts()
        .reset_index()
    )

    threat_counts.columns = [
        "Threat",
        "Occurrences"
    ]

    threat_data = [
        [
            "Threat",
            "Occurrences",
            "Risk Score"
        ]
    ]

    for _, row in threat_counts.iterrows():

        threat = str(row["Threat"])

        count = int(row["Occurrences"])

        score = RISK_SCORES.get(
            threat,
            10
        )

        threat_data.append(
            [
                threat,
                str(count),
                str(score)
            ]
        )

    threat_table = Table(
        threat_data,
        colWidths=[260, 100, 100]
    )

    threat_table.setStyle(
        TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.darkblue
            ),

            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),

            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),

            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),

            (
                "ALIGN",
                (1, 1),
                (-1, -1),
                "CENTER"
            ),

            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                6
            ),

            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                6
            )

        ])
    )

    elements.append(threat_table)

    elements.append(PageBreak())

    # ========================================================
    # WEB SECURITY
    # ========================================================

    elements.append(
        Paragraph(
            "Web Application Security Findings",
            heading_style
        )
    )

    if web_alerts.empty:

        elements.append(
            Paragraph(
                "No web-security alerts were detected.",
                normal_style
            )
        )

    else:

        web_counts = (
            web_alerts["Threat"]
            .value_counts()
            .reset_index()
        )

        web_counts.columns = [
            "Threat",
            "Occurrences"
        ]

        web_data = [
            [
                "Web Threat",
                "Occurrences",
                "Risk Score"
            ]
        ]

        for _, row in web_counts.iterrows():

            threat = str(row["Threat"])

            count = int(row["Occurrences"])

            score = RISK_SCORES.get(
                threat,
                10
            )

            web_data.append(
                [
                    threat,
                    str(count),
                    str(score)
                ]
            )

        web_table = Table(
            web_data,
            colWidths=[280, 100, 100]
        )

        web_table.setStyle(
            TableStyle([

                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.darkblue
                ),

                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),

                (
                    "FONTNAME",
                    (0, 0),
                    (-1, 0),
                    "Helvetica-Bold"
                ),

                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.grey
                ),

                (
                    "ALIGN",
                    (1, 1),
                    (-1, -1),
                    "CENTER"
                )

            ])
        )

        elements.append(web_table)

    elements.append(Spacer(1, 20))

    # ========================================================
    # TELECOM SECURITY
    # ========================================================

    elements.append(
        Paragraph(
            "Telecom Security Findings",
            heading_style
        )
    )

    telecom_counts = (
        telecom_alerts["Threat"]
        .value_counts()
        .reset_index()
    )

    telecom_counts.columns = [
        "Threat",
        "Occurrences"
    ]

    telecom_data = [
        [
            "Telecom Threat",
            "Occurrences",
            "Risk Score"
        ]
    ]

    for _, row in telecom_counts.iterrows():

        threat = str(row["Threat"])

        count = int(row["Occurrences"])

        score = RISK_SCORES.get(
            threat,
            10
        )

        telecom_data.append(
            [
                threat,
                str(count),
                str(score)
            ]
        )

    telecom_table = Table(
        telecom_data,
        colWidths=[280, 100, 100]
    )

    telecom_table.setStyle(
        TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.darkblue
            ),

            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),

            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),

            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),

            (
                "ALIGN",
                (1, 1),
                (-1, -1),
                "CENTER"
            )

        ])
    )

    elements.append(telecom_table)

    elements.append(PageBreak())

    # ========================================================
    # SECURITY RECOMMENDATIONS
    # ========================================================

    elements.append(
        Paragraph(
            "Security Recommendations",
            heading_style
        )
    )

    recommendations = [

        "Enable Multi-Factor Authentication (MFA) for administrative and privileged accounts.",

        "Monitor repeated login failures and implement account lockout or rate limiting.",

        "Apply SIP traffic monitoring and rate limiting to reduce SIP flood attacks.",

        "Restrict SS7 signaling access and monitor suspicious subscriber tracking activity.",

        "Apply SMS rate limiting and sender validation to reduce bulk SMS abuse.",

        "Use parameterized queries and prepared statements to protect against SQL Injection.",

        "Validate and sanitize user input to reduce Cross-Site Scripting attacks.",

        "Implement strong access-control policies for administrative resources.",

        "Apply secure input validation to file paths, URLs, parameters, and form fields.",

        "Configure important security headers such as Content-Security-Policy, "
        "X-Content-Type-Options, X-Frame-Options, and Strict-Transport-Security.",

        "Regularly review firewall, application, and telecom security logs.",

        "Perform periodic vulnerability assessments and security audits."

    ]

    for recommendation in recommendations:

        elements.append(
            Paragraph(
                "• " + recommendation,
                normal_style
            )
        )

        elements.append(
            Spacer(1, 5)
        )

    elements.append(PageBreak())

    # ========================================================
    # COMPLETE ALERT LOG
    # ========================================================

    elements.append(
        Paragraph(
            "Complete Security Alert Log",
            heading_style
        )
    )

    # Convert data to strings
    report_alerts = alerts.fillna("").astype(str)

    complete_data = [
        [
            "Time",
            "Module",
            "Threat",
            "Risk",
            "Description"
        ]
    ]

    for _, row in report_alerts.iterrows():

        complete_data.append(
            [
                Paragraph(row["Time"], small_style),
                Paragraph(row["Module"], small_style),
                Paragraph(row["Threat"], small_style),
                Paragraph(row["Risk"], small_style),
                Paragraph(row["Description"], small_style)
            ]
        )

    complete_table = Table(
        complete_data,
        colWidths=[
            75,
            70,
            100,
            45,
            210
        ],
        repeatRows=1
    )

    complete_table.setStyle(
        TableStyle([

            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.darkblue
            ),

            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),

            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),

            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.4,
                colors.grey
            ),

            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "TOP"
            ),

            (
                "ALIGN",
                (0, 0),
                (-1, -1),
                "LEFT"
            ),

            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, colors.whitesmoke]
            ),

            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                5
            ),

            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                5
            )

        ])
    )

    elements.append(complete_table)

    # ========================================================
    # BUILD PDF
    # ========================================================

    doc.build(elements)

    print("\nReport Generated Successfully!")

    print(report_name)


# ============================================================
# RUN DIRECTLY
# ============================================================

if __name__ == "__main__":

    generate_report()