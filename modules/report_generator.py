
from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
import pandas as pd
import datetime
import os

from modules.risk_engine import calculate_risk

ALERT_FILE = "alerts.csv"
REPORT_FOLDER = "reports"


def generate_report():

    if not os.path.exists(REPORT_FOLDER):
        os.makedirs(REPORT_FOLDER)

    report_name = f"{REPORT_FOLDER}/Security_Report.pdf"

    doc = SimpleDocTemplate(report_name)

    styles = getSampleStyleSheet()

    elements = []

    # -------------------------------
    # Title
    # -------------------------------

    title = Paragraph(
        "<b><font size=18>Telecom Security Monitoring Report</font></b>",
        styles["Title"]
    )

    elements.append(title)

    elements.append(
        Paragraph(
            f"Generated on: {datetime.datetime.now()}",
            styles["Normal"]
        )
    )

    elements.append(
        Paragraph("<br/><br/>", styles["Normal"])
    )

    # -------------------------------
    # Read Alerts
    # -------------------------------

    alerts = pd.read_csv(ALERT_FILE)

    total_score, level = calculate_risk()

    elements.append(
        Paragraph(f"<b>Total Alerts:</b> {len(alerts)}", styles["Normal"])
    )

    elements.append(
        Paragraph(f"<b>Total Risk Score:</b> {total_score}", styles["Normal"])
    )

    elements.append(
        Paragraph(f"<b>Risk Level:</b> {level}", styles["Normal"])
    )

    elements.append(
        Paragraph("<br/><br/>", styles["Normal"])
    )

    # -------------------------------
    # Alert Table
    # -------------------------------

    data = [list(alerts.columns)]

    for row in alerts.values.tolist():
        data.append(row)

    table = Table(data)

    table.setStyle(TableStyle([

        ('BACKGROUND', (0,0), (-1,0), colors.darkblue),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),

        ('GRID',(0,0),(-1,-1),1,colors.black),

        ('BACKGROUND',(0,1),(-1,-1),colors.beige),

        ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),

        ('BOTTOMPADDING',(0,0),(-1,0),8),

        ('ALIGN',(0,0),(-1,-1),'CENTER')

    ]))

    elements.append(table)

    elements.append(
        Paragraph("<br/><br/>", styles["Normal"])
    )

    # -------------------------------
    # Recommendations
    # -------------------------------

    elements.append(
        Paragraph("<b>Security Recommendations</b>", styles["Heading2"])
    )

    recommendations = [

        "• Enable Multi-Factor Authentication (MFA).",

        "• Block suspicious IP addresses.",

        "• Monitor SIP traffic continuously.",

        "• Restrict SS7 access.",

        "• Apply SMS rate limiting.",

        "• Review firewall rules regularly.",

        "• Conduct periodic security audits."

    ]

    for item in recommendations:

        elements.append(
            Paragraph(item, styles["Normal"])
        )

    # -------------------------------
    # Build PDF
    # -------------------------------

    doc.build(elements)

    print(f"\nReport Generated Successfully!")

    print(report_name)


if __name__ == "__main__":

    generate_report()
